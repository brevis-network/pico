//! RISCV Phase-1 proving on the MLE/WHIR backend.
//!
//! Reuses the chips' `constraints.rs` (the MLE builders natively implement the
//! `ChipBuilder` stack, see `pico_mle_core::air::{symbolic, debug}`) and their
//! trace generation — no per-chip AIR re-implementation, and no trace field conversion (the whole
//! workspace shares one p3 version).
//!
//! The air list is the full RISCV chip set: 10 ALU + Cpu + memory (Local/RW/Init/Final) + Global
//! (the chunk's cross-chunk event table) + Syscall (Riscv/Precompile) + Byte/Program
//! (preprocessed) + the compute precompiles. Global is in every chunk; every other AIR is
//! optional — `build_ctx` includes a chip only when it's active for the program (e.g.
//! precompiles fire for reth, not fib), and inactive chips are omitted from the proof and
//! skipped in `complement`.
//!
//! A block's proof is its chunk proofs plus the global LogUp over their `Global` tables and the
//! program's image table ([`super::global_logup`]).
//!
//! The engine is CPU by default and GPU under the `cuda` feature (a compile-time swap of the
//! [`Engine`] alias). Traces are always built on the host ([`build_ctx`] → [`HostPb`]) and bridged
//! to the engine backend by [`ctx_to_engine`] (identity on CPU, H2D transport on GPU); the GPU
//! path additionally offers on-device trace generation via [`build_ctx_gpu`].

use std::{
    borrow::{Borrow, Cow},
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_maybe_rayon::prelude::*;
use serde_json::json;

use super::{
    air::{GlobalAir, PrepAir},
    global_logup::{
        assert_global_bus, check_global_bus, commit_global_table, ChunkTable, GlobalLogUp,
        GlobalLogUpError, GlobalLogUpProof, ImageCommitment, ImageTable, ImageTooLarge,
    },
};
use crate::{
    chips::{
        chips::{
            alu::{
                add::AddChip, addw::AddwChip, bitwise::BitwiseChip, divrem::DivRemChip, lt::LtChip,
                mul::MulChip, sll::SLLChip, sr::traces::ShiftRightChip, sub::SubChip,
                subw::SubwChip,
            },
            byte::ByteChip,
            riscv_cpu::CpuChip,
            riscv_ecall::EcallChip,
            riscv_memory::{
                copy::MemoryCopyChip,
                initialize_finalize::{MemoryChipType, MemoryInitializeFinalizeChip},
                local::MemoryLocalChip,
                read_write::MemoryReadWriteChip,
                unaligned::MemoryUnalignedChip,
            },
            riscv_program::ProgramChip,
            syscall::{SyscallChip, SyscallChunkKind},
        },
        gadgets::{
            curves::{
                edwards::ed25519::{Ed25519, Ed25519Parameters},
                weierstrass::{
                    bls381::Bls381BaseField, bn254::Bn254BaseField, Bls12381, Bn254, Secp256k1,
                    Secp256r1,
                },
            },
            field::secp256k1::Secp256k1BaseField,
        },
        precompiles::{
            blake2b::{Blake2bControlChip, Blake2bRoundChip},
            bls12381_g2::{add::Bls12381G2AddChip, double::Bls12381G2DoubleChip},
            edwards::{EdAddAssignChip, EdDecompressChip},
            fptower::{fp::FpOpChip, fp2_addsub::Fp2AddSubChip, fp2_mul::Fp2MulChip},
            keccak256::KeccakControlChip,
            poseidon2::FieldSpecificPrecompilePoseidon2Chip,
            sha256::{
                compress::{ShaCompressChip, ShaCompressControlChip},
                extend::{ShaExtendChip, ShaExtendControlChip},
            },
            uint256::Uint256MulChip,
            weierstrass::{
                weierstrass_add::WeierstrassAddAssignChip,
                weierstrass_decompress::WeierstrassDecompressChip,
                weierstrass_double::WeierstrassDoubleAssignChip,
            },
        },
    },
    compiler::riscv::program::Program,
    configs::stark_config::KoalaBearPoseidon2,
    emulator::{
        opts::{EmulatorOpts, ReplayWorkers, SnapshotMainMode},
        record::RecordBehavior,
        riscv::{
            emulator::{EmulationError, RiscvEmulator},
            history::ExecutionHistory,
            public_values::RecordFinalPvsState,
            public_values_compat::encode_public_value_pc_limbs,
            record::EmulationRecord,
            record_digest::{digest_words, record_bytes, record_counts},
            record_slots::unbounded_scope,
        },
        stdin::EmulatorStdin,
    },
    instances::chiptype::riscv_chiptype::RiscvChipType,
    machine::{
        chip::{ChipBehavior, MetaChip},
        report::EmulationReport,
        witness::ProvingWitness,
    },
    mle::ledger::{self, At, Lane, ProveSlot},
    primitives::consts::{MAX_NUM_PVS, RISCV_NUM_PVS},
    proverchain::riscv::{check_pipeline, emulate_snapshot_pipeline_with, DeferredSplit},
};
use pico_mle_core::{
    config::{
        riscv_params_with_128_bits_security,
        soundness::{admit_production_vk, UnderBudgetError},
    },
    keygen::{compute_vk_pre_hash, types::MultiStarkVerifyingKey, CommittedPrep, PreHashMemo},
    proof::Proof,
    prover::{AirProvingContext, DeviceMultiStarkProvingKey, ProvingContext},
    verifier::VerifierError,
    AirRef, StarkEngine, StarkProtocolConfig, SystemParams,
};
use pico_mle_cpu::{CpuBackend, KoalaBearPoseidon2CpuEngine};

/// Base field for the KoalaBear RISCV proof.
pub type Kb = KoalaBear;
/// The MLE engine (KoalaBear + Poseidon2 + WHIR): CPU by default, GPU with the `cuda`
/// feature. Both share the same `StarkProtocolConfig` (`Sc`), so keys/proofs are interchangeable
/// at the type level; only the prover backend differs.
#[cfg(not(feature = "cuda"))]
pub type Engine = KoalaBearPoseidon2CpuEngine;
#[cfg(feature = "cuda")]
pub type Engine = cuda_mle::KoalaBearPoseidon2GpuEngine;
/// The `StarkProtocolConfig` of the engine.
pub type Sc = <Engine as StarkEngine>::SC;
/// The prover backend of the engine.
pub type Pb = <Engine as StarkEngine>::PB;
/// The host (CPU) backend traces are built on: [`build_ctx`] always produces a host context
/// (`chip.generate_main` yields host row-major matrices); [`ctx_to_engine`] bridges it to the
/// engine's backend (identity on CPU, H2D transport on GPU).
pub type HostPb = CpuBackend<Sc>;

/// The default GPU device — card 0. Single-card runs pin one visible card via
/// `CUDA_VISIBLE_DEVICES`, making this the only target; multi-card runs bind each worker thread to
/// its card (`cuda_mle::runtime::context::set_device`) and the machine layer resolves the device
/// from the calling thread via [`bound_device`] instead of this constant.
pub const MLE_GPU_DEVICE: usize = 0;

/// The device the calling thread is bound to. The machine layer runs on per-card threads (each
/// bound at spawn), so "current device" is the correct card for trace-gen and keygen — no device
/// parameter needs threading through the machines.
#[cfg(feature = "cuda")]
pub(crate) fn bound_device() -> usize {
    // Surfaced rather than defaulted to card 0: proving on one card while allocating against
    // another card's pool surfaces as an unrelated OOM much later. `cudaGetDevice` succeeds
    // (reading card 0) on a thread that never bound, so a missed binding is caught by the stream
    // pool's device assert instead.
    cuda_mle::runtime::context::get_device().expect("cudaGetDevice failed") as usize
}

/// Bridge a host-built proving context to the engine's backend. Identity on CPU (the backend is
/// already `HostPb`).
#[cfg(not(feature = "cuda"))]
#[inline]
pub fn ctx_to_engine(_engine: &Engine, ctx: ProvingContext<HostPb>) -> ProvingContext<Pb> {
    ctx
}

/// Bridge a host-built proving context to the engine's backend: an upload to the GPU. The prover
/// generates traces on-device via [`build_ctx_gpu`]; this is for harnesses that edit a host
/// context before proving it.
///
/// A cached main (the Global table) is committed again on the engine's device, which has to
/// reproduce the host's commitment.
#[cfg(feature = "cuda")]
pub fn ctx_to_engine(engine: &Engine, ctx: ProvingContext<HostPb>) -> ProvingContext<Pb> {
    cuda_mle::transport_row_major_ctx_with_cached_to_device(engine.device(), ctx)
        .expect("upload host proving context to GPU")
}

/// Initialize process-wide GPU memory-pool sharing for MLE proving: create pico's global memory
/// pool for `device_id` and register it as cuda-mle's external pool, so the MLE prover and
/// pico's GPU trace-gen draw from one pool. Idempotent, and called at the top of every block the
/// pipeline proves — the pool itself is created once (`create_ctx`'s `OnceLock`); what repeats is
/// the read-back and the lines below. It must run **before** any MLE prover is constructed
/// (enforced by an assert in [`RiscvMachine::new`]). It also bounds the records the process holds
/// at once ([`bound_records`](crate::emulator::riscv::record_slots::bound_records)): the pipeline
/// emulates ahead of proving, and the bound is what holds it back. The bound is the history
/// arena's slots, so from here on each chunk's history is written into pinned memory, the source
/// of its upload; a process that did not pin them at startup pins them at its first take.
#[cfg(feature = "cuda")]
pub fn init_mle_gpu_pool(device_id: usize) {
    crate::emulator::riscv::record_slots::bound_records();
    share_mle_gpu_pool(device_id);
}

/// cudart pool-allocation hook into cuda-mle's paged pool (see
/// `share_mle_gpu_pool`).
#[cfg(feature = "cuda")]
unsafe fn paged_tracegen_alloc(
    out: *mut *mut std::ffi::c_void,
    want: usize,
    pool: cudart_sys::cudaMemPool_t,
    stream: cudart_sys::cudaStream_t,
) -> Option<cudart_sys::CudaError> {
    match cuda_mle::runtime::memory_manager::paged_pool_alloc_on_stream(
        want,
        pool as *mut std::ffi::c_void,
        stream as *mut std::ffi::c_void,
    ) {
        Ok(Some(p)) => {
            *out = p;
            Some(cudart_sys::CudaError::Success)
        }
        Ok(None) => None,
        Err(e) => {
            tracing::error!("paged pool: trace-gen allocation of {want} bytes failed: {e:?}");
            Some(cudart_sys::CudaError::ErrorMemoryAllocation)
        }
    }
}

/// The free side of [`paged_tracegen_alloc`]: whether the paged pool owned (and freed) `ptr`.
#[cfg(feature = "cuda")]
unsafe fn paged_tracegen_free(
    ptr: *mut std::ffi::c_void,
    stream: cudart_sys::cudaStream_t,
) -> bool {
    match cuda_mle::runtime::memory_manager::paged_pool_free_on_stream(
        ptr,
        stream as *mut std::ffi::c_void,
    ) {
        Ok(owned) => owned,
        Err(e) => {
            tracing::error!("paged pool: trace-gen free of {ptr:p} failed: {e:?}");
            true
        }
    }
}

/// [`init_mle_gpu_pool`] without the bound, for a process that replays no RISC-V program.
#[cfg(feature = "cuda")]
pub(crate) fn share_mle_gpu_pool(device_id: usize) {
    crate::cuda_adaptor::create_mem_pool(device_id);
    // The chips' GPU trace-gen path also needs the per-device global stream pool.
    crate::cuda_adaptor::create_stream(device_id);
    // `.0` is a `CudaOwnedMemPool`; deref to the borrowed `CudaMemPool` to extract the raw handle.
    let pool: &cudart::memory_pools::CudaMemPool =
        &crate::cuda_adaptor::get_global_mem_pool(device_id).0;
    let raw: cudart_sys::cudaMemPool_t = pool.into();
    unsafe {
        cuda_mle::runtime::memory_manager::set_external_pool(
            device_id,
            raw as *mut std::ffi::c_void,
        )
        .expect("registering pico's memory pool with cuda-mle failed");
    }
    // The `.cu` scratch allocators bypass the pool registered above and draw from the device
    // default pool, so that one needs the same retaining threshold. Establish it here rather than
    // relying on `set_external_pool` reaching `manager_for`, then read the threshold back *from
    // the driver* — a cached "we called the setter" bool cannot tell a retaining pool from a
    // failed set, and this line is the only evidence a run carries of which state it proved in.
    cuda_mle::runtime::memory_manager::ensure_default_pool_retains(device_id);
    // Paged pool mode: pico's trace-gen pool allocations go through cuda-mle's paged pool too, so
    // the card has one pool for both instead of two that cannot lend to each other; and the
    // card's pool (with its startup frames) is built now rather than inside the first proof.
    if cuda_mle::runtime::memory_manager::paged_pool_enabled() {
        if cudart::memory_pools::set_pool_hooks(paged_tracegen_alloc, paged_tracegen_free) {
            tracing::info!(target: "bench", "MLE pool: the paged pool serves trace-gen pool allocations too");
        }
        cuda_mle::runtime::memory_manager::paged_pool_warm_up(device_id);
    }
    let threshold =
        match cuda_mle::runtime::memory_manager::default_pool_release_threshold(device_id) {
            Ok(t) if t == u64::MAX => "max (retaining)".to_owned(),
            Ok(0) => "0 (NOT retaining)".to_owned(),
            Ok(t) => format!("{t} (retaining)"),
            Err(e) => format!("unreadable: {e}"),
        };
    tracing::info!(
        target: "bench",
        "MLE pool: card {device_id} default-pool release threshold={threshold}"
    );
    // Its own line: this is the stream pool, not the memory pool, and a reader filtering for one
    // should not have to parse the other. The hand-back runs inside the proving window, so what it
    // costs is a number every run carries rather than an argument. Cumulative per card; a sweep
    // reads the per-block difference.
    let (recycled, recycle_us) = crate::cuda_adaptor::release_stats(device_id);
    tracing::info!(
        target: "bench",
        "MLE streams: card {device_id} recycled={recycled}, recycle_us={recycle_us}"
    );
}

/// A chunk packaged for proving: the record plus, on GPU, its FFI-precomputed events. Built by
/// [`prepare_chunk_shaped`] on the preparer thread and consumed by [`RiscvMachine::prove_chunk`];
/// the orchestration layer never needs backend cfg.
pub struct PreparedChunk {
    pub record: EmulationRecord,
    /// What proving it is estimated to cost ([`chunk_trace_cells`]); 0 where no estimate was made.
    /// The dispatcher hands the largest waiting chunk out first (unless `MLE_CHUNK_ORDER=fifo`).
    pub cost: u64,
    #[cfg(feature = "cuda")]
    pub prepared: crate::instances::preparer::PreparedGpuEvents,
}

/// Every host reader takes a CPU chunk from its execution history, so a CPU chunk's record must
/// carry one with steps; a deferred record carries none.
#[cfg(feature = "cuda")]
fn refuse_history_less(record: &EmulationRecord) {
    if !record.is_cpu_chunk {
        return;
    }
    let steps = record
        .history
        .as_ref()
        .map_or(0, |history| history.steps.len());
    assert!(
        steps > 0,
        "chunk {}: a CPU chunk record carries no execution history step, which every host reader \
         takes the chunk from",
        record.public_values.chunk
    );
}

/// The dispatcher's estimate of what a chunk costs to prove: its trace cells, width x height summed
/// over the shape it proves under -- the whitelist shape when it has one, else its natural heights
/// padded to a power of two and never below `2^MLE_MIN_LOG_HEIGHT`.
#[cfg(feature = "cuda")]
pub fn chunk_trace_cells(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: &EmulationRecord,
    counter: &crate::instances::preparer::EventCounter,
) -> u64 {
    let width = |name: &str| {
        chips
            .iter()
            .find(|c| c.name() == name)
            .map_or(0, |c| p3_air::BaseAir::<Kb>::width(c) as u64)
    };
    let min = crate::mle::machine::shape::MLE_MIN_LOG_HEIGHT;
    match &record.shape {
        Some(shape) => shape
            .inner
            .iter()
            .map(|(name, &log)| width(name) << log.max(min))
            .sum(),
        None => crate::mle::machine::shape::mle_natural_heights_from_counter(record, counter)
            .iter()
            .filter(|(_, &rows)| rows > 0)
            .map(|(name, &rows)| width(name) * rows.next_power_of_two().max(1 << min) as u64)
            .sum(),
    }
}

/// Package a record for proving (on GPU: `precompute_event_size` + `PreparedGpuEvents::new` feed
/// the trace-gen orchestrator; on CPU: pass-through), with the whitelist shape decided first when
/// `bucket` is on. The shape comes from the GPU event counter the packaging computes anyway
/// (`mle_natural_heights_from_counter`), so no chunk pays the record clone and the host
/// extra-record pass of [`shape_record`]. `MLE_SHAPE_CROSSCHECK=1` runs that path too and
/// asserts the shapes agree.
pub fn prepare_chunk_shaped(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: EmulationRecord,
    bucket: bool,
) -> PreparedChunk {
    try_prepare_chunk_shaped(chips, record, bucket).unwrap_or_else(|e| panic!("{e}"))
}

/// [`prepare_chunk_shaped`], returning a chunk that selects the catch-all shape as an error.
pub fn try_prepare_chunk_shaped(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    #[cfg_attr(not(feature = "cuda"), allow(unused_mut))] mut record: EmulationRecord,
    bucket: bool,
) -> Result<PreparedChunk, CatchAllShape> {
    #[cfg(feature = "cuda")]
    {
        use crate::instances::preparer::{precompute_event_size, PreparedGpuEvents};
        refuse_history_less(&record);
        // MLE_PREP_PROF=1: one line per chunk with the three steps' times, for the preparer lane.
        let prof = crate::mle::env_flag("MLE_PREP_PROF");
        let t0 = std::time::Instant::now();
        let counter = precompute_event_size::<Kb>(&record);
        let t_counter = t0.elapsed();
        crate::mle::heights::chunk(chips, &record, &counter);
        if crate::mle::env_flag("SHAPE_PROBE_NATURAL") {
            log_natural_shape_probe(&record, &counter);
        }
        let t1 = std::time::Instant::now();
        if bucket && record.shape.is_none() {
            let shape = select_shape_from_counter(chips, &record, &counter)?;
            if crate::mle::env_flag("MLE_SHAPE_CROSSCHECK") {
                let augmented = augmented_record(chips, &record);
                let want =
                    select_shape_for_augmented(chips, &augmented).unwrap_or_else(|e| panic!("{e}"));
                assert_eq!(
                    shape.inner, want.inner,
                    "the counter-derived shape differs from the augmented-record shape"
                );
            }
            record.shape = Some(shape);
        }
        let t_shape = t1.elapsed();
        let t_cost = std::time::Instant::now();
        let cost = chunk_trace_cells(chips, &record, &counter);
        let t_cost = t_cost.elapsed();
        if crate::mle::env_flag("MLE_COST_PROBE") {
            tracing::info!(
                target: "bench",
                "[cost-probe] chunk={} cpu={} cells={cost}",
                record.chunk_index().saturating_sub(1),
                record.is_cpu_chunk,
            );
        }
        let t2 = std::time::Instant::now();
        let prepared = PreparedGpuEvents::new(&record, counter);
        if prof {
            tracing::info!(
                "[prepprof] chunk={} cpu={} counter={}us shape={}us cost={}us package={}us",
                record.chunk_index().saturating_sub(1),
                record.is_cpu_chunk,
                t_counter.as_micros(),
                t_shape.as_micros(),
                t_cost.as_micros(),
                t2.elapsed().as_micros()
            );
        }
        Ok(PreparedChunk {
            record,
            prepared,
            cost,
        })
    }
    // The CPU build leaves the shape to `build_ctx`, which picks it from the augmented record
    // it builds anyway.
    #[cfg(not(feature = "cuda"))]
    {
        let _ = (chips, bucket);
        Ok(PreparedChunk { record, cost: 0 })
    }
}

impl PreparedChunk {
    /// Prove this chunk. Consumes self, so the record, its history with it, is released as the
    /// prove pipeline finishes with it.
    pub fn prove(self, prover: &RiscvMachine, verify: bool) -> Proof<Sc> {
        prover.prove_chunk(&self, verify)
    }

    /// [`Self::prove`] with the trace-gen hook of [`RiscvMachine::prove_chunk_hooked`]. Same drop
    /// point: the chunk is released when this returns, exactly as in [`Self::prove`].
    pub fn prove_hooked(
        self,
        prover: &RiscvMachine,
        verify: bool,
        after_tracegen: Option<&(dyn Fn(Vec<Option<usize>>) + Send + Sync)>,
    ) -> Proof<Sc> {
        prover.prove_chunk_hooked(&self, verify, after_tracegen)
    }
}

/// The id of every AIR of the RISCV machine: its position in [`mle_riscv_air_refs`]' list and in
/// the verifying key. The ids are contiguous from zero, and this module is the one place they are
/// written as numbers; `INCLUDED` gives each chip's name its id.
pub mod air_id {
    pub const ADD: usize = 0;
    pub const SUB: usize = 1;
    pub const MUL: usize = 2;
    pub const BITWISE: usize = 3;
    pub const LT: usize = 4;
    pub const SLL: usize = 5;
    pub const SR: usize = 6;
    pub const DIVREM: usize = 7;
    pub const ADDW: usize = 8;
    pub const SUBW: usize = 9;
    pub const CPU: usize = 10;
    pub const MEM_LOCAL: usize = 11;
    pub const MEM_RW: usize = 12;
    pub const SYSCALL_RISCV: usize = 13;
    pub const BYTE: usize = 14;
    pub const PROGRAM: usize = 15;
    pub const MEM_INIT: usize = 16;
    pub const MEM_FINAL: usize = 17;
    pub const GLOBAL: usize = 18;
    // The precompile block: the compute precompiles a deferred chunk carries one kind of, the
    // SHA control siblings, and the precompile chunks' syscall table.
    /// The sliced Keccak permutation.
    pub const KECCAK_PERMUTE: usize = 19;
    pub const SHA_EXTEND: usize = 20;
    pub const SHA_EXTEND_CONTROL: usize = 21;
    pub const SHA_COMPRESS: usize = 22;
    pub const SHA_COMPRESS_CONTROL: usize = 23;
    pub const UINT256_MUL_MOD: usize = 24;
    pub const SECP256K1_ADD: usize = 25;
    pub const SECP256K1_DOUBLE: usize = 26;
    pub const SECP256K1_DECOMPRESS: usize = 27;
    pub const SECP256R1_ADD: usize = 28;
    pub const SECP256R1_DOUBLE: usize = 29;
    pub const SECP256R1_DECOMPRESS: usize = 30;
    pub const BN254_ADD: usize = 31;
    pub const BN254_DOUBLE: usize = 32;
    pub const BLS12381_ADD: usize = 33;
    pub const BLS12381_DOUBLE: usize = 34;
    pub const BLS12381_DECOMPRESS: usize = 35;
    pub const BN254_FP_OP: usize = 36;
    pub const BN254_FP2_ADD_SUB: usize = 37;
    pub const BN254_FP2_MUL: usize = 38;
    pub const BLS381_FP_OP: usize = 39;
    pub const BLS381_FP2_ADD_SUB: usize = 40;
    pub const BLS381_FP2_MUL: usize = 41;
    pub const SECP256K1_FP_OP: usize = 42;
    /// The precompile chunks' syscall table, the last AIR of the precompile block.
    pub const SYSCALL_PRECOMPILE: usize = 43;
    /// First and last AIR of the precompile block.
    pub const PRECOMPILE_FIRST: usize = KECCAK_PERMUTE;
    pub const PRECOMPILE_LAST: usize = SYSCALL_PRECOMPILE;
    /// The dedicated Ecall chip.
    pub const ECALL: usize = 44;
    /// The Keccak control sibling (syscall + memory, one row per permutation).
    pub const KECCAK_CONTROL: usize = 45;
    /// The poseidon2 precompile.
    pub const POSEIDON2_PERMUTE: usize = 46;
    /// The two Ed25519 precompiles, on the RV64 memory layout.
    pub const ED_ADD: usize = 47;
    pub const ED_DECOMPRESS: usize = 48;
    /// The loads and stores whose address is not a multiple of their width.
    pub const MEM_UNALIGNED: usize = 49;
    /// The sliced Keccak chip's two lookup tables (chi rows, xor5 parities) in one
    /// preprocessed AIR, present in Keccak chunks only.
    pub const KECCAK_TABLES: usize = 50;
    /// The BLS12-381 G2 add and double precompiles.
    pub const BLS12381_G2_ADD: usize = 51;
    pub const BLS12381_G2_DOUBLE: usize = 52;
    /// The BLAKE2b rounds precompile: its control chip (syscall + memory, one row per call) and
    /// its round chip (one row per round), appended last so the ids above stay put.
    pub const BLAKE2B_CONTROL: usize = 53;
    pub const BLAKE2B_ROUND: usize = 54;
    /// MEMCPY and MEMSET, proven in the chunk that runs them.
    pub const MEM_COPY: usize = 55;
}

/// Maps brevis chip `name()` → AIR id for the core set. Chips not listed are excluded from both
/// the air list and `complement`.
const INCLUDED: &[(&str, usize)] = &[
    ("Add", air_id::ADD),
    ("Sub", air_id::SUB),
    ("Mul", air_id::MUL),
    ("Bitwise", air_id::BITWISE),
    ("LessThan", air_id::LT),
    ("ShiftLeft", air_id::SLL),
    ("ShiftRight", air_id::SR),
    ("DivRem", air_id::DIVREM),
    ("Addw", air_id::ADDW),
    ("Subw", air_id::SUBW),
    ("Cpu", air_id::CPU),
    ("MemoryLocal", air_id::MEM_LOCAL),
    ("MemoryReadWrite", air_id::MEM_RW),
    ("SyscallRiscv", air_id::SYSCALL_RISCV),
    ("Byte", air_id::BYTE),
    ("Program", air_id::PROGRAM),
    ("MemoryInitialize", air_id::MEM_INIT),
    ("MemoryFinalize", air_id::MEM_FINAL),
    ("Global", air_id::GLOBAL),
    // Compute precompiles (air id == air_refs index). Active on programs that use them (reth);
    // brevis chip `constraints.rs` emit matching BYTE_BUS, so no byte_lookup skip is needed.
    ("KeccakPermute", air_id::KECCAK_PERMUTE),
    ("ShaExtend", air_id::SHA_EXTEND),
    ("ShaExtendControl", air_id::SHA_EXTEND_CONTROL),
    ("ShaCompress", air_id::SHA_COMPRESS),
    ("ShaCompressControl", air_id::SHA_COMPRESS_CONTROL),
    ("Uint256MulMod", air_id::UINT256_MUL_MOD),
    ("Secp256k1AddAssign", air_id::SECP256K1_ADD),
    ("Secp256k1DoubleAssign", air_id::SECP256K1_DOUBLE),
    ("Secp256k1Decompress", air_id::SECP256K1_DECOMPRESS),
    ("Secp256r1AddAssign", air_id::SECP256R1_ADD),
    ("Secp256r1DoubleAssign", air_id::SECP256R1_DOUBLE),
    ("Secp256r1Decompress", air_id::SECP256R1_DECOMPRESS),
    ("Bn254AddAssign", air_id::BN254_ADD),
    ("Bn254DoubleAssign", air_id::BN254_DOUBLE),
    ("Bls12381AddAssign", air_id::BLS12381_ADD),
    ("Bls12381DoubleAssign", air_id::BLS12381_DOUBLE),
    ("Bls12381Decompress", air_id::BLS12381_DECOMPRESS),
    ("Bn254FpOp", air_id::BN254_FP_OP),
    ("Bn254Fp2AddSub", air_id::BN254_FP2_ADD_SUB),
    ("Bn254Fp2Mul", air_id::BN254_FP2_MUL),
    ("Bls381FpOp", air_id::BLS381_FP_OP),
    ("Bls381Fp2AddSub", air_id::BLS381_FP2_ADD_SUB),
    ("Bls381Fp2Mul", air_id::BLS381_FP2_MUL),
    ("Secp256k1FpOp", air_id::SECP256K1_FP_OP),
    ("SyscallPrecompile", air_id::SYSCALL_PRECOMPILE),
    ("Ecall", air_id::ECALL),
    ("KeccakControl", air_id::KECCAK_CONTROL),
    ("Poseidon2Permute", air_id::POSEIDON2_PERMUTE),
    ("EdAddAssign", air_id::ED_ADD),
    ("EdDecompress", air_id::ED_DECOMPRESS),
    ("MemoryUnaligned", air_id::MEM_UNALIGNED),
    ("KeccakTables", air_id::KECCAK_TABLES),
    ("Bls12381G2AddAssign", air_id::BLS12381_G2_ADD),
    ("Bls12381G2DoubleAssign", air_id::BLS12381_G2_DOUBLE),
    ("Blake2bControl", air_id::BLAKE2B_CONTROL),
    ("Blake2bRound", air_id::BLAKE2B_ROUND),
    ("MemoryCopy", air_id::MEM_COPY),
];

/// Chips whose padding rows differ from each other: the sliced KeccakPermute pads with dummy
/// 27-row slots (two permutations each), so its padding leaves cycle with the clock; ShaCompress's device tracegen fills
/// each padding row's octet / round selectors and round constant, an 80-row cycle.
#[cfg(feature = "cuda")]
const PADDING_NOT_CONSTANT: &[&str] = &["KeccakPermute", "ShaCompress"];

pub fn air_id_for(name: &str) -> Option<usize> {
    INCLUDED.iter().find(|(n, _)| *n == name).map(|(_, id)| *id)
}

/// Sets each AIR's prover-only `real_rows` hint to its natural height: the rows past it are the
/// chip's padding rows, which evaluate every interaction to one leaf, so the GKR input stores and
/// computes them once per interaction. Capped at the trace height. An AIR the natural map does not
/// name (the preprocessed tables) keeps `None`, every row real, as does a chip whose padding rows
/// are not one constant row (`PADDING_NOT_CONSTANT`; the GKR input checks the rest and stops
/// trusting an AIR whose padding varies).
#[cfg(feature = "cuda")]
fn mark_real_rows(
    ctx: &mut ProvingContext<Pb>,
    record: &EmulationRecord,
    counter: &crate::instances::preparer::EventCounter,
) {
    let natural = crate::mle::machine::shape::mle_natural_heights_from_counter(record, counter);
    for (id, air_ctx) in ctx.per_trace.iter_mut() {
        let Some((name, _)) = INCLUDED.iter().find(|(_, air)| air == id) else {
            continue;
        };
        if PADDING_NOT_CONSTANT.contains(name) {
            continue;
        }
        if let Some(&rows) = natural.get(*name) {
            air_ctx.real_rows = Some(rows.min(air_ctx.height()));
        }
    }
}

/// Per-AIR log-heights, in `vk.inner.per_air` order, of a shape given as `(chip name, log
/// height)` pairs; `None` for the airs the shape leaves out. The vector form
/// `extract_recursion_vk_layout_from_heights` and [`RiscvMachine::ctx_per_air_log_heights`]
/// speak, so a whitelist shape can be turned into its convert layout without a proof.
pub fn per_air_log_heights_of(shape: &[(&str, usize)], n_airs: usize) -> Vec<Option<usize>> {
    let mut out = vec![None; n_airs];
    for (name, log) in shape {
        let id = air_id_for(name)
            .unwrap_or_else(|| panic!("shape lists `{name}`, which is not in the RISCV air list"));
        out[id] = Some(*log);
    }
    out
}

/// Reverse lookup of [`air_id`]: the chip name for an AIR id (tooling/logging).
pub fn air_name(air_id: usize) -> Option<&'static str> {
    INCLUDED
        .iter()
        .find(|(_, id)| *id == air_id)
        .map(|(n, _)| *n)
}

/// The stacked height the MLE riscv machine runs at, from `MLE_LOG_STACKED_HEIGHT`, defaulting
/// to the production operating point. The catch-all shapes put `Cpu` at 2^23, so a run below 23
/// cannot prove them — a trace taller than the stack does not pack.
///
/// Panics at startup on a value that does not parse or that the riscv preset refuses.
pub fn log_stacked_height_from_env() -> usize {
    let Ok(v) = std::env::var("MLE_LOG_STACKED_HEIGHT") else {
        return DEFAULT_LOG_STACKED_HEIGHT;
    };
    let h: usize = v
        .parse()
        .unwrap_or_else(|_| panic!("MLE_LOG_STACKED_HEIGHT {v:?} is not a stacked height"));
    if let Err(err) = pico_mle_core::config::try_riscv_params_with_128_bits_security(h) {
        panic!(
            "MLE_LOG_STACKED_HEIGHT {h} is not a height the backend can prove (maximum {}): {err}",
            pico_mle_core::config::MAX_RISCV_LOG_STACKED_HEIGHT
        );
    }
    h
}

/// Instructions per chunk, from `CHUNK_SIZE`, defaulting to what the stacked height itself
/// holds (a chunk carries one CPU row per instruction). Setting it lower splits a program into
/// more, smaller chunks WITHOUT lowering the stacked height — which is the only way to get a
/// deep recursion tree out of a workload that would otherwise fit in one chunk, now that the
/// catch-all puts Cpu at the stacked height and a chunk can hold millions of instructions.
pub fn chunk_size_from_env(log_stacked_height: usize) -> u32 {
    let cap = 1u32 << log_stacked_height;
    let n = std::env::var("CHUNK_SIZE")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(cap);
    assert!(
        n > 0 && n <= cap,
        "CHUNK_SIZE must be in 1..=2^{log_stacked_height}, got {n}"
    );
    n
}

/// Default for [`log_stacked_height_from_env`].
pub const DEFAULT_LOG_STACKED_HEIGHT: usize = 23;

/// The air ids a BUCKETED proof of this record will carry, after the same extra-record pass
/// `build_ctx` runs (extra events can activate more chips), sorted ascending. This is the
/// whitelist enumerator's input, so it goes through `bucketed_presence` rather than reading
/// `is_active` directly.
///
/// Shares `augmented_record` and `bucketed_presence` with `build_ctx`, so the enumerator cannot
/// drift from proving reality; the vk-map builder's self-validation is the safety net behind
/// that.
pub fn bucketed_air_ids(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: &EmulationRecord,
) -> Vec<usize> {
    let record = augmented_record(chips, record);
    let mut ids: Vec<usize> = chips
        .iter()
        .filter(|chip| bucketed_presence(chip, &record))
        .filter_map(|chip| air_id_for(&chip.name()))
        .collect();
    ids.sort_unstable();
    ids
}

/// Whether `chip` is present in a BUCKETED proof of `record`: the canonical presence set for the
/// chunk kind, which for a CPU chunk is the whole core family and for a deferred chunk is the
/// event-driven set (see `shape::MLE_CORE_CANONICAL_PRESENCE`). `record` must not carry a shape
/// yet — this is what the shape is built from.
///
/// Single source of truth for the prover (`build_ctx`) and the whitelist enumerator
/// (`bucketed_air_ids`); the two drifting apart is what the vk-map builder's self-validation
/// catches.
fn bucketed_presence(chip: &MetaChip<Kb, RiscvChipType<Kb>>, record: &EmulationRecord) -> bool {
    let name = chip.name();
    if air_id_for(&name).is_none() {
        return false;
    }
    (record.is_cpu_chunk && crate::mle::machine::shape::is_core_canonical(&name))
        || chip.is_active(record)
}

/// AIRs whose preprocessed commitment is *application identity* (varies with the guest program):
/// exactly the program table. Their commitment values are excluded from the lean vk pre-hash
/// preimage (`compute_vk_pre_hash`), making the RISCV vk pre-hash app-independent; the program
/// commitment is bound separately (witnessed + consumed in-circuit; pinned by
/// [`verify_riscv`] / the apex against a trusted value). The byte table ignores the program
/// (machine constant) and stays in the preimage.
pub const RISCV_APP_PREP_AIR_IDS: &[usize] = &[air_id::PROGRAM];

/// The AIRs a RISCV chunk proof must carry: the Global AIR. Its table is the chunk's share of the
/// global LogUp, so a chunk proof without it would keep the chunk's cross-chunk events out of
/// the block's sum. Every keygen of the RISCV air set registers the same ids, since a required
/// AIR changes the verifying key and the transcript.
pub const RISCV_REQUIRED_AIR_IDS: &[usize] = &[air_id::GLOBAL];

/// The program-table preprocessed commitment of a RISCV verifying key — the app-identity
/// commitment excluded from the lean pre-hash. Panics if the vk carries no program table
/// (not a RISCV machine vk).
pub fn riscv_program_commit(
    vk: &MultiStarkVerifyingKey<Sc>,
) -> <Sc as StarkProtocolConfig>::Digest {
    vk.inner.per_air[air_id::PROGRAM]
        .preprocessed_data
        .as_ref()
        .expect("RISCV vk must carry a program-table preprocessed commitment")
        .commit
}

/// Number of chunks [`RiscvMachine::prove`] proves concurrently. A single chunk prover is itself
/// rayon-parallel but leaves a large host underused (reth chunks measured ~30 of 124 busy cores),
/// so proving a few at once fills the machine; the bound caps peak memory (one full proving
/// working set per in-flight chunk). Override with the `PROVE_CONCURRENCY` env var; defaults to
/// [`default_prove_concurrency`].
///
/// Consulted only when the machine was given no explicit [`RiscvMachine::with_concurrency`]: an
/// argument outranks the environment. The recursion proofs after the chunks take the same count
/// on the host ([`recursion_proofs_at_once`]).
fn prove_concurrency() -> usize {
    std::env::var("PROVE_CONCURRENCY")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or_else(default_prove_concurrency)
}

/// [`prove_concurrency`] without `PROVE_CONCURRENCY`: on the host a count taken from its memory
/// and sized for the smallest guest, up to 4 ([`concurrency_for_memory`]); 1 on the GPU.
///
/// [`RiscvMachine::prove`] proves every chunk on the calling thread's card, so on the GPU the bound
/// caps one card's VRAM. `test_mle_e2e` (whitelist on, `--step wrap`, one 32 GiB card):
/// - at 4, reth 18884864 failed 5 of 9 runs with a trace allocation out of memory after 3 chunks;
/// - at 2, reth 18884864 passed 8 of 8, but three corpus blocks (24003183 and 24002464, the
///   heaviest chunks; 24003938, the most chunks) failed 9 of 9, the device pool reaching 29.3 GiB
///   of 31.4;
/// - at 1, those three passed 5 of 5, the pool peaking at 20.8 GiB.
///
/// The multi-card driver runs its own lanes per card and does not read this.
pub fn default_prove_concurrency() -> usize {
    #[cfg(not(feature = "cuda"))]
    {
        concurrency_for_memory(host_memory_bytes())
    }
    #[cfg(feature = "cuda")]
    {
        1
    }
}

/// The chunks a host with `bytes` of memory proves at once when nothing says how many: up to 4,
/// which fills a large host, and fewer on a small one. The count is sized for the smallest
/// guest, not for the guest being proved: 4 GiB for each chunk in flight and 4 GiB for the rest
/// of the run, so one chunk at a time below 12 GiB, two from 12, three from 16, four from 20.
///
/// Fibonacci to the compress proof on 16 threads: a chunk in flight adds about 2 GB (its Global
/// table has 2^22 rows at the default stacked height whatever the guest). The run peaks in its
/// last proof, the compress proof, which is proved alone: near 6 GB after one chunk at a time
/// and under 8 GB after two, when the process still holds more of what the two held. More
/// threads take more: on 124, two at a time peak at 9.4 GB. The SDK's chain tests, which prove
/// small guests too, bring their container to 10.5 GB at two at a time. No run of a small
/// guest with three or four in flight has been measured.
///
/// A chunk full of real rows takes many times a small one's memory and the count does not see
/// it: set the concurrency for such a guest ([`RiscvMachine::with_concurrency`]).
#[cfg(not(feature = "cuda"))]
fn concurrency_for_memory(bytes: u64) -> usize {
    const CHUNK_BYTES: u64 = 4 << 30;
    (bytes / CHUNK_BYTES).saturating_sub(1).clamp(1, 4) as usize
}

/// This host's memory, or its container's limit where there is one.
#[cfg(not(feature = "cuda"))]
fn host_memory_bytes() -> u64 {
    let mut sys = sysinfo::System::new();
    sys.refresh_memory();
    // Where the host's memory cannot be read (no `/proc`), `cgroup_limits` asserts; zero then
    // gives the one-chunk default.
    if sys.total_memory() == 0 {
        return 0;
    }
    sys.cgroup_limits().map_or(sys.total_memory(), |limits| {
        limits.total_memory.min(sys.total_memory())
    })
}

/// An explicit concurrency wins; only its absence consults the environment.
fn resolved_concurrency(explicit: Option<NonZeroUsize>) -> usize {
    explicit.map_or_else(prove_concurrency, |n| n.get())
}

/// How many of `proofs` recursion proofs (the convert leaves, the nodes of a tree layer) a
/// machine proves at once. On the host each in-flight proof holds a working set of its own, as a
/// chunk does, so they take the chunks' setting ([`resolved_concurrency`]): the count the machine
/// was given, else `PROVE_CONCURRENCY`, else the default for the host's memory
/// ([`default_prove_concurrency`]). A `cuda` build proves all of them at once on the calling
/// thread's card, whatever the setting.
pub(crate) fn recursion_proofs_at_once(explicit: Option<NonZeroUsize>, proofs: usize) -> usize {
    #[cfg(not(feature = "cuda"))]
    {
        let _ = proofs;
        resolved_concurrency(explicit)
    }
    #[cfg(feature = "cuda")]
    {
        let _ = explicit;
        proofs.max(1)
    }
}

/// Runs `job` on every item, at most `concurrency` at a time, and returns the results in the
/// items' order. The items go in batches of `concurrency`, each batch in parallel and the
/// batches one after another; `job` is given the item's index. An error ends the run with the
/// batch it is in.
pub(crate) fn par_bounded<I: Send, T: Send, E: Send>(
    items: impl IntoIterator<Item = I>,
    concurrency: usize,
    job: impl Fn(usize, I) -> Result<T, E> + Sync,
) -> Result<Vec<T>, E> {
    assert!(concurrency > 0, "proving needs at least one slot");
    let mut results = Vec::new();
    let mut items = items.into_iter();
    loop {
        let batch: Vec<I> = items.by_ref().take(concurrency).collect();
        if batch.is_empty() {
            break;
        }
        let base = results.len();
        let batch_results: Vec<T> = batch
            .into_par_iter()
            .enumerate()
            .map(|(j, item)| job(base + j, item))
            .collect::<Result<_, E>>()?;
        results.extend(batch_results);
    }
    Ok(results)
}

/// Runs `job` on every record, `concurrency` at a time, each inside the [`ProveSlot`] the stage
/// ledger names it by, and returns the results in record order. `job` is given the record's index
/// and the record as `records` yields it: an owned record is the job's, and drops when the job is
/// done with it rather than with the run.
///
/// [`RiscvMachine::prove`] and [`trace_records`] both run through here, so a record carries the same
/// `record`, `chunk` and lane in a ledger whichever of them wrote it.
fn par_in_prove_slots<R: Borrow<EmulationRecord> + Send, T: Send, E: Send>(
    records: impl IntoIterator<Item = R>,
    concurrency: usize,
    job: impl Fn(usize, R) -> Result<T, E> + Sync,
) -> Result<Vec<T>, E> {
    assert!(concurrency > 0, "proving needs at least one slot");
    let records: Vec<R> = records.into_iter().collect();
    // The CPU chunk each record is, counted in proving order, which is chunk order: the stage
    // ledger names a chunk by the same index on both sides of the run.
    let mut cpu_chunks = 0u64;
    let chunk_of: Vec<Option<u64>> = records
        .iter()
        .map(|record| {
            record.borrow().is_cpu_chunk.then(|| {
                cpu_chunks += 1;
                cpu_chunks - 1
            })
        })
        .collect();
    // A record's slot is its place in its batch, and the batches are `concurrency` long.
    par_bounded(records, concurrency, |idx, record| {
        let slot = ProveSlot {
            record: idx as u64,
            chunk: chunk_of[idx],
            slot: idx % concurrency,
        };
        ledger::with_prove_slot(slot, || job(idx, record))
    })
}

/// The machine's params-free constraint dump: one line per AIR plus an overall digest, covering
/// constraints, interactions, column widths, public-value counts and degrees, and nothing that
/// depends on the operating point.
///
/// Shared by `examples/mle_constraint_dump.rs` (which writes the artifact) and the
/// `riscv_constraint_parity` gate (which reproduces it), so the pinned value and the tool that
/// produces it cannot drift apart.
///
/// Keygen only — the constraint DAG is already in the vk, so this needs no proving and no GPU. It
/// also needs no ELF: the program table feeds only the preprocessed commitment and its geometry,
/// both excluded from the digest, so a one-instruction program suffices (`Program::default()` is
/// rejected by the program table's trace generator). `bucket` likewise cannot move the result,
/// which is what makes the artifact workload-independent.
pub fn riscv_constraint_dump(bucket: bool) -> String {
    use pico_mle_core::{
        config::riscv_params_with_128_bits_security, keygen::compute_constraint_dump,
    };

    // Any operating point works: the dump excludes `SystemParams` and everything derived from it.
    let engine: Engine = StarkEngine::new(riscv_params_with_128_bits_security(22));
    let program = Program {
        instructions: vec![crate::compiler::riscv::instruction::Instruction::new(
            crate::compiler::riscv::opcode::Opcode::ADD,
            0,
            0,
            0,
            false,
            false,
        )]
        .into(),
        pc_start: 0,
        pc_base: 0,
        memory_image: Default::default(),
        preprocessed_shape: None,
        profiled_functions: Default::default(),
    };
    let airs = mle_riscv_air_refs(Arc::new(program), bucket);
    let names: Vec<String> = airs.iter().map(|a| a.name()).collect();
    let (_, vk) = engine.keygen_with_app_prep_and_required(
        &airs,
        RISCV_APP_PREP_AIR_IDS,
        RISCV_REQUIRED_AIR_IDS,
    );
    compute_constraint_dump(engine.config(), &vk.inner, &names).render()
}

/// Ordered RISCV air list for keygen/prove. `program` is the ELF (needed by the `ProgramChip`
/// preprocessed table; ignored by `ByteChip`). Only the AIRs in [`RISCV_APP_PREP_AIR_IDS`] read
/// the program; `keygen_reusing` relies on it.
pub fn mle_riscv_air_refs(program: Arc<Program>, bucket: bool) -> Vec<AirRef<Sc>> {
    // Coarse-bucket the program table so the vk's preprocessed GEOMETRY is app-independent
    // (see `shape`) — whitelist mode only; without it the natural program size keeps proofs
    // small and the vk per-app (the commitment VALUE is app identity either way).
    let program = if bucket {
        crate::mle::machine::shape::with_mle_preprocessed_shape(program)
    } else {
        program
    };
    // One AIR per `INCLUDED` row, in `air_id` order: the AIR at position `i` is the chip
    // `INCLUDED[i]` names.
    vec![
        Arc::new(AddChip::<Kb>::default()) as AirRef<Sc>,
        Arc::new(SubChip::<Kb>::default()),
        Arc::new(MulChip::<Kb>::default()),
        Arc::new(BitwiseChip::<Kb>::default()),
        Arc::new(LtChip::<Kb>::default()),
        Arc::new(SLLChip::<Kb>::default()),
        Arc::new(ShiftRightChip::<Kb>::default()),
        Arc::new(DivRemChip::<Kb>::default()),
        Arc::new(AddwChip::<Kb>::default()),
        Arc::new(SubwChip::<Kb>::default()),
        Arc::new(CpuChip::<Kb>::default()),
        Arc::new(MemoryLocalChip::<Kb>::default()),
        Arc::new(MemoryReadWriteChip::<Kb>::default()),
        Arc::new(SyscallChip::<Kb>::new(SyscallChunkKind::Riscv)),
        Arc::new(PrepAir::new(ByteChip::<Kb>::default(), program.clone())),
        Arc::new(PrepAir::new(ProgramChip::<Kb>::default(), program)),
        Arc::new(MemoryInitializeFinalizeChip::<Kb>::new(
            MemoryChipType::Initialize,
        )),
        Arc::new(MemoryInitializeFinalizeChip::<Kb>::new(
            MemoryChipType::Finalize,
        )),
        Arc::new(GlobalAir::<Kb>::default()),
        // Compute precompiles: present in the verifying key. They activate on programs that
        // use them (omitted from a proof as optional AIRs when the chunk has no such events).
        // The sliced lookup layout under the `KeccakPermute` name (two permutations per
        // 27-row slot).
        Arc::new(crate::chips::precompiles::keccak256::KeccakSlicedChip::<Kb>::default()),
        Arc::new(ShaExtendChip::<Kb>::default()),
        Arc::new(ShaExtendControlChip::<Kb>::default()),
        Arc::new(ShaCompressChip::<Kb>::default()),
        Arc::new(ShaCompressControlChip::<Kb>::default()),
        Arc::new(Uint256MulChip::<Kb>::default()),
        Arc::new(WeierstrassAddAssignChip::<Kb, Secp256k1>::default()),
        Arc::new(WeierstrassDoubleAssignChip::<Kb, Secp256k1>::default()),
        Arc::new(WeierstrassDecompressChip::<Kb, Secp256k1>::default()),
        Arc::new(WeierstrassAddAssignChip::<Kb, Secp256r1>::default()),
        Arc::new(WeierstrassDoubleAssignChip::<Kb, Secp256r1>::default()),
        Arc::new(WeierstrassDecompressChip::<Kb, Secp256r1>::default()),
        Arc::new(WeierstrassAddAssignChip::<Kb, Bn254>::default()),
        Arc::new(WeierstrassDoubleAssignChip::<Kb, Bn254>::default()),
        Arc::new(WeierstrassAddAssignChip::<Kb, Bls12381>::default()),
        Arc::new(WeierstrassDoubleAssignChip::<Kb, Bls12381>::default()),
        Arc::new(WeierstrassDecompressChip::<Kb, Bls12381>::default()),
        Arc::new(FpOpChip::<Kb, Bn254BaseField>::default()),
        Arc::new(Fp2AddSubChip::<Kb, Bn254BaseField>::default()),
        Arc::new(Fp2MulChip::<Kb, Bn254BaseField>::default()),
        Arc::new(FpOpChip::<Kb, Bls381BaseField>::default()),
        Arc::new(Fp2AddSubChip::<Kb, Bls381BaseField>::default()),
        Arc::new(Fp2MulChip::<Kb, Bls381BaseField>::default()),
        Arc::new(FpOpChip::<Kb, Secp256k1BaseField>::default()),
        // The precompile chunks' syscall table.
        Arc::new(SyscallChip::<Kb>::new(SyscallChunkKind::Precompile)),
        Arc::new(EcallChip::<Kb>::default()),
        Arc::new(KeccakControlChip::<Kb>::default()),
        Arc::new(FieldSpecificPrecompilePoseidon2Chip::<Kb>::default()),
        Arc::new(EdAddAssignChip::<Kb, Ed25519>::default()),
        Arc::new(EdDecompressChip::<Kb, Ed25519Parameters>::default()),
        Arc::new(MemoryUnalignedChip::<Kb>::default()),
        Arc::new(crate::chips::precompiles::keccak256::KeccakTables::<Kb>::default()),
        Arc::new(Bls12381G2AddChip::<Kb>::default()),
        Arc::new(Bls12381G2DoubleChip::<Kb>::default()),
        Arc::new(Blake2bControlChip::<Kb>::default()),
        Arc::new(Blake2bRoundChip::<Kb>::default()),
        Arc::new(MemoryCopyChip::<Kb>::default()),
    ]
}

/// What one RISCV emulation produced.
pub struct EmulationOutput {
    /// Every record the run emitted, in emission order: one per chunk, followed by the records the
    /// deferred split emits once the guest halts. Not a chunk count — see [`Self::chunks`].
    pub records: Vec<EmulationRecord>,
    /// How many chunks the run took.
    pub chunks: u32,
    /// The bytes the guest committed, in commit order.
    pub committed_bytes: Vec<u8>,
    /// The emulator's final global clock.
    pub cycles: u64,
    /// One per `emulate_batch` call, in order — carrying that batch's `cycle_tracker` and
    /// `host_cycle_estimator` when `opts` asked for them.
    pub reports: Vec<EmulationReport>,
}

impl std::fmt::Debug for EmulationOutput {
    /// Lengths only: `records` holds every event of the run, which at reth scale is gigabytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmulationOutput")
            .field("records", &format_args!("{} record(s)", self.records.len()))
            .field("chunks", &self.chunks)
            .field(
                "committed_bytes",
                &format_args!("{} byte(s)", self.committed_bytes.len()),
            )
            .field("cycles", &self.cycles)
            .field("reports", &format_args!("{} report(s)", self.reports.len()))
            .finish()
    }
}

/// Why a RISCV emulation produced no [`EmulationOutput`].
#[derive(Debug, thiserror::Error)]
pub enum EmulateError {
    /// `snapshot_main` picks the emulator for `emulate_snapshot_pipeline`'s snapshot thread, which
    /// this path does not run. Ignoring it would run the interpreter and report success.
    #[error("emulate_with_opts drives one RiscvEmulator and cannot honour snapshot_main = {0:?}")]
    UnsupportedSnapshotMain(SnapshotMainMode),
    /// `replay_workers` picks the emulator for `emulate_snapshot_pipeline`'s replay workers, which
    /// this path does not run, for the same reason.
    #[error("emulate_with_opts drives one RiscvEmulator and cannot honour replay_workers = {0:?}")]
    UnsupportedReplayWorkers(ReplayWorkers),
    /// The snapshot pipeline splits the deferred pool once per chunk, so it runs one chunk per
    /// batch.
    #[error("emulate_with_pipeline needs chunk_batch_size = 1, not {0}")]
    UnsupportedChunkBatchSize(u32),
    /// `snapshot_main = Aot` with no AOT code to run: the `aot-emulator` feature is off, or no
    /// AOT program is registered.
    #[error("snapshot_main = Aot, but no AOT program is registered in this process")]
    AotUnavailable,
    /// The emulation itself failed — a guest fault, a limit in `opts`, or, on the pipeline, a
    /// worker count or a memory pool the machine cannot run it with.
    #[error(transparent)]
    Emulation(#[from] EmulationError),
}

/// Emulate to completion under `opts`, reading no environment variable of its own. Each CPU chunk's
/// record carries its execution history.
///
/// `EmulatorOpts::default` reads `CHUNK_SIZE` and `CHUNK_BATCH_SIZE`, and
/// `EmulatorOpts::from_env_chunk_size` reads the first of those; a caller needing a determined
/// proof shape states the fields rather than starting from either.
///
/// The chunk size and the caller's `log_stacked_height` are one decision: a chunk holds one CPU row
/// per instruction, so a full chunk of `2^n` instructions needs a stacked height of at least `n`.
///
/// Every record is held until the caller drops the output, so this lifts the process's bound on
/// records held at once while it runs ([`unbounded_scope`]); [`emulate_with_opts_streaming`] streams
/// instead, and lifts it the same way, since its caller may still hold what it is handed.
pub fn emulate_with_opts(
    program: Arc<Program>,
    stdin: &EmulatorStdin,
    opts: EmulatorOpts,
) -> Result<EmulationOutput, EmulateError> {
    let mut records = Vec::new();
    let output = emulate_with_opts_streaming(program, stdin, opts, |record| records.push(record))?;
    Ok(EmulationOutput { records, ..output })
}

/// [`emulate_with_opts`], each record handed to `handle_record` in emission order as the emulator
/// returns it, so a caller that reduces records never holds a run whole. The output's `records`
/// is empty.
pub fn emulate_with_opts_streaming(
    program: Arc<Program>,
    stdin: &EmulatorStdin,
    opts: EmulatorOpts,
    mut handle_record: impl FnMut(EmulationRecord),
) -> Result<EmulationOutput, EmulateError> {
    if opts.snapshot_main != SnapshotMainMode::Interpreter {
        return Err(EmulateError::UnsupportedSnapshotMain(opts.snapshot_main));
    }
    if opts.replay_workers != ReplayWorkers::Interpreter {
        return Err(EmulateError::UnsupportedReplayWorkers(opts.replay_workers));
    }
    let _unbounded = unbounded_scope();
    let final_pvs_state = Arc::new(RecordFinalPvsState::default());
    let mut emulator = RiscvEmulator::new_single::<Kb>(program, final_pvs_state, opts);
    emulator.write_stdin(stdin);
    let mut reports = Vec::new();
    loop {
        let report = emulator.emulate_batch(&mut handle_record)?;
        let done = report.done;
        reports.push(report);
        if done {
            break;
        }
    }
    Ok(EmulationOutput {
        records: Vec::new(),
        chunks: emulator.state.current_chunk,
        committed_bytes: std::mem::take(&mut emulator.state.public_values_stream),
        cycles: emulator.state.global_clk,
        reports,
    })
}

/// [`emulate_with_opts`] through the snapshot pipeline: one snapshot thread, running the
/// interpreter or AOT code as `opts.snapshot_main` says, and `workers` workers replaying its
/// snapshots into the records, interpreters or the AOT core as `opts.replay_workers` says. A run [`check_pipeline`](crate::proverchain::riscv::check_pipeline)
/// refuses is refused before anything runs, and `NUM_THREADS` does not size the pipeline. The AOT snapshot thread still
/// reads it, with `PROVER_COUNT` and `MLE_SPLIT_REPLAY`, to decide whether to cut a chunk's replay
/// into segments (`emulator::aot::split_segments`); the workers fold those back into one record.
///
/// The output is filled as `emulate_with_opts` fills it: the records in chunk order, the reports
/// sorted by `start_chunk` (the workers finish out of order), `chunks` counting the CPU-chunk
/// records, and `cycles` the snapshot thread's count.
///
/// Both paths split the deferred pool after every chunk, so they emit the same records in the same
/// order. A tail record's `start_pc` is read from the last CPU chunk's `next_pc` here and from the
/// emulator's `pc` there, and both name the instruction after the last one emulated.
pub fn emulate_with_pipeline(
    program: Arc<Program>,
    stdin: &EmulatorStdin,
    opts: EmulatorOpts,
    workers: NonZeroUsize,
) -> Result<EmulationOutput, EmulateError> {
    let mut records = Vec::new();
    let output = emulate_with_pipeline_streaming(program, stdin, opts, workers, |record| {
        records.push(record)
    })?;
    Ok(EmulationOutput { records, ..output })
}

/// [`emulate_with_pipeline`], each record handed to `handle_record` in chunk order as the
/// pipeline's sequencer hands it on; the output's `records` is empty. The sequencer calls it under
/// the deferred-state lock a worker takes to hand back a replayed record, so a slow
/// `handle_record` holds the replays back rather than letting their records queue. Its caller may
/// still hold what it is handed, so it lifts the bound on records held at once as
/// [`emulate_with_opts`] does.
pub fn emulate_with_pipeline_streaming(
    program: Arc<Program>,
    stdin: &EmulatorStdin,
    opts: EmulatorOpts,
    workers: NonZeroUsize,
    handle_record: impl FnMut(EmulationRecord) + Send,
) -> Result<EmulationOutput, EmulateError> {
    if opts.chunk_batch_size != 1 {
        return Err(EmulateError::UnsupportedChunkBatchSize(
            opts.chunk_batch_size,
        ));
    }
    #[cfg(feature = "aot-emulator")]
    let aot_ready = crate::emulator::aot::is_aot_factory_registered();
    #[cfg(not(feature = "aot-emulator"))]
    let aot_ready = false;
    if opts.snapshot_main == SnapshotMainMode::Aot && !aot_ready {
        return Err(EmulateError::AotUnavailable);
    }
    let _unbounded = unbounded_scope();
    let witness = ProvingWitness::<KoalaBearPoseidon2, RiscvChipType<Kb>> {
        program: Some(program),
        vk_root: None,
        stdin: Some(stdin.clone()),
        config: None,
        opts: Some(opts),
        records: Vec::new(),
    };
    // Only the sequencer calls it, a record at a time, so the lock is never contended.
    let handler = Mutex::new((handle_record, 0u32));
    // The pipeline makes the same check before it starts a thread; made here too, so a run it
    // refuses opens no window and records nothing.
    check_pipeline(workers, &opts)?;
    // The window's emulation ends when the pipeline returns or unwinds; the prove stages that
    // follow stay in the same ledger run, which a failed emulation ends.
    let window = ledger::open_window(
        Instant::now(),
        match opts.snapshot_main {
            SnapshotMainMode::Aot => "aot",
            SnapshotMainMode::Interpreter => "interpreter",
        },
        match opts.replay_workers {
            ReplayWorkers::Aot => "aot",
            ReplayWorkers::Interpreter => "interpreter",
        },
        workers.get(),
    );
    let piped = emulate_snapshot_pipeline_with(
        &witness,
        workers,
        DeferredSplit::AfterEveryChunk,
        |record, _done| {
            let mut handler = handler.lock().unwrap_or_else(PoisonError::into_inner);
            let (handle_record, chunks) = &mut *handler;
            *chunks += u32::from(record.is_cpu_chunk);
            handle_record(record);
        },
    );
    drop(window);
    let (mut reports, cycles, committed_bytes) = piped.inspect_err(|_| ledger::close_window())?;
    reports.sort_by_key(|report| report.start_chunk);
    let (_, chunks) = handler.into_inner().unwrap_or_else(PoisonError::into_inner);
    Ok(EmulationOutput {
        records: Vec::new(),
        chunks,
        committed_bytes,
        cycles,
        reports,
    })
}

/// [`emulate_with_pipeline`] for a caller that needs what the run did, not its witness: each record
/// goes to `on_record` and is dropped. `records` comes back empty; `chunks`, `cycles`,
/// `committed_bytes` and `reports` are [`emulate_with_pipeline`]'s.
pub fn execute_with_pipeline(
    program: Arc<Program>,
    stdin: &EmulatorStdin,
    opts: EmulatorOpts,
    workers: NonZeroUsize,
    on_record: impl Fn(&EmulationRecord) + Send + Sync,
) -> Result<EmulationOutput, EmulateError> {
    emulate_with_pipeline_streaming(program, stdin, opts, workers, |record| on_record(&record))
}

/// The chunk [`emulate`] takes at most when neither its caller nor `CHUNK_SIZE` names one: the
/// stacked height of 22 its callers check records against holds it.
pub const DEFAULT_MAX_CHUNK_SIZE: u32 = 1 << 22;

/// Emulate the program to completion, collecting one [`EmulationRecord`] per chunk.
///
/// `chunk_size` and the caller's `log_stacked_height` are one decision: a chunk holds one CPU row
/// per instruction, so a full chunk of `2^n` instructions needs a stacked height of at least `n`.
/// `None` takes the emulator's RAM-derived default, at most [`DEFAULT_MAX_CHUNK_SIZE`], which then
/// decides the proof shape; `CHUNK_SIZE` wins over both.
pub fn emulate(
    program: Arc<Program>,
    stdin: EmulatorStdin,
    chunk_size: Option<u32>,
) -> Vec<EmulationRecord> {
    emulate_with_committed_bytes(program, stdin, chunk_size).0
}

/// [`emulate`], also returning the bytes the guest committed: the preimage of the
/// `committed_value_digest` its proof carries, and what an on-chain verifier is called with.
pub fn emulate_with_committed_bytes(
    program: Arc<Program>,
    stdin: EmulatorStdin,
    chunk_size: Option<u32>,
) -> (Vec<EmulationRecord>, Vec<u8>) {
    let mut records = Vec::new();
    let committed = emulate_each(program, stdin, chunk_size, |r| records.push(r));
    (records, committed)
}

/// [`emulate`], handing each record to `on_record` as the emulator yields it instead of collecting
/// them, and returning the committed bytes. In a process that bounds the records it holds at once,
/// a chunk record holds its place under the bound until it is dropped, so a run with more chunks
/// than the bound blocks in [`emulate`] unless the caller lifted it ([`unbounded_scope`]);
/// here it does not, as long as `on_record` drops what it is given.
pub fn emulate_each(
    program: Arc<Program>,
    stdin: EmulatorStdin,
    chunk_size: Option<u32>,
    mut on_record: impl FnMut(EmulationRecord),
) -> Vec<u8> {
    // Through `CHUNK_SIZE`, which `EmulatorOpts::default` derives the cycle limit from too, unless
    // the variable names a size already.
    let named = std::env::var_os("CHUNK_SIZE").is_some();
    if let (Some(n), false) = (chunk_size, named) {
        std::env::set_var("CHUNK_SIZE", n.to_string());
    }
    let mut opts = EmulatorOpts::default();
    if chunk_size.is_none() && !named {
        opts.chunk_size = opts.chunk_size.min(DEFAULT_MAX_CHUNK_SIZE);
    }
    let final_pvs_state = Arc::new(RecordFinalPvsState::default());
    let mut emulator = RiscvEmulator::new_single::<Kb>(program, final_pvs_state, opts);
    emulator.write_stdin(&stdin);
    loop {
        let report = emulator
            .emulate_batch(&mut |r| on_record(r))
            .expect("emulate_batch failed");
        if report.done {
            break;
        }
    }
    std::mem::take(&mut emulator.state.public_values_stream)
}

/// RISCV public values for a chunk: `(pvs_riscv, pvs_max)`. Cpu and Ecall read the first
/// `RISCV_NUM_PVS`; MemInit / MemFinal / GLOBAL read the `MAX_NUM_PVS`-padded array (the tail is
/// recursion-padding, zero here). Shared by the host [`build_ctx`] and GPU [`build_ctx_gpu`] paths.
fn pvs_for_record(record: &EmulationRecord) -> (Vec<Kb>, Vec<Kb>) {
    pvs_from_raw(record.public_values::<Kb>())
}

fn pvs_from_raw(raw_pvs: Vec<Kb>) -> (Vec<Kb>, Vec<Kb>) {
    let pvs_riscv: Vec<Kb> = raw_pvs.iter().copied().take(RISCV_NUM_PVS).collect();
    let mut pvs_max = raw_pvs;
    pvs_max.resize(MAX_NUM_PVS, Kb::ZERO);
    (pvs_riscv, pvs_max)
}

/// The record tracegen actually reads: the emulator's, plus every active chip's `extra_record`
/// output appended back in.
///
/// A chip's `extra_record` can raise events another chip's trace is built from -- byte lookups
/// most of all, but ALU events too -- so the emulator's raw counts UNDER-report what the traces
/// will hold. Sizing a shape from them hands the prover a shape its own trace overflows, which
/// is why the shape is chosen from this record rather than from the one the emulator returned.
pub fn augmented_record(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: &EmulationRecord,
) -> EmulationRecord {
    let t_clone = ledger::ProveMark::now();
    let record = record.clone();
    if ledger::in_prove_slot() {
        ledger::prove_stage("prove.augment.clone", t_clone, || {
            augment_clone_facts(&record)
        });
    }
    augment_record(chips, record)
}

/// The `prove.augment.clone` line's facts. `trace_source` is null on a record without a history,
/// as a deferred record is; `perf/ledger/trace_digest.py` fails a CPU chunk whose line does not
/// name the history.
fn augment_clone_facts(record: &EmulationRecord) -> serde_json::Value {
    let history = record.history.as_ref();
    json!({
        "record_bytes": record_bytes(record),
        "trace_source": history.map(|_| "history"),
        "history_bytes": history.map(ExecutionHistory::bytes),
        "history_steps": history.map(|history| history.steps.len()),
        "history_accesses": history.map(|history| history.reads.len() + history.writes.len()),
        "history_reads": history.map(|history| history.reads.len()),
        "history_writes": history.map(|history| history.writes.len()),
        "history_operand_exceptions": history.map(|history| history.operand_exceptions.len()),
        "history_table_bytes": history.map(|history| {
            history
                .table_bytes()
                .into_iter()
                .map(|(table, bytes)| (table.to_string(), json!(bytes)))
                .collect::<serde_json::Map<String, serde_json::Value>>()
        }),
        "streams": { "add_events": record.add_events.len() },
    })
}

/// [`augmented_record`] on a record the caller gives up, without the clone.
pub fn augment_record(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    mut record: EmulationRecord,
) -> EmulationRecord {
    let logged = ledger::in_prove_slot();
    for chip in chips.iter() {
        if air_id_for(&chip.name()).is_none() {
            continue;
        }
        if chip.is_active(&record) {
            let t_chip = ledger::ProveMark::now();
            let mut extra = EmulationRecord::default();
            chip.extra_record(&record, &mut extra);
            let added = logged.then(|| {
                let streams: serde_json::Map<String, serde_json::Value> = record_counts(&extra)
                    .into_iter()
                    .filter(|&(_, len)| len > 0)
                    .map(|(stream, len)| (stream.to_string(), json!(len)))
                    .collect();
                json!({ "events_added": streams, "bytes_added": record_bytes(&extra) })
            });
            record.append(&mut extra);
            if let Some(facts) = added {
                ledger::prove_stage(&format!("prove.augment.{}", chip.name()), t_chip, || facts);
            }
        }
    }
    record
}

/// The main-trace rows each AIR of `record` fills at natural heights (`verify_keys(false)`), as
/// `(air id, rows)` in chip order: what `generate_main` writes before padding, after the same
/// extra-record pass [`build_ctx`] runs. Counts events; generates no trace. The byte table is
/// always its full `NUM_ROWS`, the program table one row per instruction.
pub fn natural_air_rows(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: EmulationRecord,
) -> Vec<(usize, usize)> {
    let record = augment_record(chips, record);
    let natural = crate::mle::machine::shape::mle_natural_heights(&record);
    chips
        .iter()
        .filter(|chip| chip.is_active(&record))
        .filter_map(|chip| {
            let name = chip.name();
            let id = air_id_for(&name)?;
            let rows = match id {
                air_id::BYTE => crate::chips::chips::byte::traces::NUM_ROWS,
                air_id::PROGRAM => record.program.instructions.len(),
                _ => natural.get(&name).copied().unwrap_or(0),
            };
            Some((id, rows))
        })
        .collect()
}

/// Build the proving context of one record: the extra-record pass first (as
/// `Machine::complement_record` would, so synthetic ALU events and byte lookups are populated),
/// then, in whitelist mode, the shape the record proves under, then each included active chip's
/// `generate_main`. Excluded chips never run, so they contribute no orphan `byte_lookups`.
pub fn build_ctx(
    // Used only for the `ChipBehavior` methods; the FRI parts are dead. See `RiscvMachine::new`.
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: &EmulationRecord,
    bucket: bool,
) -> ProvingContext<HostPb> {
    build_ctx_augmented(chips, augmented_record(chips, record), bucket)
}

/// [`build_ctx`] on a record the caller gives up: the extra-record pass runs on the record itself
/// ([`augment_record`]), so nothing is copied and no `prove.augment.clone` line is written.
pub fn build_ctx_owned(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: EmulationRecord,
    bucket: bool,
) -> ProvingContext<HostPb> {
    build_ctx_augmented(chips, augment_record(chips, record), bucket)
}

/// [`build_ctx`] over a record [`augmented_record`] or [`augment_record`] already returned, for a
/// caller that also reads the augmented events.
pub fn build_ctx_augmented(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    mut record: EmulationRecord,
    bucket: bool,
) -> ProvingContext<HostPb> {
    // Coarse-bucket normalization (see `shape`), whitelist mode only. The shape fixes both
    // halves of a chunk's proof shape: every chip in it pads to its bucket height, and the chip
    // set itself is the canonical presence set for the chunk kind rather than the set the
    // chunk's events happen to activate. A CPU chunk therefore declares the whole core family
    // (`MLE_CORE_CANONICAL_PRESENCE`), event-free members included; a deferred chunk keeps its
    // event-driven set, which already depends only on the chunk kind. `is_active` is evaluated
    // here BEFORE the shape is set, so it takes its event-driven branch — the bootstrap the
    // shape is then built from.
    if !bucket {
        assert!(
            record.shape.is_none(),
            "record already carries a shape; the FRI shape system and the MLE bucket must not mix"
        );
        // Dev mode proves at natural heights: no shape is chosen, by design.
        if let Some(slot) = ledger::in_prove_slot()
            .then(ledger::current_prove_slot)
            .flatten()
        {
            ledger::skipped("prove.shape", slot.at(), slot.lane());
        }
        return build_ctx_inner(chips, &record);
    }
    // A record that reached the GPU path already carries the shape `shape_record` chose for it;
    // choose it here otherwise (the CPU path, and the trace-compare probe).
    if record.shape.is_none() {
        record.shape =
            Some(select_shape_for_augmented(chips, &record).unwrap_or_else(|e| panic!("{e}")));
    }
    build_ctx_inner(chips, &record)
}

/// The whitelist shape of an ALREADY AUGMENTED record (see [`augmented_record`]): the presence
/// set by [`bucketed_presence`], the natural heights, then the ladder / enumeration match.
fn select_shape_for_augmented(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: &EmulationRecord,
) -> Result<crate::instances::compiler::shapes::riscv_shape::RiscvPadShape, CatchAllShape> {
    let t_shape = ledger::ProveMark::now();
    let natural = crate::mle::machine::shape::mle_natural_heights(record);
    shape_of(chips, record, &natural, t_shape)
}

/// `SHAPE_PROBE_NATURAL=1`: one line per chunk with the natural (event-driven) log-heights, in
/// the format `mle_shape_probe` prints -- `[shape] chunk=<i> <air_id>:<log2> ...` over the airs
/// the chunk activates, plus the Byte and Program tables -- so a ladder can be fitted from a
/// pipeline run instead of a host emulation of every block.
#[cfg(feature = "cuda")]
fn log_natural_shape_probe(
    record: &EmulationRecord,
    counter: &crate::instances::preparer::EventCounter,
) {
    use crate::emulator::record::RecordBehavior;
    // Trace heights, as the probe prints them: a trace never goes below 2^l_skip rows.
    let l_skip = crate::mle::machine::shape::MLE_MIN_LOG_HEIGHT as u32;
    let log2 =
        |rows: usize| (usize::BITS - rows.next_power_of_two().leading_zeros() - 1).max(l_skip);
    let mut cells: Vec<(usize, u32)> =
        crate::mle::machine::shape::mle_natural_heights_from_counter(record, counter)
            .into_iter()
            .filter(|(_, rows)| *rows > 0)
            .filter_map(|(name, rows)| air_id_for(&name).map(|id| (id, log2(rows))))
            .collect();
    cells.push((
        air_id::BYTE,
        log2(crate::chips::chips::byte::traces::NUM_ROWS),
    ));
    cells.push((
        air_id::PROGRAM,
        log2(record.program.instructions.len().max(1)),
    ));
    cells.sort_unstable();
    let cells: Vec<String> = cells
        .iter()
        .map(|(id, log)| format!("{id}:{log}"))
        .collect();
    // The emulator numbers chunks from 1; the probe and the per-chunk bench lines count from 0.
    tracing::info!(
        "[shape] chunk={} {}",
        record.chunk_index().saturating_sub(1),
        cells.join(" ")
    );
}

/// The whitelist shape of a chunk from the GPU preparer's event counter (see
/// [`crate::mle::machine::shape::mle_natural_heights_from_counter`]). Presence is read off the
/// raw record: the canonical core set covers every chip an extra-record pass could activate in a
/// core chunk, and the chips extra-record output feeds elsewhere (Global, Byte, Program) are
/// unconditionally active.
#[cfg(feature = "cuda")]
fn select_shape_from_counter(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: &EmulationRecord,
    counter: &crate::instances::preparer::EventCounter,
) -> Result<crate::instances::compiler::shapes::riscv_shape::RiscvPadShape, CatchAllShape> {
    let t_shape = ledger::ProveMark::now();
    let natural = crate::mle::machine::shape::mle_natural_heights_from_counter(record, counter);
    shape_of(chips, record, &natural, t_shape)
}

/// A core chunk whose events fit no ladder class, so it selects the catch-all whitelist shape.
/// That shape pads to m = 31: a 64 GiB GKR leaf buffer no card holds, and hundreds of GB of host
/// memory on the CPU. Both provers refuse such a chunk rather than run out of memory on it.
#[derive(Clone, Debug, thiserror::Error)]
#[error(
    "chunk {chunk} selects the catch-all whitelist shape (m = 31), which is too large to prove; \
     natural heights: {natural}"
)]
pub struct CatchAllShape {
    /// The chunk's 1-based index, as the emulator numbers it.
    pub chunk: usize,
    /// The chunk's natural heights, `name=rows` per chip.
    pub natural: String,
}

/// Whether the catch-all is refused. Always on a GPU build; on the CPU only without
/// `MLE_FORCE_CATCH_ALL=1`, the switch a gate sets to prove the catch-all on purpose.
fn refuses_catch_all() -> bool {
    cfg!(feature = "cuda") || !std::env::var("MLE_FORCE_CATCH_ALL").is_ok_and(|v| v == "1")
}

/// Presence from the record, the ladder / enumeration match on `natural`, and the catch-all
/// refusal. `t_shape` is where the caller started deriving `natural`: the `prove.shape` stage
/// brackets that derivation and the match together, as the host path does.
fn shape_of(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: &EmulationRecord,
    natural: &std::collections::BTreeMap<String, usize>,
    t_shape: ledger::ProveMark,
) -> Result<crate::instances::compiler::shapes::riscv_shape::RiscvPadShape, CatchAllShape> {
    let present: Vec<String> = chips
        .iter()
        .filter(|chip| bucketed_presence(chip, record))
        .map(|chip| chip.name())
        .collect();
    let selected =
        crate::mle::machine::shape::select_riscv_shape(&present, natural, record.is_cpu_chunk);
    if record.is_cpu_chunk
        && crate::mle::machine::shape::is_core_catch_all(&selected)
        && refuses_catch_all()
    {
        return Err(CatchAllShape {
            chunk: record.chunk_index(),
            natural: natural
                .iter()
                .map(|(name, rows)| format!("{name}={rows}"))
                .collect::<Vec<_>>()
                .join(" "),
        });
    }
    if ledger::in_prove_slot() {
        ledger::prove_stage("prove.shape", t_shape, || {
            json!({
                "present": present.len(),
                "natural": natural,
                "selected": selected.iter().cloned().collect::<BTreeMap<_, _>>(),
            })
        });
    }
    Ok(
        crate::instances::compiler::shapes::riscv_shape::RiscvPadShape {
            inner: selected.into_iter().collect(),
        },
    )
}

/// Whitelist mode: pin the record's proof shape before it is packaged for the GPU. The device
/// trace generator pads every chip to `record.shape` and, with the shape set, generates the
/// chips the shape lists even when they have no events (`BaseProver::gpu_generate_extra_record_and_main`),
/// so setting it here is what makes a GPU-proved chunk take a whitelist shape. Idempotent on a
/// record that already carries a shape.
pub fn shape_record(chips: &[MetaChip<Kb, RiscvChipType<Kb>>], record: &mut EmulationRecord) {
    if record.shape.is_some() {
        return;
    }
    let augmented = augmented_record(chips, record);
    record.shape =
        Some(select_shape_for_augmented(chips, &augmented).unwrap_or_else(|e| panic!("{e}")));
}

/// Whitelist mode: refuse a chunk that selects the catch-all shape (see [`CatchAllShape`]),
/// before anything is proved. A record that already carries a shape passes.
pub fn check_chunk_shape(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: &EmulationRecord,
) -> Result<(), CatchAllShape> {
    if record.shape.is_some() {
        return Ok(());
    }
    select_shape_for_augmented(chips, &augmented_record(chips, record)).map(drop)
}

/// Trace assembly over a (possibly shape-set) record: generate each active chip's main trace
/// and wrap with the public values. Produces a host (CPU) context; the GPU path builds on-device
/// via [`build_ctx_gpu`] instead.
fn build_ctx_inner(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: &EmulationRecord,
) -> ProvingContext<HostPb> {
    let (pvs_riscv, pvs_max) = pvs_for_record(record);

    let mut per_trace: Vec<(usize, AirProvingContext<HostPb>)> = vec![];
    let mut dummy = EmulationRecord::default();
    for chip in chips.iter() {
        if !chip.is_active(record) {
            continue;
        }
        let Some(id) = air_id_for(&chip.name()) else {
            // An active chip with no AIR in the list would emit interactions with no matching
            // receiver/sender, breaking bus balance deep in proving. Fail loudly instead.
            panic!(
                "active chip `{}` is not in the RISCV air list (program uses an unsupported chip)",
                chip.name()
            );
        };
        let t_trace = ledger::ProveMark::now();
        let trace = chip.generate_main(record, &mut dummy);
        if ledger::in_prove_slot() {
            ledger::prove_stage(&format!("prove.tracegen.{}", chip.name()), t_trace, || {
                json!({
                    "rows": trace.values.len() / trace.width.max(1),
                    "cols": trace.width,
                    "bytes": std::mem::size_of_val(trace.values.as_slice()),
                    "trace_digest": ledger::digests_enabled().then(|| {
                        format!(
                            "{:#018x}",
                            digest_words(trace.values.iter().map(|v| v.as_canonical_u32()))
                        )
                    }),
                })
            });
        }
        let ctx = match id {
            air_id::CPU | air_id::ECALL => AirProvingContext::simple(trace, pvs_riscv.clone()),
            // GLOBAL: the chip's rows as one matrix, with the riscv PublicValues copy the Global
            // air carries in every chunk. [`commit_global_table`] turns it into the air's two
            // partitions before a prove.
            air_id::MEM_INIT | air_id::MEM_FINAL | air_id::GLOBAL => {
                AirProvingContext::simple(trace, pvs_max.clone())
            }
            _ => AirProvingContext::simple_no_pis(trace),
        };
        per_trace.push((id, ctx));
    }
    ProvingContext::new(per_trace)
}

/// GPU trace generation for one chunk: run pico's GPU trace-gen orchestrator
/// (`BaseProver::gpu_generate_extra_record_and_main`) and bridge its row-major device traces into
/// an MLE GPU proving context.
///
/// The bridge does three things per trace: chip-name → AIR-id mapping (the `INCLUDED` table),
/// an on-device row-major → col-major transpose into a fresh pool buffer, and public-value
/// assembly (GLOBAL carries the riscv PublicValues copy, as MemInit and MemFinal do).
///
/// The Global chip's rows come back as one trace, as every chip's do. The Global AIR takes the
/// event table as a committed cached main: [`commit_global_table_on_device`] splits and commits
/// it before the context is proved.
///
/// `chips` must be in `gpu_generate_extra_record_and_main_chips()` order, not `all_chips()` order:
/// the orchestrator indexes it by position.
#[cfg(feature = "cuda")]
pub fn build_ctx_gpu(
    record: &EmulationRecord,
    prepared: &crate::instances::preparer::PreparedGpuEvents,
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
) -> ProvingContext<Pb> {
    use crate::{
        chips::trace::TraceData, configs::stark_config::KoalaBearPoseidon2 as FriSc,
        machine::prover::BaseProver, mle::spans::device,
    };
    use cuda_mle::runtime::{d_buffer::DeviceBuffer, stream::current_stream_sync};
    use std::mem::ManuallyDrop;

    let t_stage = ledger::ProveMark::now();
    let device_id = bound_device();
    let readings = device::begin(
        record.chunk_index().saturating_sub(1) as u64,
        record.is_cpu_chunk,
        device_id,
    );
    // Both orderings are same-typed and both are in the caller's scope, so passing the wrong one
    // compiles and then mis-binds every positional event buffer. Assert rather than trust. Not a
    // `debug_assert`: the prover runs in release, where that would never fire, and one name
    // comparison per chunk is nothing.
    assert_eq!(
        chips.first().map(|c| c.name()).as_deref(),
        Some("Cpu"),
        "build_ctx_gpu needs the orchestrator chip ordering, not all_chips()"
    );
    // The trace generator's stage, timed by the host around the orchestrator while the chunk's
    // readings are on, the only time its brackets are written.
    let t_tracegen = readings.records().then(ledger::ProveMark::now);
    let named = BaseProver::<FriSc, RiscvChipType<Kb>>::new()
        .gpu_generate_extra_record_and_main(device_id, chips, record, prepared);
    let tracegen = t_tracegen.map(|since| (since, ledger::ProveMark::now()));

    // Public values from the host record, as `build_ctx` takes them: the commit tally is
    // read off the history's ECALL steps alone.
    let (pvs_riscv, pvs_max) = pvs_for_record(record);

    let mut per_trace: Vec<(usize, AirProvingContext<Pb>)> = vec![];
    // Keep the orchestrator's pool allocations alive until the transposes are synchronized:
    // dropping enqueues a stream-ordered free that could otherwise race the per-thread-stream
    // transpose kernels reading them.
    let mut live_allocs = vec![];

    for (name, trace) in named {
        let Some(id) = air_id_for(&name) else {
            panic!("GPU trace-gen produced chip `{name}` which is not in the RISCV air list");
        };
        let h = trace.height();
        let w = trace.width();
        // AIR-width audit probe (`MLE_AREA_DEBUG=1`, default silent): per-chip trace dims per
        // chunk, to decompose cells/instr by chip.
        if std::env::var("MLE_AREA_DEBUG").is_ok() {
            tracing::info!(
                target: "bench",
                "[air-dims] chip={} h={} w={} cells={}",
                name,
                h,
                w,
                (h as u64) * (w as u64)
            );
        }
        let matrix = match trace {
            TraceData::Gpu(_, alloc) => {
                // Borrow the pool allocation as a cuda-mle DeviceBuffer (ManuallyDrop: the buffer
                // must not free a pointer it does not own).
                let input = ManuallyDrop::new(unsafe {
                    DeviceBuffer::from_raw_parts(alloc.as_ptr() as *mut Kb, h * w)
                });
                let output = DeviceBuffer::<Kb>::with_capacity(h * w);
                let transpose = device::start_on_thread();
                unsafe {
                    cuda_mle::matrix_transpose_fp_any(&output, &input, w, h)
                        .expect("row-major → col-major transpose failed");
                }
                device::transposed_on_thread(transpose);
                live_allocs.push(alloc);
                cuda_mle::base::DeviceMatrix::new(Arc::new(output), h, w)
            }
            TraceData::Cpu(m) => {
                // CPU fallback chip: reuse the existing H2D+transpose.
                let upload = device::start_on_thread();
                let matrix = device::wait_with(|| {
                    cuda_mle::data_transporter::transport_matrix_h2d_row_major(&m)
                })
                .expect("CPU-fallback trace H2D failed");
                device::uploaded_on_thread(upload);
                matrix
            }
            TraceData::Debug(..) => unreachable!("debug trace variant in production path"),
        };
        let pv = match id {
            air_id::CPU | air_id::ECALL => pvs_riscv.clone(),
            air_id::MEM_INIT | air_id::MEM_FINAL | air_id::GLOBAL => pvs_max.clone(),
            _ => Vec::new(),
        };
        per_trace.push((id, AirProvingContext::new(vec![], matrix, pv)));
    }

    // One sync covers all per-thread-stream work (the transposes); after it the orchestrator's
    // allocations can be returned to the pool.
    device::final_wait_with(current_stream_sync).expect("sync after GPU trace bridge");
    drop(live_allocs);
    // Finished inside the facts, after the stage's clock is read, so reading the events stays out
    // of the stage; outside a prove slot the facts never run and the summary is logged here.
    let mut readings = Some(readings);
    let mut brackets = None;
    ledger::prove_stage("prove.build_ctx_gpu", t_stage, || {
        let readout = readings.take().and_then(device::Session::finish);
        let (facts, read) = readout.map(|r| (r.device, r.brackets)).unzip();
        brackets = read;
        facts.unwrap_or_else(|| json!({}))
    });
    if let Some(readings) = readings {
        readings.finish();
    }
    if let (Some(brackets), Some((since, until))) = (brackets, tracegen) {
        ledger::prove_stage_until("gpu.tracegen", since, until, || brackets);
    }

    per_trace.sort_by_key(|(id, _)| *id);
    ProvingContext::new(per_trace)
}

/// [`commit_global_table`] for a context built on the device: split the Global chip's trace
/// into the event table and the rest, both at the fixed height, commit the table on the device
/// as the AIR's cached main, and copy its rows to the host for the group prover.
///
/// # Panics
/// If the chunk has more events than the fixed height holds: the emulator cuts chunks so that it
/// does not.
#[cfg(feature = "cuda")]
pub fn commit_global_table_on_device(
    engine: &Engine,
    mut ctx: ProvingContext<Pb>,
) -> (ProvingContext<Pb>, ChunkTable) {
    use crate::chips::chips::riscv_global::columns::{
        NUM_GLOBAL_AUX_COLS, NUM_GLOBAL_COLS, NUM_GLOBAL_TABLE_COLS,
    };
    use cuda_mle::{
        base::DeviceMatrix,
        runtime::{copy::MemCopyD2H, d_buffer::DeviceBuffer, stream::current_stream_sync},
    };
    use p3_matrix::dense::RowMajorMatrix;
    use pico_mle_core::{
        global_logup,
        poly::matrix::MatrixDimensions,
        prover::{CommittedTraceData, TraceCommitter},
    };
    use std::mem::ManuallyDrop;

    let log_height = global_logup::global_log_height(engine.params());
    let entry = ctx
        .per_trace
        .iter_mut()
        .find(|(air, _)| *air == air_id::GLOBAL)
        .expect("every riscv chunk has the Global AIR");
    let raw = &entry.1.common_main;
    let rows = raw.height();
    assert!(
        entry.1.cached_mains.is_empty() && raw.width() == NUM_GLOBAL_COLS,
        "the Global table of this context is already committed"
    );
    // TODO(global-table-height): the emulator cuts records for the table of the default stacked
    // height (2^22 events: the chunk splitter's cap, the precompile blocks and the memory
    // buckets of `emulator::riscv::record`), so below that height a record can hold more
    // events than this table has rows, and is refused here
    // (`global_logup::commit_global_table` is the host's); a memory record's size does not
    // follow the chunk size. One table of 2^22 rows is a first implementation: once the
    // table's shape is settled, cut the records for it at every stacked height.
    assert!(
        rows <= 1 << log_height,
        "the chunk has more cross-chunk events ({rows} rows) than a Global table of \
         2^{log_height} holds; below the default stacked height the records are still cut for \
         the default's table, and a higher stacked height holds this one"
    );

    // The device trace is column-major, the table's columns first: each part is a run of whole
    // columns, padded with zero rows to the fixed height.
    let padded = 1usize << log_height;
    let table = DeviceBuffer::<Kb>::with_capacity(padded * NUM_GLOBAL_TABLE_COLS);
    let aux = DeviceBuffer::<Kb>::with_capacity(padded * NUM_GLOBAL_AUX_COLS);
    unsafe {
        cuda_mle::batch_expand_pad_any(
            table.as_mut_ptr(),
            raw.buffer().as_ptr(),
            NUM_GLOBAL_TABLE_COLS as u32,
            padded as u32,
            rows as u32,
        )
        .expect("pad the Global table");
        cuda_mle::batch_expand_pad_any(
            aux.as_mut_ptr(),
            raw.buffer().as_ptr().add(rows * NUM_GLOBAL_TABLE_COLS),
            NUM_GLOBAL_AUX_COLS as u32,
            padded as u32,
            rows as u32,
        )
        .expect("pad the Global chip's own columns");
    }
    // The table's rows for the host, without its padding: the events are the trace's first rows
    // (`real_rows`) and every row after them is zero, so only the head of each table column
    // crosses. A whitelist shape gives the trace its full height here already, nearly all of it
    // padding: copying that would move the whole table to the host for every chunk, and back
    // for its group proof.
    let real = entry.1.real_rows.map_or(rows, |real| real.clamp(1, rows));
    let mut values = vec![Kb::ZERO; real * NUM_GLOBAL_TABLE_COLS];
    for column in 0..NUM_GLOBAL_TABLE_COLS {
        let cells = ManuallyDrop::new(unsafe {
            DeviceBuffer::<Kb>::from_raw_parts(
                raw.buffer().as_ptr().add(column * rows) as *mut Kb,
                real,
            )
        })
        .to_host()
        .expect("copy the Global table to the host");
        for (row, &cell) in cells.iter().enumerate() {
            values[row * NUM_GLOBAL_TABLE_COLS + column] = cell;
        }
    }
    current_stream_sync().expect("stream sync after splitting the Global trace");

    let table = DeviceMatrix::new(Arc::new(table), padded, NUM_GLOBAL_TABLE_COLS);
    let (commitment, data) = TraceCommitter::<Pb>::commit(engine.device(), &[&table])
        .expect("a table no taller than the stacked height commits");
    let committed = CommittedTraceData {
        commitment,
        trace: table,
        data: Arc::new(data),
    };
    let public_values = std::mem::take(&mut entry.1.public_values);
    let real_rows = entry.1.real_rows;
    entry.1 = AirProvingContext::new(
        vec![committed],
        DeviceMatrix::new(Arc::new(aux), padded, NUM_GLOBAL_AUX_COLS),
        public_values,
    );
    entry.1.real_rows = real_rows;
    (
        ctx,
        ChunkTable::new(
            commitment,
            RowMajorMatrix::new(values, NUM_GLOBAL_TABLE_COLS),
        ),
    )
}

/// Log one record's per-AIR prove times and return them as `air.<name>.prove_us` facts: each AIR's
/// round-0 and GKR-input steps summed, host and device wall. The steps themselves, with the path
/// each launched, go to the debug level.
#[cfg(feature = "cuda")]
fn air_prove_facts(
    chunk: u32,
    times: Vec<cuda_mle::air_times::AirTime>,
) -> serde_json::Map<String, serde_json::Value> {
    use crate::mle::spans::device::TARGET;
    let mut per_air = std::collections::BTreeMap::<String, u64>::new();
    let mut unread = 0usize;
    for time in &times {
        match time.us {
            Some(us) => {
                tracing::debug!(
                    target: TARGET,
                    "[air-prove] chunk={chunk} air={} step={} path={} us={us}",
                    time.air,
                    time.step,
                    time.path
                );
                *per_air.entry(time.air.clone()).or_default() += us;
            }
            None => unread += 1,
        }
    }
    let mut facts = serde_json::Map::new();
    for (air, us) in per_air {
        facts.insert(format!("air.{air}.prove_us"), json!(us));
    }
    facts.insert("air_events_unread".into(), json!(unread));
    let line = facts
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(" ");
    tracing::info!(target: TARGET, "[gpu-air-prove] chunk={chunk} {line}");
    facts
}

/// `MLE_TRACE_COMPARE=1`: hold the chunk's device context to the host's under the fixed oracle
/// ([`trace_oracle::check_chunk`]) and panic on any divergence, naming each air that diverged and
/// where.
#[cfg(feature = "cuda")]
fn compare_gpu_ctx_against_cpu(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    record: &EmulationRecord,
    gpu_ctx: &ProvingContext<Pb>,
) {
    let chunk = record.chunk_index().saturating_sub(1);
    use super::trace_oracle;
    match trace_oracle::check_chunk(chips, record, gpu_ctx, &[]) {
        Ok(verdict) => trace_oracle::log_verdict(chunk, &verdict),
        Err(failures) => panic!(
            "chunk {chunk}: the device traces are not the host's:\n{}",
            trace_oracle::describe(&failures)
        ),
    }
}

/// What [`trace_records`] generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceReport {
    /// Records traced, the deferred ones included.
    pub records: usize,
    /// How many of them are CPU chunks.
    pub cpu_chunks: usize,
    /// How many CPU chunks reached trace generation: the CPU chip's trace is in their context.
    pub cpu_chunks_traced: usize,
    /// Chip traces generated, over every record.
    pub traces: usize,
}

/// Generate every record's main traces on the host as [`build_ctx`] does, and drop them: the
/// extra-record pass, the shape in `bucket` mode and each active chip's `generate_main`, with no
/// commit, no prove and no verify. The host path is what [`RiscvMachine::prove`] runs without
/// `cuda`; with it, `prove` prepares each chunk's events for the device instead.
///
/// The stages are [`build_ctx`]'s own, in the prove slots `prove` uses and at its concurrency
/// (`None`: `PROVE_CONCURRENCY`, else [`default_prove_concurrency`]), so a stage ledger reads the
/// same `prove.augment.*`, `prove.shape` and `prove.tracegen.*` lines here as in a host prove, and
/// `prove.prove` and `prove.verify` as skipped. A record's traces drop before its slot takes the next record, so the
/// peak is `concurrency` records' traces, not the run's. The records are borrowed, so each is
/// copied before its extra-record pass (`prove.augment.clone`), as [`RiscvMachine::prove`] copies
/// them; [`RiscvMachine::prove_owned`] traces the records it is given in place and writes no
/// such line.
pub fn trace_records(
    chips: &[MetaChip<Kb, RiscvChipType<Kb>>],
    records: &[EmulationRecord],
    bucket: bool,
    concurrency: Option<NonZeroUsize>,
) -> TraceReport {
    let traced = par_in_prove_slots::<_, _, std::convert::Infallible>(
        records,
        resolved_concurrency(concurrency),
        |_, record| {
            let ctx = build_ctx(chips, record, bucket);
            let cpu = ctx.per_trace.iter().any(|(id, _)| *id == air_id::CPU);
            let traces = ctx.per_trace.len();
            drop(ctx);
            if let Some(slot) = ledger::in_prove_slot()
                .then(ledger::current_prove_slot)
                .flatten()
            {
                for stage in ["prove.prove", "prove.verify"] {
                    ledger::skipped(stage, slot.at(), slot.lane());
                }
            }
            Ok((record.is_cpu_chunk, cpu, traces))
        },
    )
    .unwrap_or_else(|never| match never {});
    TraceReport {
        records: traced.len(),
        cpu_chunks: traced.iter().filter(|(is_cpu, ..)| *is_cpu).count(),
        cpu_chunks_traced: traced
            .iter()
            .filter(|(is_cpu, cpu, _)| *is_cpu && *cpu)
            .count(),
        traces: traced.iter().map(|(.., traces)| traces).sum(),
    }
}

/// Run the MLE debug checker (constraints + interactions/bus balance) over every chunk of
/// `records`. Panics on the first failure; returns cleanly when all chunks pass.
///
/// Constraint debugging is a host-side tool (`check_constraints` walks host matrices), so it
/// always uses the CPU engine regardless of the `cuda` feature. Same `Sc`, so the air
/// list is shared.
pub fn debug_records(
    program: Arc<Program>,
    records: &[EmulationRecord],
    log_stacked_height: usize,
    bucket: bool,
) {
    let engine: KoalaBearPoseidon2CpuEngine =
        StarkEngine::new(riscv_params_with_128_bits_security(log_stacked_height));
    let airs = mle_riscv_air_refs(program, bucket);
    // Keygen once and reuse across chunks — `debug` would otherwise re-run it per record.
    let (pk, _) = engine.keygen_with_app_prep_and_required(
        &airs,
        RISCV_APP_PREP_AIR_IDS,
        RISCV_REQUIRED_AIR_IDS,
    );
    let chips = RiscvChipType::<Kb>::all_chips();
    for (i, record) in records.iter().enumerate() {
        let (ctx, _) = commit_global_table(build_ctx(&chips, record, bucket), engine.params());
        engine.debug_with_pk(&airs, &ctx, &pk);
        tracing::info!("chunk {i}: MLE debug (constraints + interactions) OK");
    }
}

/// Negative-test hook (NOT public API): bump the value of one MemoryFinalize event (`addr >=
/// 0x1000`, clear of the x0 row the chip pins) in a single record. The record's traces are all
/// built from its events, so the chunk stays internally consistent and its per-chunk proof
/// remains valid; but the Global receive its MemoryFinalize row now carries has no matching send
/// from the chunk that produced the word's final state, so the global LogUp does not balance.
/// Returns `true` if a finalize event was found and corrupted.
///
/// Finalize only: a main-memory word whose initial value is zero has no MemoryInitialize event
/// at all (`riscv_memory/event.rs`), so a "bump a matching init/final pair" form would find
/// nothing to tamper in most memory records.
///
/// `pub` only so the `distributed-vm` orchestrator can drive the `CORRUPT_MEMORY` negative test at
/// runtime; `#[doc(hidden)]` marks it as test scaffolding, not part of the prover's surface.
#[doc(hidden)]
pub fn corrupt_one_record(rec: &mut EmulationRecord) -> bool {
    // Skip low addresses (registers / reserved).
    let Some(e) = rec
        .memory_finalize_events
        .iter_mut()
        .find(|e| e.addr >= 0x1000)
    else {
        return false;
    };
    e.value = e.value.wrapping_add(1);
    let addr = e.addr;
    tracing::warn!("CORRUPT_MEMORY: tampered finalize value at addr={addr:#x}");
    true
}

/// A block's global LogUp challenges, and the proof-of-work witness they were derived behind
/// ([`RiscvMachine::global_challenges`]).
#[derive(Clone, Copy)]
pub struct GlobalChallenges {
    pub pow_witness: Kb,
    alpha: <Sc as pico_mle_core::StarkProtocolConfig>::EF,
    beta: <Sc as pico_mle_core::StarkProtocolConfig>::EF,
}

/// A RISCV proof bundle: the shared verifying key, one chunk proof per record, and the global
/// LogUp over the chunks' cross-chunk events.
///
/// `vk` is `Arc`-wrapped so downstream consumers can share a single verifying key across many shapes
/// without cloning; `chunk_proofs` are in record order, which is also the chunks' order in the
/// global LogUp's chain. Decoupling prove from verify lets a caller serialize, inspect, or
/// independently re-verify the proofs.
#[derive(Clone)]
pub struct RiscvProof {
    /// Verifying key for the full RISCV air set, shared across all chunks.
    pub vk: Arc<MultiStarkVerifyingKey<Sc>>,
    /// One proof per emulation record, in order.
    pub chunk_proofs: Vec<Proof<Sc>>,
    /// The second phase: the group proofs over the chunks' Global tables and the memory image.
    pub global: GlobalLogUpProof,
}

/// What a verifier trusts about a program beyond the RISCV verifying key: where execution
/// starts, and the committed memory image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramIdentity {
    /// Guest entry pc, as the public values carry it.
    pub pc_start: [Kb; 3],
    pub image: ImageCommitment,
}

impl ProgramIdentity {
    /// The identity of `program` under the RISCV machine at `riscv`. Commits the image table.
    pub fn new(program: &Program, riscv: &SystemParams) -> Result<Self, ImageTooLarge> {
        Ok(Self {
            pc_start: encode_public_value_pc_limbs(program.pc_start).map(Kb::from_u32),
            image: ImageTable::new(program, riscv)?.commitment(),
        })
    }

    /// The program's vk digest, over the program-table commitment of `vk`.
    fn vm_vk_digest(&self, vk: &MultiStarkVerifyingKey<Sc>) -> <Sc as StarkProtocolConfig>::Digest {
        self.image
            .vm_vk_digest(&riscv_program_commit(vk), &self.pc_start)
    }
}

impl RiscvProof {
    /// Decompose into `(vk, chunk_proofs)`.
    pub fn into_parts(self) -> (Arc<MultiStarkVerifyingKey<Sc>>, Vec<Proof<Sc>>) {
        (self.vk, self.chunk_proofs)
    }
}

/// Failure modes of [`verify_riscv`] / [`RiscvMachine::verify`].
#[derive(Debug, thiserror::Error)]
pub enum VerifyRiscvError {
    /// The bundle's verifying-key body does not hash to the trusted `expected_vk_pre_hash`.
    /// `verify_riscv` recomputes `hash(proof.vk.inner)` (not the self-reported `pre_hash` field,
    /// which is attacker-settable) to reject a deserialized bundle carrying a vk of the prover's
    /// choosing.
    #[error("verifying key body does not hash to the expected pre-hash")]
    UnexpectedVerifyingKey,
    /// Chunk `chunk`'s proof failed per-chunk verification.
    #[error("chunk {chunk}: {source}")]
    Chunk {
        chunk: usize,
        source: VerifierError<<Sc as StarkProtocolConfig>::EF>,
    },
    /// The global LogUp over the chunks' cross-chunk events does not verify.
    #[error(transparent)]
    GlobalLogUp(#[from] GlobalLogUpError),
    /// The trusted verifying key's Global bus is not a RISCV machine's.
    #[error("the verifying key is not a RISCV machine's: {0}")]
    NotARiscvMachine(String),
    /// An app-identity preprocessed commitment in the bundle's vk body (e.g. the program table)
    /// does not match the trusted value. The lean pre-hash deliberately does not cover these
    /// commitments, so this explicit check is what binds the bundle to the trusted program.
    #[error(
        "app-identity preprocessed commitment (air {air_id}) does not match the trusted value"
    )]
    UnexpectedAppCommitment { air_id: usize },
}

/// Why a RISCV chunk could not be proved.
///
/// The backend's own prover error is generic over the engine, which would put an engine type into
/// every signature that propagates this one; the message is the actionable part, so it is carried
/// as text.
#[derive(Debug, thiserror::Error)]
pub enum ProveRiscvError {
    /// The backend failed to produce a proof for chunk `chunk`.
    #[error("chunk {chunk}: MLE prove failed: {message}")]
    Prove { chunk: usize, message: String },
    /// A freshly produced chunk proof failed the inline verification `prove_chunk` was asked for.
    #[error("chunk {chunk}: freshly proved chunk failed verification: {source}")]
    SelfVerify {
        chunk: usize,
        source: VerifierError<<Sc as StarkProtocolConfig>::EF>,
    },
    /// Keygen produced a verifying key below the production soundness budget.
    #[error(transparent)]
    UnderBudget(#[from] UnderBudgetError),
    /// The block's global LogUp could not be proved.
    #[error("global LogUp: {message}")]
    GlobalLogUp { message: String },
}

/// Stateful, reusable RISCV prover/verifier for the MLE/WHIR backend (CPU or GPU per the
/// `cuda` feature).
///
/// Keygen + device transport run once in [`RiscvMachine::new`]; the engine, device-resident proving
/// key, verifying key, and chip set are then shared read-only. Each [`Self::prove_chunk`] builds its
/// own proving context + Fiat-Shamir transcript, so proving the chunks of one block concurrently
/// from `&self` is sound. Each proved chunk's Global table is kept, under its chunk index, until
/// [`Self::prove_global_logup`] proves the block's second phase over them: the machine proves
/// one block at a time, and [`Self::prove`] is not to be called while another call is running.
///
/// The free functions [`prove_riscv`] / [`verify_riscv`] are thin wrappers over the batch API.
pub struct RiscvMachine {
    engine: Engine,
    d_pk: DeviceMultiStarkProvingKey<Pb>,
    vk: MultiStarkVerifyingKey<Sc>,
    // Used only for the `ChipBehavior` methods (see `RiscvMachine::new`).
    chips: Vec<MetaChip<Kb, RiscvChipType<Kb>>>,
    /// The same chips in the **orchestrator's** ordering — a different permutation from `chips`
    /// above, and the orchestrator indexes by position, so the two are not interchangeable.
    /// Held here because the constructor takes no arguments: its result cannot depend on the chunk.
    #[cfg(feature = "cuda")]
    orchestrator_chips: Vec<MetaChip<Kb, RiscvChipType<Kb>>>,
    /// The group machines of this operating point.
    global: GlobalLogUp,
    /// The program's memory image table and entry pc. A machine built without its program
    /// ([`Self::from_airs`]) proves chunks but not the global LogUp.
    program: Option<(ImageTable, [Kb; 3])>,
    /// The Global table of every chunk proved since the last [`Self::prove_global_logup`], by the
    /// chunk's index.
    chunk_tables: std::sync::Mutex<std::collections::BTreeMap<u32, ChunkTable>>,
    /// Whitelist-mode shape bucketing (see `shape`); off = natural heights, dynamic shapes.
    /// Read on the CPU `prove_chunk` path, where traces are bucketed; the GPU path generates traces
    /// on-device and does not bucket.
    bucket: bool,
    /// Chunk proving concurrency of [`Self::prove`]; `None` falls back to [`prove_concurrency`].
    concurrency: Option<NonZeroUsize>,
}

/// The program-independent part of the last riscv keygen in this process: every AIR's committed
/// preprocessed table except the program's, for the same air set, height and bucketing.
struct KeygenReuse {
    log_stacked_height: usize,
    bucket: bool,
    air_names: Vec<String>,
    preps: Vec<Option<CommittedPrep<Sc>>>,
}

/// Kept for the life of the process, in host memory: the committed data (stacked matrix, RS
/// codeword, Merkle tree) of the fixed tables (Byte, KeccakTables), which every later riscv keygen
/// of the same air set reuses, including those of a GPU run's other cards.
static KEYGEN_REUSE: std::sync::Mutex<Option<KeygenReuse>> = std::sync::Mutex::new(None);

/// Held shared by the tests that keygen a riscv machine, and exclusively by the one that reads
/// [`KEYGEN_REUSE`] between its keygens, so no other test's keygen replaces the entry under it.
#[cfg(test)]
pub(crate) static KEYGEN_REUSE_TEST_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

fn pre_hash_memo() -> PreHashMemo<Sc> {
    static MEMO: std::sync::OnceLock<PreHashMemo<Sc>> = std::sync::OnceLock::new();
    MEMO.get_or_init(Default::default).clone()
}

/// Keygen `airs`, reusing the tables of the last keygen of the same machine. Only the program
/// table depends on the ELF, so a new program regenerates and commits that table alone; the keys
/// are the ones a fresh keygen makes.
fn keygen_reusing(
    engine: &Engine,
    airs: &[AirRef<Sc>],
    log_stacked_height: usize,
    bucket: bool,
) -> (
    pico_mle_core::keygen::types::MultiStarkProvingKey<Sc>,
    MultiStarkVerifyingKey<Sc>,
) {
    let air_names: Vec<String> = airs.iter().map(|air| air.name()).collect();
    let reuse = {
        let cached = KEYGEN_REUSE.lock().unwrap_or_else(|e| e.into_inner());
        match cached.as_ref() {
            Some(c)
                if c.log_stacked_height == log_stacked_height
                    && c.bucket == bucket
                    && c.air_names == air_names =>
            {
                c.preps.clone()
            }
            _ => vec![None; airs.len()],
        }
    };
    #[cfg(debug_assertions)]
    for (air, cached) in airs.iter().zip(&reuse) {
        let Some(cached) = cached else { continue };
        let mut builder =
            pico_mle_core::keygen::MultiStarkKeygenBuilder::new(engine.config().clone());
        builder.add_air(air.clone());
        let fresh = builder.generate_pk().expect("preprocessed table keygen");
        debug_assert_eq!(
            fresh.per_air[0]
                .vk
                .preprocessed_data
                .as_ref()
                .map(|d| d.commit),
            cached.verifier_data.as_ref().map(|d| d.commit),
            "a reused preprocessed table no longer matches its AIR {}",
            air.name()
        );
    }
    let (pk, vk) = engine.keygen_with_app_prep_reusing(
        airs,
        RISCV_APP_PREP_AIR_IDS,
        RISCV_REQUIRED_AIR_IDS,
        &reuse,
        Some(pre_hash_memo()),
    );
    *KEYGEN_REUSE.lock().unwrap_or_else(|e| e.into_inner()) = Some(KeygenReuse {
        log_stacked_height,
        bucket,
        air_names,
        preps: non_app_preps(&pk),
    });
    (pk, vk)
}

/// Every AIR's committed preprocessed table except the program's.
fn non_app_preps(
    pk: &pico_mle_core::keygen::types::MultiStarkProvingKey<Sc>,
) -> Vec<Option<CommittedPrep<Sc>>> {
    pk.per_air
        .iter()
        .enumerate()
        .map(|(id, air_pk)| {
            (!RISCV_APP_PREP_AIR_IDS.contains(&id)).then(|| CommittedPrep::of(air_pk))
        })
        .collect()
}

impl RiscvMachine {
    /// Keygen once: build the engine from `log_stacked_height`, keygen the RISCV air set, transport
    /// the proving key to the device, and materialize the chip set for trace generation. Commits the
    /// program's memory image table.
    ///
    /// # Panics
    /// If the image is larger than the largest image table.
    pub fn new(
        program: Arc<Program>,
        log_stacked_height: usize,
        bucket: bool,
    ) -> Result<Self, UnderBudgetError> {
        Ok(Self::from_airs(
            mle_riscv_air_refs(program.clone(), bucket),
            log_stacked_height,
            bucket,
        )?
        .with_program(&program))
    }

    /// Give a machine built by [`Self::from_airs`] its program, so that it can prove and verify
    /// the global LogUp. Commits the program's memory image table.
    ///
    /// # Panics
    /// If the image is larger than the largest image table ([`Self::try_with_program`] returns
    /// that as an error).
    pub fn with_program(self, program: &Program) -> Self {
        self.try_with_program(program)
            .unwrap_or_else(|e| panic!("{e}"))
    }

    /// [`Self::with_program`], refusing a program whose memory image is larger than the largest
    /// image table of this machine's stacked height.
    pub fn try_with_program(mut self, program: &Program) -> Result<Self, ImageTooLarge> {
        let image = ImageTable::new(program, self.engine.params())?;
        let pc_start = encode_public_value_pc_limbs(program.pc_start).map(Kb::from_u32);
        self.program = Some((image, pc_start));
        Ok(self)
    }

    /// [`Self::new`] for a caller that has already built the air set — and, in `bucket` mode, has
    /// already paid for the shape-padded program inside it. Building it twice is the whole cost
    /// this exists to avoid, so `airs` must be [`mle_riscv_air_refs`]'s output for the same
    /// program and the same `bucket`.
    ///
    /// Without the program there is no memory image table, so the global LogUp
    /// ([`Self::prove`], [`Self::prove_global_logup`], [`Self::verify`]) needs
    /// [`Self::with_program`] first; chunk proving does not.
    pub fn from_airs(
        airs: Vec<AirRef<Sc>>,
        log_stacked_height: usize,
        bucket: bool,
    ) -> Result<Self, UnderBudgetError> {
        // The GPU prover must share pico's memory pool; pool registration is a process-level
        // concern owned by the entry point — fail loudly instead of silently allocating from the
        // device default pool.
        #[cfg(feature = "cuda")]
        assert!(
            cuda_mle::runtime::memory_manager::external_pool_is_set(bound_device()),
            "GPU MLE proving requires the shared pico memory pool; call `init_mle_gpu_pool` \
             for this card at process entry"
        );
        let mut engine: Engine =
            StarkEngine::new(riscv_params_with_128_bits_security(log_stacked_height));
        // Do not cache the RS codeword: at 2^22 it holds ~9.2GiB resident that would OOM a 32GB
        // card, and WHIR simply recomputes it from the traces (~0.1s/chunk).
        #[cfg(feature = "cuda")]
        engine.device_mut().set_cache_rs_code_matrix(false);
        // The CPU device, likewise, keeps neither a chunk's stacked matrix nor its codeword from
        // the commit to the opening, where it stacks and encodes them again: while the chunk's
        // constraints are proved they would hold three times the chunk's stacked cells.
        #[cfg(not(feature = "cuda"))]
        engine.device_mut().set_keep_commit_matrices(false);
        let t_keygen = Instant::now();
        let (pk, vk) = keygen_reusing(&engine, &airs, log_stacked_height, bucket);
        ledger::add_setup(ledger::Setup::Keygen, t_keygen.elapsed());
        let backend = if cfg!(feature = "cuda") { "gpu" } else { "cpu" };
        admit_production_vk("riscv", backend, &vk)?;
        assert_global_bus(&vk.inner);
        #[allow(unused_mut)]
        let mut global = GlobalLogUp::new(engine.params());
        // The group proofs run this machine's parameters: their keys pass the same gate.
        global.admit_production(backend)?;
        // The group proofs are proved on this machine's card, their kernels compiled here for
        // the reason the comment below gives.
        #[cfg(feature = "cuda")]
        global.use_device();
        // Only the Program table's preprocessed data depends on the program; the AIRs' GPU
        // constraint data is shared with every earlier program's key on this card.
        #[cfg(feature = "cuda")]
        let d_pk = engine.device().transport_pk_to_device_cached(&pk);
        #[cfg(not(feature = "cuda"))]
        let d_pk = pico_mle_core::prover::DeviceDataTransporter::transport_pk_to_device(
            engine.device(),
            &pk,
        );
        // Eagerly nvrtc-compile all JIT kernels here, on the main thread, before the prove worker /
        // emulate-pipeline / rayon threads spawn. Lazy JIT compilation from a prove-worker thread
        // mid-proof deadlocks libnvrtc's internal threading in the heavily-threaded prover; warming
        // them in this quiescent context avoids it. No-op when G1_JIT/Z1_JIT are off (no jit_source).
        #[cfg(feature = "cuda")]
        cuda_mle::warmup_jit_kernels(&d_pk);
        // These chips are used only for their `ChipBehavior` methods
        // (`name`/`is_active`/`extra_record`/`generate_main`); keygen re-derives everything else.
        let chips = RiscvChipType::<Kb>::all_chips();
        // The orchestrator's ordering, built once here for the same reason `chips` is (see the field).
        #[cfg(feature = "cuda")]
        let orchestrator_chips = RiscvChipType::<Kb>::gpu_generate_extra_record_and_main_chips();

        Ok(Self {
            engine,
            d_pk,
            vk,
            chips,
            #[cfg(feature = "cuda")]
            orchestrator_chips,
            global,
            program: None,
            chunk_tables: Default::default(),
            bucket,
            concurrency: None,
        })
    }

    /// Fix the chunk proving concurrency of [`Self::prove`], overriding `PROVE_CONCURRENCY`.
    ///
    /// The bound caps peak memory (one full proving working set per in-flight chunk), so a caller
    /// sizing a host has to be able to state it rather than hope the environment agrees.
    pub fn with_concurrency(mut self, concurrency: NonZeroUsize) -> Self {
        self.concurrency = Some(concurrency);
        self
    }

    /// Prove one prepared chunk on the MLE/WHIR backend (optionally verifying it), keeping the
    /// chunk's `Global` table for the global LogUp. Takes `&self` so a worker pool can prove
    /// concurrently: each call builds its own context + transcript. On GPU, traces are generated
    /// on-device (no host build + H2D); on CPU, `build_ctx` runs on the host.
    pub fn prove_chunk(&self, chunk: &PreparedChunk, verify: bool) -> Proof<Sc> {
        self.prove_chunk_hooked(chunk, verify, None)
    }

    /// [`Self::prove_chunk`] with a callback fired the moment trace-gen has fixed this chunk's
    /// per-AIR committed log-heights, and before commit starts.
    ///
    /// **Why this boundary exists as a hook.** The heights are the *only* thing the convert
    /// layer takes from a riscv proof (`recursion/layout.rs:157-173`), and they are final here:
    /// `build_ctx_gpu` pushes each trace at the height the kernel produced and
    /// `mle-core/src/prover/mod.rs` puts `log2_strict_usize` of that same integer into
    /// `Proof::trace_vdata` — a pure log, never a re-pad. So a caller given this vector can
    /// derive the chunk's convert layout exactly, early in the prove, and spend the rest of it
    /// building the convert verify program off the critical path
    /// (`GpuConvertMachine::prebuild_program`).
    ///
    /// The callback runs **on the proving thread**, so it must not block: its only sanctioned use
    /// is to hand the vector to another thread. Anything expensive done here lands squarely in
    /// the middle of a riscv prove.
    pub fn prove_chunk_hooked(
        &self,
        chunk: &PreparedChunk,
        verify: bool,
        after_tracegen: Option<&(dyn Fn(Vec<Option<usize>>) + Send + Sync)>,
    ) -> Proof<Sc> {
        let ctx = self.chunk_ctx(chunk);
        if let Some(cb) = after_tracegen {
            #[allow(unused_mut)]
            let mut heights = self.ctx_per_air_log_heights(&ctx);
            // On the host the Global table is committed in `try_prove_ctx`, which pads it to its
            // fixed height: that height is the final one, not the one the trace has here.
            #[cfg(not(feature = "cuda"))]
            {
                heights[air_id::GLOBAL] = Some(pico_mle_core::global_logup::global_log_height(
                    self.engine.params(),
                ));
            }
            cb(heights);
        }
        let index = chunk.record.chunk_index().saturating_sub(1);
        self.try_prove_ctx(ctx, index, chunk.record.public_values.chunk, verify)
            .unwrap_or_else(|e| panic!("{e}"))
    }

    /// [`Self::prove_chunk`] returning the failure instead of panicking. `index` names the chunk
    /// in the error only.
    #[cfg(feature = "cuda")]
    fn try_prove_chunk(
        &self,
        chunk: &PreparedChunk,
        index: usize,
        verify: bool,
    ) -> Result<Proof<Sc>, ProveRiscvError> {
        let ctx = self.chunk_ctx(chunk);
        self.try_prove_ctx(ctx, index, chunk.record.public_values.chunk, verify)
    }

    /// The chunk's proving context: GPU trace-gen under `cuda`, host `build_ctx` otherwise.
    fn chunk_ctx(&self, chunk: &PreparedChunk) -> ProvingContext<Pb> {
        #[cfg(feature = "cuda")]
        {
            // `MLE_BREAKDOWN` times GPU trace-gen here; the other three phases
            // (commit / rap_constraints / openings) record themselves inside `engine.prove`, and
            // the worker loop reads `breakdown::take()` once this chunk is proved. Inert unless
            // the env flag is set, so the added `Instant::now()` costs nothing by default.
            let _nv = cuda_mle::nvtx::range("trace_gen");
            let _bt = cuda_mle::breakdown::start();
            let ctx = self.build_chunk_ctx(chunk);
            cuda_mle::breakdown::stop_tracegen(_bt);
            ctx
        }
        #[cfg(not(feature = "cuda"))]
        ctx_to_engine(
            &self.engine,
            build_ctx(&self.chips, &chunk.record, self.bucket),
        )
    }

    /// Per-AIR committed log-heights in `vk.inner.per_air` index order; `None` = absent from this
    /// chunk. Identical by construction to what `extract_recursion_vk_layout` later reads off the
    /// finished proof's `trace_vdata` — `ProvingContext::per_trace`'s `usize` *is* the vk's AIR
    /// index (`mle-core/src/prover/types.rs:78-81`, "with respect to the vkey ordering").
    pub fn ctx_per_air_log_heights(&self, ctx: &ProvingContext<Pb>) -> Vec<Option<usize>> {
        let n_airs = self.vk.inner.per_air.len();
        let mut out = vec![None; n_airs];
        for (air_id, trace_ctx) in &ctx.per_trace {
            if *air_id < n_airs {
                let h = trace_ctx.height();
                if h > 0 {
                    out[*air_id] = Some(p3_util::log2_strict_usize(h));
                }
            }
        }
        out
    }

    /// A prepared chunk's share of the block's real-row bound (`global_logup::chunk_count`),
    /// from the heights it will be proved at: its whitelist shape when it has one, else its
    /// natural heights padded to a power of two and never below `2^MLE_MIN_LOG_HEIGHT`. A
    /// pipeline adds the shares up as chunks leave its preparers, so that a block over
    /// `global_logup::MAX_COUNT`, which the tree's root refuses, stops before it is proved.
    #[cfg(feature = "cuda")]
    pub fn chunk_global_row_count(&self, chunk: &PreparedChunk) -> u64 {
        use super::global_logup::chunk_count;
        let min = crate::mle::machine::shape::MLE_MIN_LOG_HEIGHT;
        let riscv = &self.vk.inner.params;
        match &chunk.record.shape {
            Some(shape) => chunk_count(riscv, |air| {
                let log = *shape.inner.get(air_name(air)?)?;
                Some(log.max(min))
            }),
            None => {
                let natural = crate::mle::machine::shape::mle_natural_heights_from_counter(
                    &chunk.record,
                    &chunk.prepared.event_counter,
                );
                chunk_count(riscv, |air| {
                    let rows = *natural.get(air_name(air)?)?;
                    (rows > 0).then(|| p3_util::log2_ceil_usize(rows).max(min))
                })
            }
        }
    }

    /// Build a chunk's proving context (GPU trace-gen + bridge), inline from
    /// [`Self::prove_chunk`]. The chunk's Global table is committed here, on the device, and
    /// kept for the group proof.
    #[cfg(feature = "cuda")]
    pub fn build_chunk_ctx(&self, chunk: &PreparedChunk) -> ProvingContext<Pb> {
        let mut ctx = build_ctx_gpu(&chunk.record, &chunk.prepared, &self.orchestrator_chips);
        if crate::mle::env_flag("MLE_TRACE_COMPARE") {
            compare_gpu_ctx_against_cpu(&self.chips, &chunk.record, &ctx);
        }
        mark_real_rows(&mut ctx, &chunk.record, &chunk.prepared.event_counter);
        // The convert leaf writes the chunk's share of the real-row bound from these heights;
        // it is the share a pipeline counted before the chunk was traced.
        let heights = self.ctx_per_air_log_heights(&ctx);
        assert_eq!(
            super::global_logup::chunk_count(&self.vk.inner.params, |air| heights[air]),
            self.chunk_global_row_count(chunk),
            "chunk {}: its traces' share of the real-row bound is not the one its shape gave",
            chunk.record.public_values.chunk
        );
        let (ctx, table) = commit_global_table_on_device(&self.engine, ctx);
        self.chunk_tables
            .lock()
            .expect("chunk tables poisoned")
            .insert(chunk.record.public_values.chunk, table);
        ctx
    }

    /// Shared prove tail: commit the Global table, engine prove (+ optional self-verify), and
    /// keep the table for the group proof. `pv_chunk` is the record's stamped chunk index, which
    /// the ledger's prove line carries beside the slot and the kept table is filed under.
    fn try_prove_ctx(
        &self,
        ctx: ProvingContext<Pb>,
        chunk: usize,
        pv_chunk: u32,
        verify: bool,
    ) -> Result<Proof<Sc>, ProveRiscvError> {
        // Phase tag for the shared GPU prove path: the prover thread alternates riscv, convert
        // and combine proves, and the bench spans attribute by it.
        #[cfg(feature = "cuda")]
        cuda_mle::set_prove_phase("riscv");
        #[cfg(feature = "cuda")]
        let mut air_window =
            crate::mle::spans::device::switched_on().then(cuda_mle::air_times::begin);
        // On the GPU the context arrives with its table committed (`build_chunk_ctx`).
        #[cfg(not(feature = "cuda"))]
        let ctx = {
            let (ctx, table) = commit_global_table(ctx, self.engine.params());
            self.chunk_tables
                .lock()
                .expect("chunk tables poisoned")
                .insert(pv_chunk, table);
            ctx
        };
        let t_prove = ledger::ProveMark::now();
        let proof = self
            .engine
            .prove(&self.d_pk, ctx)
            .map_err(|e| ProveRiscvError::Prove {
                chunk,
                message: format!("{e:?}"),
            })?;
        // Taken inside the facts, after the stage's clock is read, so reading the events stays out
        // of the stage; outside a prove slot the facts never run and the breakdown is logged below.
        #[cfg(feature = "cuda")]
        let mut air_facts = || {
            air_window
                .take()
                .map(|window| air_prove_facts(pv_chunk.saturating_sub(1), window.take()))
        };
        if ledger::in_prove_slot() {
            let slot = ledger::current_prove_slot();
            ledger::prove_stage("prove.prove", t_prove, || {
                #[cfg(feature = "cuda")]
                let mut facts = air_facts().unwrap_or_default();
                #[cfg(not(feature = "cuda"))]
                let mut facts = serde_json::Map::new();
                facts.insert(
                    "proof_bytes".into(),
                    json!(bincode::serialized_size(&proof).ok()),
                );
                facts.insert("slot".into(), json!(slot.map(|s| s.slot)));
                facts.insert("pv_chunk".into(), json!(pv_chunk));
                serde_json::Value::Object(facts)
            });
        }
        #[cfg(feature = "cuda")]
        air_facts();
        if verify {
            let t_verify = ledger::ProveMark::now();
            self.engine
                .verify(&self.vk, &proof)
                .map_err(|source| ProveRiscvError::SelfVerify { chunk, source })?;
            ledger::prove_stage(
                "prove.verify",
                t_verify,
                || json!({ "ok": true, "kind": "inline" }),
            );
        }
        Ok(proof)
    }

    /// The commitment of the Global table kept for the chunk stamped `chunk`: there once the
    /// chunk's traces are built on the device (on the CPU, once its proof is).
    pub fn chunk_table_commit(
        &self,
        chunk: u32,
    ) -> Option<<Sc as pico_mle_core::StarkProtocolConfig>::Digest> {
        self.chunk_tables
            .lock()
            .expect("chunk tables poisoned")
            .get(&chunk)
            .map(|table| table.commit)
    }

    /// Take the Global tables kept for chunks proved since the last
    /// [`Self::prove_global_logup`], by chunk index: for a caller that proves a block's chunks on
    /// several machines and the second phase over all of them.
    pub fn take_chunk_tables(&self) -> BTreeMap<u32, ChunkTable> {
        std::mem::take(&mut *self.chunk_tables.lock().expect("chunk tables poisoned"))
    }

    /// Drop the Global tables kept for chunks proved since the last
    /// [`Self::prove_global_logup`], for a caller that will not prove the second phase over them.
    pub fn discard_chunk_tables(&self) {
        self.chunk_tables
            .lock()
            .expect("chunk tables poisoned")
            .clear();
    }

    /// Whether Global tables of chunks proved since the last [`Self::prove_global_logup`] are
    /// kept, e.g. by a run still proving on this machine.
    pub fn has_chunk_tables(&self) -> bool {
        !self
            .chunk_tables
            .lock()
            .expect("chunk tables poisoned")
            .is_empty()
    }

    /// The trusted identity of this machine's program, when it was built with one.
    pub fn program_identity(&self) -> Option<ProgramIdentity> {
        self.program
            .as_ref()
            .map(|(image, pc_start)| ProgramIdentity {
                pc_start: *pc_start,
                image: image.commitment(),
            })
    }

    /// Prove the second phase of a block over the chunks this machine has proved since the last
    /// call: derive the block's challenges from their Global table commitments, and prove the
    /// group proofs under them. The chunks must be the whole block, with indices `1..=n`.
    pub fn prove_global_logup(&self) -> Result<GlobalLogUpProof, ProveRiscvError> {
        let tables = std::mem::take(&mut *self.chunk_tables.lock().expect("chunk tables poisoned"));
        if !tables.keys().copied().eq(1..=tables.len() as u32) {
            return Err(ProveRiscvError::GlobalLogUp {
                message: format!(
                    "the proved chunks are not 1..={}: {:?}",
                    tables.len(),
                    tables.keys().collect::<Vec<_>>()
                ),
            });
        }
        let tables: Vec<ChunkTable> = tables.into_values().collect();
        self.prove_global_logup_over(&tables)
    }

    /// The pieces of [`Self::prove_global_logup_over`], for a caller that spreads a block's
    /// group proofs over its cards, or over several machines: the block's challenges with the
    /// proof-of-work witness behind them, from the root of the chain over its tables'
    /// commitments in chunk order (`global_logup::Chain`). A machine that holds only some of
    /// the tables derives them all the same: the witness is the least valid one.
    pub fn global_challenges(
        &self,
        chain_root: &<Sc as pico_mle_core::StarkProtocolConfig>::Digest,
    ) -> GlobalChallenges {
        let (pow_witness, alpha, beta) =
            self.global.challenges_at(&self.vm_vk_digest(), chain_root);
        GlobalChallenges {
            pow_witness,
            alpha,
            beta,
        }
    }

    fn vm_vk_digest(&self) -> <Sc as pico_mle_core::StarkProtocolConfig>::Digest {
        let (image, pc_start) = self.image_and_entry();
        image
            .commitment()
            .vm_vk_digest(&riscv_program_commit(&self.vk), pc_start)
    }

    /// The image group's proof under a block's challenges, on this machine.
    pub fn prove_global_logup_image(
        &self,
        under: &GlobalChallenges,
    ) -> Result<Proof<Sc>, ProveRiscvError> {
        let (image, _) = self.image_and_entry();
        self.global
            .prove_image_of(image, under.alpha, under.beta)
            .map_err(|message| ProveRiscvError::GlobalLogUp { message })
    }

    /// One chunk group's proof under a block's challenges, on this machine: `tables` are
    /// consecutive chunks' tables, at most `global_logup::GROUP_LEN` of them.
    pub fn prove_global_logup_group(
        &self,
        tables: &[ChunkTable],
        under: &GlobalChallenges,
    ) -> Result<Proof<Sc>, ProveRiscvError> {
        self.global
            .prove_group_of(tables, under.alpha, under.beta)
            .map_err(|message| ProveRiscvError::GlobalLogUp { message })
    }

    fn image_and_entry(&self) -> &(ImageTable, [Kb; 3]) {
        self.program
            .as_ref()
            .expect("the global LogUp needs the program; build the machine with it")
    }

    /// [`Self::prove_global_logup`] over tables handed in: a block's tables in chunk order,
    /// whichever machines proved the chunks and kept them ([`Self::take_chunk_tables`]).
    pub fn prove_global_logup_over(
        &self,
        tables: &[ChunkTable],
    ) -> Result<GlobalLogUpProof, ProveRiscvError> {
        let (image, pc_start) = self
            .program
            .as_ref()
            .expect("the global LogUp needs the program; build the machine with it");
        let vm_vk_digest = image
            .commitment()
            .vm_vk_digest(&riscv_program_commit(&self.vk), pc_start);
        self.global
            .prove(&vm_vk_digest, image, tables)
            .map_err(|message| ProveRiscvError::GlobalLogUp { message })
    }

    /// Prove the whole program into a serializable bundle: one [`Proof`] per record, in order, plus
    /// the shared verifying key.
    ///
    /// Chunks are proved in bounded-concurrency batches (see [`prove_concurrency`]); each record is
    /// wrapped via [`prepare_chunk_shaped`] before [`Self::prove_chunk`]. The batch bound caps peak
    /// memory since every in-flight chunk holds a full proving working set.
    /// Whitelist mode: pin `record`'s proof shape before it is packaged for the GPU (see
    /// [`shape_record`]). A no-op with the whitelist off.
    pub fn shape_record(&self, record: &mut EmulationRecord) {
        if self.bucket {
            shape_record(&self.chips, record);
        }
    }

    /// [`prepare_chunk_shaped`] with this machine's chips and mode: the one packaging step a
    /// pipeline calls per record.
    pub fn prepare_chunk_shaped(&self, record: EmulationRecord) -> PreparedChunk {
        prepare_chunk_shaped(&self.chips, record, self.bucket)
    }

    /// [`try_prepare_chunk_shaped`] with this machine's chips and mode.
    pub fn try_prepare_chunk_shaped(
        &self,
        record: EmulationRecord,
    ) -> Result<PreparedChunk, CatchAllShape> {
        try_prepare_chunk_shaped(&self.chips, record, self.bucket)
    }

    /// Whitelist mode: refuse the first record that selects the catch-all shape (see
    /// [`check_chunk_shape`]). A no-op with the whitelist off.
    pub fn check_chunk_shapes(&self, records: &[EmulationRecord]) -> Result<(), CatchAllShape> {
        if !self.bucket {
            return Ok(());
        }
        records
            .iter()
            .try_for_each(|record| check_chunk_shape(&self.chips, record))
    }

    pub fn prove(&self, records: &[EmulationRecord]) -> Result<RiscvProof, ProveRiscvError> {
        self.prove_each(records.iter().map(Cow::Borrowed))
    }

    /// [`Self::prove`] on records the caller gives up: each is traced without the copy `prove`
    /// makes of it ([`build_ctx_owned`]; under `cuda`, staged for the device without one), and
    /// drops once its prove job is done with it rather than with the run.
    pub fn prove_owned(
        &self,
        records: Vec<EmulationRecord>,
    ) -> Result<RiscvProof, ProveRiscvError> {
        self.prove_each(records.into_iter().map(Cow::Owned))
    }

    fn prove_each<'a>(
        &self,
        records: impl IntoIterator<Item = Cow<'a, EmulationRecord>>,
    ) -> Result<RiscvProof, ProveRiscvError> {
        if self.program.is_none() {
            return Err(ProveRiscvError::GlobalLogUp {
                message: "the machine was built without its program, which the global LogUp \
                          needs"
                    .into(),
            });
        }
        // Whatever the run leaves in the machine's table map goes when the run ends. The
        // second phase takes the tables of a run that reaches it; those of a run that failed
        // part-way, by an error or a panic, are not the next run's.
        struct DiscardTables<'m>(&'m RiscvMachine);
        impl Drop for DiscardTables<'_> {
            fn drop(&mut self) {
                // A poisoned lock still guards the map, and this may run while unwinding.
                self.0
                    .chunk_tables
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clear();
            }
        }
        let _discard = DiscardTables(self);
        let chunk_proofs = par_in_prove_slots::<_, _, ProveRiscvError>(
            records,
            resolved_concurrency(self.concurrency),
            |idx, record| {
                // One span per chunk, around its context build and prove: under
                // `RUST_LOGGER=forest` it is the chunk's proving time, the prover's phases below it.
                // With chunks proved concurrently, a worker can interleave two chunks' work.
                let _span = tracing::info_span!("riscv_chunk_prove", chunk = idx).entered();
                let started = Instant::now();
                // The GPU staging takes the record owned, so a borrowed one is copied. The CPU
                // build traces a borrowed record from a copy and an owned one in place, which
                // consumes it, so the chunk index the prove line carries is read first. The shape
                // choice is part of the record's prove job, so its stage lands in the slot too.
                #[cfg(feature = "cuda")]
                let proof = self.try_prove_chunk(
                    &self.prepare_chunk_shaped(record.into_owned()),
                    idx,
                    false,
                )?;
                #[cfg(not(feature = "cuda"))]
                let proof = {
                    let pv_chunk = record.public_values.chunk;
                    let ctx = match record {
                        Cow::Borrowed(record) => build_ctx(&self.chips, record, self.bucket),
                        Cow::Owned(record) => build_ctx_owned(&self.chips, record, self.bucket),
                    };
                    self.try_prove_ctx(ctx_to_engine(&self.engine, ctx), idx, pv_chunk, false)?
                };
                tracing::info!(
                    "chunk {idx}: MLE prove OK ({} ms)",
                    started.elapsed().as_millis()
                );
                Ok(proof)
            },
        )?;
        // This run's tables and no other's: a second run on the machine at the same time
        // would have put its own among them.
        let kept = self
            .chunk_tables
            .lock()
            .expect("chunk tables poisoned")
            .len();
        if kept != chunk_proofs.len() {
            return Err(ProveRiscvError::GlobalLogUp {
                message: format!(
                    "the machine holds the Global tables of {kept} chunk(s) after proving {}: \
                     two runs at once on one machine",
                    chunk_proofs.len()
                ),
            });
        }
        let global = self.prove_global_logup()?;
        Ok(RiscvProof {
            vk: Arc::new(self.vk.clone()),
            chunk_proofs,
            global,
        })
    }

    /// Verify a bundle against this machine's *trusted* verifying key and program: per-chunk
    /// `engine.verify`, then the global LogUp over the chunks' cross-chunk events. Because the
    /// machine keygen'd `self.vk` and committed the program's image, no trusted argument is
    /// needed; the stateless [`verify_riscv`] takes them for deserialized bundles whose vk is
    /// untrusted.
    pub fn verify(&self, proof: &RiscvProof) -> Result<(), VerifyRiscvError> {
        let (image, pc_start) = self
            .program
            .as_ref()
            .expect("the global LogUp needs the program; build the machine with it");
        verify_chunks(&self.engine, &self.vk, &proof.chunk_proofs)?;
        let vm_vk_digest = image
            .commitment()
            .vm_vk_digest(&riscv_program_commit(&self.vk), pc_start);
        Ok(self.global.verify(
            &proof.chunk_proofs,
            &proof.global,
            &vm_vk_digest,
            &image.commitment(),
        )?)
    }

    /// The canonical verifying key.
    pub fn vk(&self) -> &MultiStarkVerifyingKey<Sc> {
        &self.vk
    }

    /// Whether this machine was built at `log_stacked_height`, with whitelist bucketing when
    /// `bucket`: the settings that, with the program, decide its keys.
    pub fn built_for(&self, log_stacked_height: usize, bucket: bool) -> bool {
        self.bucket == bucket
            && *self.engine.params() == riscv_params_with_128_bits_security(log_stacked_height)
    }

    /// The vk's app-independent pre-hash (see [`compute_vk_pre_hash`]) — this machine's keygen
    /// identity. The orchestrator uses it to assert that per-card keygens of the same program
    /// agree.
    pub fn vk_pre_hash(&self) -> <Sc as pico_mle_core::StarkProtocolConfig>::Digest {
        compute_vk_pre_hash(self.engine.config(), &self.vk.inner, RISCV_APP_PREP_AIR_IDS)
    }
}

/// Per-chunk `engine.verify(vk, ..)`, the first half of verifying a bundle.
fn verify_chunks(
    engine: &Engine,
    vk: &MultiStarkVerifyingKey<Sc>,
    chunk_proofs: &[Proof<Sc>],
) -> Result<(), VerifyRiscvError> {
    for (i, chunk_proof) in chunk_proofs.iter().enumerate() {
        let t_verify = Instant::now();
        engine
            .verify(vk, chunk_proof)
            .map_err(|source| VerifyRiscvError::Chunk { chunk: i, source })?;
        ledger::stage(
            "prove.verify",
            At::record(i as u64, None),
            Lane::VERIFY,
            t_verify,
            Instant::now(),
            || json!({ "ok": true, "kind": "bundle" }),
        );
        tracing::info!("chunk {i}: MLE verify OK");
    }
    Ok(())
}

/// Keygen the RISCV air set, transport the proving key, and prove every chunk on the MLE/WHIR
/// backend. Thin wrapper over [`RiscvMachine`]: no verification and no environment hooks, so the
/// returned [`RiscvProof`] can be serialized, inspected, or verified later by [`verify_riscv`].
pub fn prove_riscv(
    program: Arc<Program>,
    records: &[EmulationRecord],
    log_stacked_height: usize,
    bucket: bool,
) -> Result<RiscvProof, ProveRiscvError> {
    RiscvMachine::new(program, log_stacked_height, bucket)?.prove(records)
}

/// Prove one chunk from a host context, for a harness that drives the engine itself (to edit a
/// context before proving it): commits the context's Global table, proves, and appends the table
/// to `tables` for [`prove_global_logup`].
pub fn prove_host_ctx(
    engine: &Engine,
    d_pk: &DeviceMultiStarkProvingKey<Pb>,
    ctx: ProvingContext<HostPb>,
    tables: &mut Vec<ChunkTable>,
) -> Result<Proof<Sc>, pico_mle_core::ProverError<Engine>> {
    let (ctx, table) = commit_global_table(ctx, engine.params());
    tables.push(table);
    engine.prove(d_pk, ctx_to_engine(engine, ctx))
}

/// The second phase over chunks proved by [`prove_host_ctx`]: `tables` in chunk order, for the
/// whole block. Keygens the group machines and commits the program's image, so it is for
/// harnesses; a [`RiscvMachine`] holds both.
pub fn prove_global_logup(
    program: &Program,
    vk: &MultiStarkVerifyingKey<Sc>,
    tables: &[ChunkTable],
) -> Result<GlobalLogUpProof, ProveRiscvError> {
    prove_global_logup_grouped(
        program,
        vk,
        tables,
        pico_mle_core::global_logup::MAX_GROUP_LEN,
    )
}

/// [`prove_global_logup`] with `group_len` tables to a group (`GlobalLogUp::prove_grouped`).
#[doc(hidden)]
pub fn prove_global_logup_grouped(
    program: &Program,
    vk: &MultiStarkVerifyingKey<Sc>,
    tables: &[ChunkTable],
    group_len: usize,
) -> Result<GlobalLogUpProof, ProveRiscvError> {
    let riscv = &vk.inner.params;
    let image = ImageTable::new(program, riscv).map_err(|e| ProveRiscvError::GlobalLogUp {
        message: e.to_string(),
    })?;
    let pc_start = encode_public_value_pc_limbs(program.pc_start).map(Kb::from_u32);
    let vm_vk_digest = image
        .commitment()
        .vm_vk_digest(&riscv_program_commit(vk), &pc_start);
    GlobalLogUp::new(riscv)
        .prove_grouped(&vm_vk_digest, &image, tables, group_len)
        .map_err(|message| ProveRiscvError::GlobalLogUp { message })
}

/// Verify a *deserialized* bundle whose verifying key is untrusted (e.g. after a wire round-trip),
/// and check cross-chunk consistency with the global LogUp. When you already hold the machine,
/// prefer [`RiscvMachine::verify`].
///
/// `expected_vk_pre_hash`, `expected_app_commits`, and `program` are **trusted inputs** —
/// never taken from the bundle. `expected_app_commits` lists `(air_id, trusted commitment)` for
/// every app-identity preprocessed table (for a RISCV bundle:
/// `[(air_id::PROGRAM, <trusted program commitment>)]`); the SAME air-id set must have been
/// marked at keygen, since the lean pre-hash recomputation excludes exactly those commitments
/// and this explicit comparison is what binds them instead. The engine is rebuilt from
/// `proof.vk.inner.params`, so no height argument is needed.
pub fn verify_riscv(
    proof: &RiscvProof,
    expected_vk_pre_hash: <Sc as StarkProtocolConfig>::Digest,
    expected_app_commits: &[(usize, <Sc as StarkProtocolConfig>::Digest)],
    program: &ProgramIdentity,
) -> Result<(), VerifyRiscvError> {
    // Reconstruct the engine from the vk's (untrusted) system params. The KoalaBear hasher is
    // param-independent, so the recomputation below is canonical regardless.
    let engine: Engine = StarkEngine::new(proof.vk.inner.params.clone());

    // Bind the vk BODY (machine + shape) to the trusted pre-hash: recompute the lean
    // `hash(inner)` rather than trust the self-reported `pre_hash` field, and require it to
    // equal both the trusted hash and that field.
    let app_ids: Vec<usize> = expected_app_commits.iter().map(|(id, _)| *id).collect();
    let computed_pre_hash = compute_vk_pre_hash(engine.config(), &proof.vk.inner, &app_ids);
    if computed_pre_hash != expected_vk_pre_hash || proof.vk.pre_hash != computed_pre_hash {
        return Err(VerifyRiscvError::UnexpectedVerifyingKey);
    }

    // Bind the app-identity commitments the lean pre-hash deliberately excludes: each must
    // equal its trusted value. Without this, a bundle could swap the program table while
    // keeping a valid (app-independent) pre-hash.
    for &(air_id, expected_commit) in expected_app_commits {
        let got = proof
            .vk
            .inner
            .per_air
            .get(air_id)
            .and_then(|avk| avk.preprocessed_data.as_ref())
            .map(|p| p.commit);
        if got != Some(expected_commit) {
            return Err(VerifyRiscvError::UnexpectedAppCommitment { air_id });
        }
    }

    verify_chunks(&engine, &proof.vk, &proof.chunk_proofs)?;
    // The key is the trusted machine's; the real-row bound reads its Global bus, so a trusted key
    // that is not a RISCV machine's stops here.
    check_global_bus(&proof.vk.inner).map_err(VerifyRiscvError::NotARiscvMachine)?;
    Ok(GlobalLogUp::new(&proof.vk.inner.params).verify(
        &proof.chunk_proofs,
        &proof.global,
        &program.vm_vk_digest(&proof.vk),
        &program.image,
    )?)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::compiler::riscv::{instruction::Instruction, opcode::Opcode, program::Program};

    /// Prebuilt RV64 fibonacci guest committing `(n, F(n), F(n+1))` as three 32-byte big-endian
    /// words, byte-identical to `perf/bench_data/rv64/fib-elf`. Keep it prebuilt: a rebuild, from
    /// `examples/fibonacci/app` or anywhere else, is a different ELF with a different program id.
    const RV64_FIB_ELF: &[u8] = include_bytes!("../../compiler/test_elf/fib-elf");

    /// The default follows the host's memory: one chunk at a time where a second working set
    /// does not fit, four on a large host.
    #[cfg(not(feature = "cuda"))]
    #[test]
    fn the_default_concurrency_follows_the_hosts_memory() {
        let gib = |n: u64| n << 30;
        for (memory, chunks) in [
            (0, 1),
            (gib(4), 1),
            (gib(8), 1),
            (gib(11) + (gib(1) >> 1), 1),
            (gib(12), 2),
            (gib(15), 2),
            (gib(16), 3),
            (gib(19), 3),
            (gib(20), 4),
            (gib(920), 4),
        ] {
            assert_eq!(concurrency_for_memory(memory), chunks, "{memory} bytes");
        }
        assert!((1..=4).contains(&default_prove_concurrency()));
    }

    /// An explicit concurrency outranks `PROVE_CONCURRENCY`; without one the environment decides.
    ///
    /// Asserted in a child process, because `set_var` in a live test binary races every other
    /// thread's `getenv`.
    #[test]
    fn an_explicit_concurrency_outranks_the_environment() {
        const MARKER: &str = "[env-probe] an explicit concurrency outranked PROVE_CONCURRENCY";
        const CHILD_VAR: &str = "PICO_CONCURRENCY_ENV_PROBE";
        const TEST_NAME: &str =
            "mle::machine::riscv::tests::an_explicit_concurrency_outranks_the_environment";

        if std::env::var(CHILD_VAR).is_ok() {
            assert_eq!(
                resolved_concurrency(None),
                7,
                "the child's env was not applied"
            );
            assert_eq!(
                resolved_concurrency(Some(std::num::NonZeroUsize::new(2).unwrap())),
                2,
                "PROVE_CONCURRENCY outranked an explicit argument"
            );
            println!("{MARKER}");
            return;
        }

        let exe = std::env::current_exe().expect("test binary path");
        let out = std::process::Command::new(exe)
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_VAR, "1")
            .env("PROVE_CONCURRENCY", "7")
            .output()
            .expect("re-run this test binary");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "child failed: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains(MARKER),
            "child ran no assertion (a stale --exact name matches nothing and still exits 0): \
             {stdout}"
        );
    }

    /// `(F(n), F(n+1))` in wrapping `u32`, recomputed here so the assertions compare against a
    /// derived value rather than a recorded byte string.
    fn host_fib_u32(n: u32) -> (u32, u32) {
        let (mut a, mut b) = (0u32, 1u32);
        for _ in 0..n {
            let next = a.wrapping_add(b);
            a = b;
            b = next;
        }
        (a, b)
    }

    /// Decode the guest's commit stream: three 32-byte big-endian words.
    fn decode_fib_commit(committed: &[u8]) -> (u32, u32, u32) {
        assert_eq!(
            committed.len(),
            96,
            "expected three 32-byte words from the fib guest, got {} byte(s) — if this is 0 the \
             ELF was rebuilt from a guest that does not commit",
            committed.len()
        );
        let word = |i: usize| -> u32 {
            let w = &committed[i * 32..(i + 1) * 32];
            assert!(
                w[..28].iter().all(|b| *b == 0),
                "word {i} does not fit in u32: {w:02x?}"
            );
            u32::from_be_bytes([w[28], w[29], w[30], w[31]])
        };
        (word(0), word(1), word(2))
    }

    fn fib_stdin(n: u32) -> EmulatorStdin {
        let mut builder =
            EmulatorStdin::new_builder::<crate::configs::stark_config::KoalaBearPoseidon2>();
        builder.write(&n);
        builder.finalize()
    }

    fn fib_program() -> Arc<Program> {
        crate::compiler::riscv::compiler::Compiler::new(
            crate::compiler::riscv::compiler::SourceType::RISCV,
            RV64_FIB_ELF,
        )
        .expect("failed to parse the prebuilt RV64 fib ELF")
        .compile()
    }

    /// Every field stated: `EmulatorOpts::default` reads `CHUNK_SIZE` and `CHUNK_BATCH_SIZE`,
    /// so a `..Default::default()` here would leave these tests measuring the
    /// environment they are meant to be independent of.
    fn fixed_opts(chunk_size: u32) -> EmulatorOpts {
        EmulatorOpts {
            chunk_size,
            chunk_batch_size: 1,
            max_cycles: Some(1 << 32),
            cycle_tracker: false,
            cost_estimator: false,
            snapshot_main: SnapshotMainMode::Interpreter,
            replay_workers: crate::emulator::opts::ReplayWorkers::Interpreter,
            ladder_fit: false,
        }
    }

    /// The committed bytes come back and decode to what the host computed.
    #[test]
    fn emulate_returns_the_guests_committed_bytes() {
        for n in [10u32, 20, 90] {
            let out = emulate_with_opts(fib_program(), &fib_stdin(n), fixed_opts(1 << 22))
                .expect("fib emulation");

            assert!(
                !out.committed_bytes.is_empty(),
                "n={n}: the guest committed nothing — a test against a non-committing guest \
                 asserts nothing"
            );
            assert!(!out.records.is_empty(), "n={n}: no records");
            assert!(out.cycles > 0, "n={n}: zero cycles emulated");

            let (got_n, got_a, got_b) = decode_fib_commit(&out.committed_bytes);
            let (want_a, want_b) = host_fib_u32(n);
            assert_eq!(got_n, n, "n={n}: guest echoed the wrong input");
            assert_eq!(
                got_a, want_a,
                "n={n}: committed F(n) disagrees with the host"
            );
            assert_eq!(
                got_b, want_b,
                "n={n}: committed F(n+1) disagrees with the host"
            );
        }
    }

    /// An option this path cannot honour is reported, not ignored and not fatal.
    #[test]
    fn emulate_with_opts_refuses_an_option_it_cannot_honour() {
        let opts = fixed_opts(1 << 22).with_snapshot_main(SnapshotMainMode::Aot);
        let err = emulate_with_opts(fib_program(), &fib_stdin(10), opts)
            .expect_err("Aot must not be accepted");
        assert!(matches!(err, EmulateError::UnsupportedSnapshotMain(_)));

        let opts = fixed_opts(1 << 22).with_replay_workers(ReplayWorkers::Aot);
        let err = emulate_with_opts(fib_program(), &fib_stdin(10), opts)
            .expect_err("AOT replay workers must not be accepted");
        assert!(matches!(
            err,
            EmulateError::UnsupportedReplayWorkers(ReplayWorkers::Aot)
        ));
    }

    /// An option this path *does* accept is honoured, not drained and dropped.
    #[test]
    fn emulate_with_opts_returns_the_tracking_it_was_asked_for() {
        let stdin = fib_stdin(10);

        let off = emulate_with_opts(fib_program(), &stdin, fixed_opts(1 << 22)).expect("off");
        assert!(off.reports.iter().all(|r| r.cycle_tracker.is_none()));
        assert!(off.reports.iter().all(|r| r.host_cycle_estimator.is_none()));

        let on = emulate_with_opts(
            fib_program(),
            &stdin,
            fixed_opts(1 << 22)
                .with_cycle_tracker()
                .with_cost_estimator(),
        )
        .expect("on");
        assert!(
            on.reports.iter().all(|r| r.cycle_tracker.is_some()),
            "cycle_tracker was accepted, paid for and discarded"
        );
        assert!(
            on.reports.iter().all(|r| r.host_cycle_estimator.is_some()),
            "cost_estimator was accepted, paid for and discarded"
        );
    }

    /// An emulation failure is returned, not fatal: `max_cycles` is usable as a bound.
    #[test]
    fn emulate_with_opts_reports_a_failed_emulation() {
        let opts = EmulatorOpts {
            max_cycles: Some(64),
            ..fixed_opts(1 << 22)
        };
        let err = emulate_with_opts(fib_program(), &fib_stdin(90), opts)
            .expect_err("64 cycles cannot finish fib");
        assert!(matches!(
            err,
            EmulateError::Emulation(EmulationError::ExceededCycleLimit(_))
        ));
    }

    /// The caller's `chunk_size` decides the chunking, and chunking does not change the output.
    #[test]
    fn emulate_with_opts_honours_the_callers_chunk_size() {
        let stdin = fib_stdin(10);
        let whole =
            emulate_with_opts(fib_program(), &stdin, fixed_opts(1 << 22)).expect("one chunk");
        let split = emulate_with_opts(fib_program(), &stdin, fixed_opts(2048)).expect("split");

        assert_eq!(whole.chunks, 1, "a 2^22 chunk holds this whole run");
        assert!(
            split.chunks > whole.chunks,
            "a 2048-cycle chunk should split a {}-cycle run: {} vs {} chunk(s)",
            split.cycles,
            split.chunks,
            whole.chunks
        );
        // `records` also carries the deferred records the split emits at the end, so it runs ahead
        // of the chunk count on both arms.
        assert!(split.records.len() >= split.chunks as usize);
        assert_eq!(
            whole.committed_bytes, split.committed_bytes,
            "chunking must not change what the guest committed"
        );
        assert_eq!(
            whole.cycles, split.cycles,
            "chunking must not change cycles"
        );
    }

    /// Every CPU chunk of a split run reaches trace generation, with the shape chosen or not, and
    /// across more records than one batch of slots holds.
    #[test]
    fn trace_records_reaches_every_cpu_chunk() {
        let out = emulate_with_opts(fib_program(), &fib_stdin(10), fixed_opts(2048))
            .expect("split fib emulation");
        assert!(
            out.chunks > 2,
            "a run of {} chunk(s) fills no second batch of two slots",
            out.chunks
        );
        let chips = RiscvChipType::<Kb>::all_chips();
        for bucket in [false, true] {
            let report = trace_records(&chips, &out.records, bucket, NonZeroUsize::new(2));
            assert_eq!(report.records, out.records.len(), "bucket={bucket}");
            assert_eq!(report.cpu_chunks, out.chunks as usize, "bucket={bucket}");
            assert_eq!(
                report.cpu_chunks_traced, report.cpu_chunks,
                "bucket={bucket}: a CPU chunk skipped trace generation"
            );
            assert!(report.traces >= report.cpu_chunks, "bucket={bucket}");
        }
    }

    #[test]
    fn augment_clone_facts_name_the_history_only_on_a_record_that_carries_one() {
        let out = emulate_with_opts(fib_program(), &fib_stdin(10), fixed_opts(2048))
            .expect("split fib emulation");
        let chunk = out
            .records
            .iter()
            .find(|record| record.is_cpu_chunk)
            .expect("a CPU chunk");
        assert!(chunk.history.is_some(), "a CPU chunk without a history");
        let facts = augment_clone_facts(chunk);
        assert_eq!(facts["trace_source"], "history");
        assert!(facts["history_bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 0));

        let facts = augment_clone_facts(&EmulationRecord::default());
        assert!(facts["trace_source"].is_null(), "{facts}");
        assert!(facts["history_bytes"].is_null(), "{facts}");
    }

    /// With no CPU chip the CPU chunks reach no trace generation, and the report says so rather
    /// than counting the chunks it was handed.
    #[test]
    fn trace_records_reports_no_cpu_chunk_traced_without_the_cpu_chip() {
        let out = emulate_with_opts(fib_program(), &fib_stdin(10), fixed_opts(2048))
            .expect("split fib emulation");
        let chips: Vec<_> = RiscvChipType::<Kb>::all_chips()
            .into_iter()
            .filter(|chip| air_id_for(&chip.name()) != Some(air_id::CPU))
            .collect();
        let report = trace_records(&chips, &out.records, false, NonZeroUsize::new(2));
        assert!(report.cpu_chunks > 0);
        assert_eq!(report.cpu_chunks_traced, 0);
    }

    /// `par_bounded` never has more than its bound in flight, hands every job its item's index,
    /// returns the results in the items' order, and does not start a batch after one that failed.
    #[test]
    fn par_bounded_keeps_its_bound_and_the_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        for bound in [1usize, 2, 3, 8] {
            let in_flight = AtomicUsize::new(0);
            let most = AtomicUsize::new(0);
            let squares =
                par_bounded::<_, _, std::convert::Infallible>(0..7usize, bound, |idx, n| {
                    assert_eq!(idx, n);
                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    Ok(n * n)
                })
                .unwrap_or_else(|never| match never {});
            assert_eq!(squares, [0, 1, 4, 9, 16, 25, 36]);
            assert!(most.load(Ordering::SeqCst) <= bound, "bound {bound}");
        }

        let started = std::sync::Mutex::new(Vec::new());
        let failed = par_bounded(0..7usize, 2, |_, n| {
            started.lock().unwrap().push(n);
            if n == 2 {
                Err("the third item")
            } else {
                Ok(n)
            }
        });
        assert_eq!(failed, Err("the third item"));
        // Items 0 and 1 are the first batch, 2 and 3 the one that fails (its other item may or
        // may not have started); the batches after it are never started.
        let mut started = started.into_inner().unwrap();
        started.sort_unstable();
        assert!(
            started == [0, 1, 2] || started == [0, 1, 2, 3],
            "{started:?}"
        );
    }

    /// A job's slot names its record by its place in proving order, its CPU chunk by the CPU chunks
    /// before it (a deferred record has none) and its lane by its place in its batch; results come
    /// back in record order across batches. The stage ledger reads all three.
    #[cfg(feature = "stage-ledger")]
    #[test]
    fn par_in_prove_slots_names_each_record_and_returns_them_in_order() {
        let records: Vec<EmulationRecord> = [true, false, true, true, false]
            .into_iter()
            .map(|is_cpu_chunk| EmulationRecord {
                is_cpu_chunk,
                ..Default::default()
            })
            .collect();
        let named =
            par_in_prove_slots::<_, _, std::convert::Infallible>(&records, 2, |idx, record| {
                let slot = ledger::current_prove_slot().expect("a job runs inside its slot");
                assert_eq!(slot.record, idx as u64);
                Ok((idx, slot.chunk, slot.slot, record.is_cpu_chunk))
            })
            .unwrap_or_else(|never| match never {});
        assert_eq!(
            named,
            [
                (0, Some(0), 0, true),
                (1, None, 1, false),
                (2, Some(1), 0, true),
                (3, Some(2), 1, true),
                (4, None, 0, false),
            ]
        );
    }

    /// A failed record ends the run at its batch: no later batch starts.
    #[test]
    fn par_in_prove_slots_starts_no_batch_after_a_failed_one() {
        let records = vec![EmulationRecord::default(); 5];
        let started = std::sync::Mutex::new(Vec::new());
        let result = par_in_prove_slots::<_, (), usize>(&records, 2, |idx, _| {
            started.lock().unwrap().push(idx);
            if idx == 2 {
                Err(idx)
            } else {
                Ok(())
            }
        });
        assert_eq!(result, Err(2));
        let started = started.into_inner().unwrap();
        assert!(started.contains(&2), "the failing record never ran");
        assert!(!started.contains(&4), "a batch after the failed one ran");
    }

    /// `CHUNK_SIZE` must not reach `emulate_with_opts`.
    ///
    /// Asserted in a child process, because `set_var` in a live test binary races every other
    /// thread's `getenv`.
    #[test]
    fn chunk_size_env_does_not_reach_emulate_with_opts() {
        const MARKER: &str = "[env-probe] emulate_with_opts ignored CHUNK_SIZE";
        const CHILD_VAR: &str = "PICO_EMULATE_ENV_PROBE";
        const TEST_NAME: &str =
            "mle::machine::riscv::tests::chunk_size_env_does_not_reach_emulate_with_opts";

        if std::env::var(CHILD_VAR).is_ok() {
            // 2048 would split this run into several chunks if the environment were read.
            let out = emulate_with_opts(fib_program(), &fib_stdin(10), fixed_opts(1 << 22))
                .expect("fib emulation");
            assert_eq!(out.chunks, 1, "CHUNK_SIZE reached emulate_with_opts");
            println!("{MARKER}");
            return;
        }

        let exe = std::env::current_exe().expect("test binary path");
        let child = std::process::Command::new(exe)
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env("CHUNK_SIZE", "2048")
            .env(CHILD_VAR, "1")
            .output()
            .expect("re-run this test binary");
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success(),
            "child failed:\n{stdout}{}",
            String::from_utf8_lossy(&child.stderr)
        );
        // `--exact` against a stale name matches nothing and still exits 0.
        assert!(
            stdout.contains(MARKER),
            "child did not run the body — is TEST_NAME still this test's path?\n{stdout}"
        );
    }

    /// Minimal non-empty program: enough for the ProgramChip preprocessed table (keygen-only
    /// tests; never emulated).
    fn test_program() -> Program {
        Program {
            instructions: vec![Instruction::new(Opcode::ADD, 0, 0, 0, false, false)].into(),
            pc_start: 0,
            pc_base: 0,
            memory_image: Default::default(),
            preprocessed_shape: None,
            profiled_functions: Default::default(),
        }
    }
    // The CPU-engine verify tests below (and their fixtures/codec helpers) are compiled out under
    // `cuda`, leaving several of these imports unused in that configuration only.
    #[cfg_attr(feature = "cuda", allow(unused_imports))]
    use pico_mle_core::{
        codec::{Decode, Encode},
        keygen::types::{LinearConstraint, MultiStarkVerifyingKey},
        proof::Proof,
        test_utils::{test_system_params_small, FibFixture, TestFixture},
        StarkEngine,
    };

    /// A small, self-consistent single-chunk bundle proven on the **CPU engine** — the exact engine
    /// [`verify_riscv`] reconstructs from the vk params, so an untampered proof verifies and only
    /// tampering breaks it. The bundle carries one dummy AIR, not the RISCV set, so it exercises only
    /// `verify_riscv`'s early-exit paths (vk-trust + per-chunk verify), both of which return
    /// before the global LogUp is looked at; its second phase here is a placeholder.
    ///
    /// CPU-only: exercises the pure-verify guards, which need no GPU backend.
    #[cfg(not(feature = "cuda"))]
    fn small_cpu_bundle() -> RiscvProof {
        let engine: Engine = StarkEngine::new(test_system_params_small(2, 5, 3));
        let (vk, proof) = FibFixture::new(0, 1, 1 << 5).keygen_and_prove(&engine);
        engine
            .verify(&vk, &proof)
            .expect("fixture proof must verify under the CPU engine");
        RiscvProof {
            vk: Arc::new(vk),
            global: placeholder_global(&proof),
            chunk_proofs: vec![proof],
        }
    }

    /// A second phase for a fixture bundle whose checks return before it is read.
    #[cfg(not(feature = "cuda"))]
    fn placeholder_global(proof: &Proof<Sc>) -> GlobalLogUpProof {
        GlobalLogUpProof {
            pow_witness: Kb::ZERO,
            image_proof: proof.clone(),
            group_proofs: vec![],
        }
    }

    /// A program identity for the same fixtures.
    #[cfg(not(feature = "cuda"))]
    fn placeholder_program() -> ProgramIdentity {
        ProgramIdentity {
            pc_start: [Kb::ZERO; 3],
            image: ImageCommitment {
                commit: [Kb::ZERO; 8],
                log_height: 16,
            },
        }
    }

    /// A bundle whose vk does not match the trusted `expected_vk_pre_hash` is rejected with
    /// `UnexpectedVerifyingKey` before any proof byte is inspected — the guard that stops a
    /// deserialized bundle from shipping a self-consistent vk of the prover's choosing.
    #[cfg(not(feature = "cuda"))]
    #[test]
    fn verify_riscv_rejects_wrong_vk() {
        let bundle = small_cpu_bundle();
        let mut wrong = bundle.vk.pre_hash;
        wrong[0] += Kb::ONE; // Digest = [Kb; DIGEST_SIZE]; perturb one limb
        assert!(matches!(
            verify_riscv(&bundle, wrong, &[], &placeholder_program()),
            Err(VerifyRiscvError::UnexpectedVerifyingKey)
        ));
    }

    /// The substitution attack proper: the bundle's `pre_hash` field *and* the trusted `expected`
    /// both hold the honest value, but the vk **body** is tampered. `verify_riscv` must recompute
    /// `hash(inner)` and reject — a guard that trusted the self-reported `pre_hash` field alone would
    /// wrongly accept this.
    #[cfg(not(feature = "cuda"))]
    #[test]
    fn verify_riscv_rejects_vk_body_substitution() {
        let honest = small_cpu_bundle();
        let expected = honest.vk.pre_hash; // trusted honest hash

        // Tamper the vk body (any change flips hash(inner)) while pinning `pre_hash` to `expected`.
        let mut inner = honest.vk.inner.clone();
        inner.trace_height_constraints.push(LinearConstraint {
            coefficients: vec![0],
            threshold: 1,
        });
        let forged = RiscvProof {
            vk: Arc::new(MultiStarkVerifyingKey {
                inner,
                pre_hash: expected,
            }),
            chunk_proofs: honest.chunk_proofs.clone(),
            global: honest.global.clone(),
        };
        assert!(matches!(
            verify_riscv(&forged, expected, &[], &placeholder_program()),
            Err(VerifyRiscvError::UnexpectedVerifyingKey)
        ));
    }

    /// A decodable-but-invalid chunk proof surfaces as `Chunk { chunk, .. }`, making that variant
    /// test-reachable. The proof is first round-tripped through the versioned codec (a live
    /// `Proof::decode`), then one commitment is perturbed so the proof *shape* stays valid but
    /// Fiat-Shamir no longer agrees. (Raw malformed-byte decode rejection is covered by the codec
    /// tests.)
    #[cfg(not(feature = "cuda"))]
    #[test]
    fn verify_riscv_rejects_tampered_chunk() {
        let bundle = small_cpu_bundle();
        let bytes = bundle.chunk_proofs[0].encode_to_vec().unwrap();
        let mut proof = Proof::<Sc>::decode_from_bytes(&bytes).unwrap();
        assert_eq!(
            proof, bundle.chunk_proofs[0],
            "codec round-trip must be exact"
        );
        proof.common_main_commit[0] += Kb::ONE; // well-formed, but no longer a valid commitment
        let vk = bundle.vk.clone();
        let vk_hash = vk.pre_hash;
        let tampered = RiscvProof {
            vk,
            global: bundle.global.clone(),
            chunk_proofs: vec![proof],
        };
        assert!(matches!(
            verify_riscv(&tampered, vk_hash, &[], &placeholder_program()),
            Err(VerifyRiscvError::Chunk { chunk: 0, .. })
        ));
    }

    /// Keys built through `keygen_reusing`, which reuses the previous program's tables, are
    /// byte-identical to a fresh keygen, with and without whitelist bucketing.
    #[test]
    fn keygen_reusing_another_programs_tables_matches_a_fresh_keygen() {
        use crate::compiler::riscv::compiler::{Compiler, SourceType};
        // The cache holds one machine's tables: no other test keygens while this one reads it.
        let _exclusive = KEYGEN_REUSE_TEST_LOCK
            .write()
            .unwrap_or_else(|e| e.into_inner());
        // A height no other test keygens at, so the process-wide cache entry is this test's.
        const HEIGHT: usize = 21;
        let engine: Engine = StarkEngine::new(riscv_params_with_128_bits_security(HEIGHT));
        let compile = |elf: &[u8]| -> Arc<Program> {
            Compiler::new(SourceType::RISCV, elf).unwrap().compile()
        };
        let programs = [
            Arc::new(test_program()),
            compile(include_bytes!("../../compiler/test_elf/fib-elf")),
            compile(include_bytes!(
                "../../compiler/test_elf/riscv64im-pico-fibnacci-elf"
            )),
        ];
        let bytes = |vk: &MultiStarkVerifyingKey<Sc>| bincode::serialize(vk).unwrap();
        for bucket in [false, true] {
            let mut program_commits = Vec::new();
            for (i, program) in programs.iter().enumerate() {
                let airs = mle_riscv_air_refs(program.clone(), bucket);
                let reused = KEYGEN_REUSE
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|c| c.log_stacked_height == HEIGHT && c.bucket == bucket);
                assert_eq!(
                    reused,
                    i > 0,
                    "program {i}: reuse taken only after the first"
                );
                let (pk, vk) = keygen_reusing(&engine, &airs, HEIGHT, bucket);
                let (fresh_pk, fresh_vk) = engine.keygen_with_app_prep_and_required(
                    &airs,
                    RISCV_APP_PREP_AIR_IDS,
                    RISCV_REQUIRED_AIR_IDS,
                );
                assert_eq!(bytes(&vk), bytes(&fresh_vk), "verifying keys differ");
                assert_eq!(pk.vk_pre_hash, fresh_pk.vk_pre_hash);
                for (a, b) in pk.per_air.iter().zip(&fresh_pk.per_air) {
                    assert_eq!(
                        a.preprocessed_data.as_ref().map(|d| d.commit()),
                        b.preprocessed_data.as_ref().map(|d| d.commit()),
                        "{}: prover-side preprocessed data differs",
                        a.air_name
                    );
                }
                // Every table but the program's is handed on, the AIRs without one as empty.
                for (id, prep) in non_app_preps(&pk).iter().enumerate() {
                    assert_eq!(
                        prep.is_none(),
                        RISCV_APP_PREP_AIR_IDS.contains(&id),
                        "{}: handed on as reusable exactly when it is not an app table",
                        airs[id].name()
                    );
                }
                program_commits.push(riscv_program_commit(&vk));
            }
            // Reuse crossed programs with different program tables, not a repeat of one.
            assert!(program_commits.windows(2).all(|w| w[0] != w[1]));
        }
    }

    /// Lean pre-hash semantics on a real RISCV keygen: mutating the **program-table** commitment
    /// (app identity, excluded from the preimage) leaves the pre-hash unchanged, while mutating
    /// the **byte-table** commitment or the program table's geometry (machine/shape data, kept in
    /// the preimage) changes it. Also pins the unmarked semantics: with no app marks, the
    /// program commitment IS covered.
    #[test]
    fn lean_pre_hash_excludes_exactly_the_app_commitment() {
        let engine: Engine = StarkEngine::new(riscv_params_with_128_bits_security(22));
        let airs = mle_riscv_air_refs(Arc::new(test_program()), false);
        let (_, vk) = engine.keygen_with_app_prep_and_required(
            &airs,
            RISCV_APP_PREP_AIR_IDS,
            RISCV_REQUIRED_AIR_IDS,
        );

        let base = compute_vk_pre_hash(engine.config(), &vk.inner, RISCV_APP_PREP_AIR_IDS);
        assert_eq!(base, vk.pre_hash, "keygen must use the same lean SSOT");

        // Program commitment (app identity): excluded → pre-hash unchanged.
        let mut inner = vk.inner.clone();
        inner.per_air[air_id::PROGRAM]
            .preprocessed_data
            .as_mut()
            .unwrap()
            .commit[0] += Kb::ONE;
        assert_eq!(
            compute_vk_pre_hash(engine.config(), &inner, RISCV_APP_PREP_AIR_IDS),
            base,
            "program commitment must NOT be covered by the lean pre-hash"
        );
        // ... but with no app marks it IS covered (per-air machine-table semantics).
        assert_ne!(
            compute_vk_pre_hash(engine.config(), &inner, &[]),
            compute_vk_pre_hash(engine.config(), &vk.inner, &[]),
            "unmarked per-air commitments must be covered"
        );

        // Byte-table commitment (machine constant): kept → pre-hash changes.
        let mut inner = vk.inner.clone();
        inner.per_air[air_id::BYTE]
            .preprocessed_data
            .as_mut()
            .unwrap()
            .commit[0] += Kb::ONE;
        assert_ne!(
            compute_vk_pre_hash(engine.config(), &inner, RISCV_APP_PREP_AIR_IDS),
            base,
            "byte-table commitment must be covered"
        );

        // Program-table geometry (shape data): kept → pre-hash changes.
        let mut inner = vk.inner.clone();
        inner.per_air[air_id::PROGRAM]
            .preprocessed_data
            .as_mut()
            .unwrap()
            .hypercube_dim += 1;
        assert_ne!(
            compute_vk_pre_hash(engine.config(), &inner, RISCV_APP_PREP_AIR_IDS),
            base,
            "program-table geometry must be covered"
        );
    }

    /// The substitution the lean pre-hash deliberately does not catch: swap the program-table
    /// commitment in the vk body while keeping the (app-independent) `pre_hash` field honest.
    /// `verify_riscv` must reject it via the explicit `expected_app_commits` comparison — the
    /// check that carries the program binding the pre-hash deliberately does not.
    #[test]
    fn verify_riscv_rejects_program_commit_substitution() {
        let engine: Engine = StarkEngine::new(riscv_params_with_128_bits_security(22));
        let airs = mle_riscv_air_refs(Arc::new(test_program()), false);
        let (_, vk) = engine.keygen_with_app_prep_and_required(
            &airs,
            RISCV_APP_PREP_AIR_IDS,
            RISCV_REQUIRED_AIR_IDS,
        );
        let trusted_pre_hash = vk.pre_hash;
        let trusted_program_commit = riscv_program_commit(&vk);

        // A bundle under the trusted key and commitment, with no chunk: it gets past both checks
        // and is refused only where the block's second phase is verified, for holding no chunk.
        let program = test_program();
        let riscv = &vk.inner.params;
        let identity = ProgramIdentity::new(&program, riscv).expect("an empty image fits");
        let global = GlobalLogUp::new(riscv)
            .prove(
                &identity.vm_vk_digest(&vk),
                &ImageTable::new(&program, riscv).unwrap(),
                &[],
            )
            .expect("the image group proves");
        let honest = RiscvProof {
            vk: Arc::new(vk.clone()),
            chunk_proofs: vec![],
            global: global.clone(),
        };
        assert!(
            matches!(
                verify_riscv(
                    &honest,
                    trusted_pre_hash,
                    &[(air_id::PROGRAM, trusted_program_commit)],
                    &identity,
                ),
                Err(VerifyRiscvError::GlobalLogUp(GlobalLogUpError::NoChunks))
            ),
            "the trusted commitment must get past the commitment check"
        );

        // Swap the program commitment; the lean pre-hash stays valid — only the explicit
        // app-commitment check can catch this.
        let mut inner = vk.inner.clone();
        inner.per_air[air_id::PROGRAM]
            .preprocessed_data
            .as_mut()
            .unwrap()
            .commit[0] += Kb::ONE;
        let forged = RiscvProof {
            vk: Arc::new(MultiStarkVerifyingKey {
                inner,
                pre_hash: trusted_pre_hash,
            }),
            chunk_proofs: vec![],
            global,
        };
        assert!(matches!(
            verify_riscv(
                &forged,
                trusted_pre_hash,
                &[(air_id::PROGRAM, trusted_program_commit)],
                &identity,
            ),
            Err(VerifyRiscvError::UnexpectedAppCommitment {
                air_id: air_id::PROGRAM
            })
        ));
    }

    /// A CPU machine's device frees a chunk's stacked matrix and codeword between the commit
    /// and the opening. Every proof is the same if `from_airs` stops asking for that.
    #[cfg(not(feature = "cuda"))]
    #[test]
    fn a_cpu_machine_does_not_keep_a_chunks_commit_matrices() {
        let _keygen = KEYGEN_REUSE_TEST_LOCK
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let airs = mle_riscv_air_refs(Arc::new(test_program()), false);
        let machine = RiscvMachine::from_airs(airs, 20, false).expect("riscv keygen");
        assert!(!machine.engine.device().keeps_commit_matrices());
    }

    /// A single dummy AIR through the full production chain: keygen → prove → codec round-trip →
    /// verify on the CPU engine. Pins that a proof survives versioned (de)serialization and still
    /// verifies.
    #[cfg(not(feature = "cuda"))]
    #[test]
    fn single_air_full_chain_prove_codec_verify() {
        let engine: Engine = StarkEngine::new(test_system_params_small(2, 5, 3));
        let fixture = FibFixture::new(0, 1, 1 << 5);
        let (pk, vk) = fixture.keygen(&engine);
        let proof = fixture.prove(&engine, &pk);

        let bytes = proof.encode_to_vec().expect("encode");
        let decoded = Proof::<Sc>::decode_from_bytes(&bytes).expect("decode");
        assert_eq!(decoded, proof, "codec round-trip must be exact");

        engine
            .verify(&vk, &decoded)
            .expect("decoded proof must verify");
    }

    /// The RISCV air table is position-indexed (`INCLUDED[i].1 == i`), chip names round-trip through
    /// `air_id_for`, the named `air_id::*` constants agree with their table rows, and
    /// `mle_riscv_air_refs` yields exactly one air ref per table row — the positional invariant
    /// `build_ctx` relies on to map an active chip's name to its AIR id.
    #[test]
    fn included_air_table_is_position_indexed() {
        for (i, (name, id)) in INCLUDED.iter().enumerate() {
            assert_eq!(*id, i, "INCLUDED[{i}] id must equal its position");
            assert_eq!(
                air_id_for(name),
                Some(i),
                "air_id_for({name}) must be Some({i})"
            );
        }
        // The named constants agree with their table positions: the first row, the two ends of
        // the precompile block, and the last row.
        assert_eq!(INCLUDED[air_id::ADD].1, air_id::ADD);
        assert_eq!(INCLUDED[air_id::GLOBAL].1, air_id::GLOBAL);
        assert_eq!(air_id::PRECOMPILE_FIRST, air_id::GLOBAL + 1);
        assert_eq!(
            INCLUDED[air_id::SYSCALL_PRECOMPILE].0,
            "SyscallPrecompile",
            "the precompile block ends at the precompile syscall table"
        );
        assert_eq!(air_id::MEM_COPY, INCLUDED.len() - 1);
        // One air ref per table row, in order (constructed cheaply from an empty program).
        let airs = mle_riscv_air_refs(Arc::new(Program::default()), false);
        assert_eq!(airs.len(), INCLUDED.len());
    }

    /// Every chip the emulator can activate has a row in the air table. A chip added to the pool
    /// without one is a guest that emulates and then cannot be proved: `build_ctx` and the host
    /// prover's `check_chips_provable` (`sdk/prover`) stop on it by name. Such a chip also needs a
    /// guest in `sdk/prover/src/tests/precompiles.rs` that reaches it. The GPU path has no such
    /// check, which is what the next test is for.
    #[test]
    fn every_chip_the_emulator_serves_has_an_air() {
        let missing: Vec<String> = RiscvChipType::<Kb>::all_chip_variants()
            .into_iter()
            .map(|chip| chip.name())
            .filter(|name| air_id_for(name).is_none())
            .collect();
        assert!(
            missing.is_empty(),
            "chips with no MLE RISC-V air: {missing:?}"
        );
    }

    /// The GPU trace generator runs its own chip list
    /// (`RiscvChipType::gpu_generate_extra_record_and_main_chips`), not the air table, and it has
    /// no by-name guard: a chip left off the list is never generated, so its air is silently
    /// missing from every chunk whose shape or events need it, and the proof fails far from the
    /// cause. Every air in the table has to be on the list, and nothing else -- `build_ctx_gpu`
    /// panics on a trace it cannot place.
    ///
    /// The list is also positional: `BaseProver::gpu_generate_extra_record_and_main` indexes it
    /// with hard-coded constants, and the entries appended after the precompile block are pinned
    /// here so a reordering shows up as a test failure rather than as the wrong chip running.
    #[test]
    fn the_gpu_trace_generator_covers_the_air_table() {
        let listed: Vec<String> = RiscvChipType::<Kb>::gpu_generate_extra_record_and_main_chips()
            .iter()
            .map(|chip| chip.name())
            .collect();
        let unique: std::collections::BTreeSet<&str> = listed.iter().map(String::as_str).collect();
        assert_eq!(
            unique.len(),
            listed.len(),
            "a chip is listed twice: {listed:?}"
        );

        let never_generated: Vec<&str> = INCLUDED
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| !unique.contains(name))
            .collect();
        assert!(
            never_generated.is_empty(),
            "airs the GPU trace generator never produces: {never_generated:?}"
        );
        let unplaceable: Vec<&str> = unique
            .iter()
            .copied()
            .filter(|name| air_id_for(name).is_none())
            .collect();
        assert!(
            unplaceable.is_empty(),
            "GPU-generated chips with no MLE RISC-V air: {unplaceable:?}"
        );

        // `BYTE_CHIP_INDEX`, `ECALL_CHIP_INDEX`, `HOST_TRACEGEN_PRECOMPILE_INDICES`,
        // `MEMORY_UNALIGNED_CHIP_INDEX`, `KECCAK_TABLES_CHIP_INDEX`, `G2_CHIP_INDICES`,
        // `BLAKE2B_CHIP_INDICES` and `MEMORY_COPY_CHIP_INDEX`: the list's tail, after the precompile
        // block.
        let tail = [
            "Byte",
            "Ecall",
            "Poseidon2Permute",
            "EdAddAssign",
            "EdDecompress",
            "MemoryUnaligned",
            "KeccakTables",
            "Bls12381G2AddAssign",
            "Bls12381G2DoubleAssign",
            "Blake2bControl",
            "Blake2bRound",
            "MemoryCopy",
        ];
        assert_eq!(
            listed[listed.len() - tail.len()..],
            tail,
            "the orchestrator's positional tail moved"
        );
        // `GLOBAL_CHIP_INDEX`, the last position before `BATCH_3_CHIP_INDICES`.
        assert_eq!(listed[15], "Global");
        assert_eq!(listed[16..19], ["ShiftRight", "ShiftLeft", "Bitwise"]);
    }

    /// `natural_air_rows` names the AIRs `build_ctx` generates, and each trace is its row count
    /// padded: the count is what the trace holds before padding.
    #[test]
    fn natural_air_rows_match_the_generated_traces() {
        use p3_matrix::Matrix;

        let out = emulate_with_opts(fib_program(), &fib_stdin(10), fixed_opts(1 << 12))
            .expect("fib emulation");
        assert!(out.records.len() > 1, "want CPU and memory records");
        let chips = RiscvChipType::<Kb>::all_chips();
        for (i, record) in out.records.iter().enumerate() {
            let rows = natural_air_rows(&chips, record.clone());
            let ctx = build_ctx(&chips, record, false);
            let traced: Vec<(usize, usize)> = ctx
                .per_trace
                .iter()
                .map(|(id, air)| (*id, air.common_main.height()))
                .collect();
            assert_eq!(
                rows.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
                traced.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
                "record {i}: AIR sets differ"
            );
            for ((id, rows), (_, height)) in rows.iter().zip(&traced) {
                assert!(
                    *rows <= *height && *height <= rows.next_power_of_two().max(16),
                    "record {i}, air {id}: {rows} natural rows, trace height {height}"
                );
            }
        }
    }

    /// A core chunk past every ladder class selects the catch-all and is refused, naming the
    /// chunk; one inside the ladder takes its class.
    #[test]
    fn a_core_chunk_past_the_ladder_is_refused() {
        use crate::mle::machine::shape::{bucket_log_height, is_core_catch_all};
        // The switch skips the ladder and, on the CPU, the refusal: nothing to test under it.
        if std::env::var("MLE_FORCE_CATCH_ALL").is_ok_and(|v| v == "1") {
            return;
        }
        let chips = RiscvChipType::<Kb>::all_chips();
        let mut record = EmulationRecord {
            is_cpu_chunk: true,
            ..Default::default()
        };
        record.public_values.chunk = 3;

        let small = BTreeMap::from([("Cpu".to_string(), 1 << 10)]);
        let shape = shape_of(&chips, &record, &small, ledger::ProveMark::now())
            .expect("a small chunk takes a ladder class");
        let shape: Vec<_> = shape.inner.into_iter().collect();
        assert!(!is_core_catch_all(&shape));

        // Every air of the chunk at its catch-all height: no ladder class holds that.
        let full: BTreeMap<String, usize> = shape
            .iter()
            .map(|(name, _)| (name.clone(), 1 << bucket_log_height(name, true)))
            .collect();
        let refused = shape_of(&chips, &record, &full, ledger::ProveMark::now())
            .expect_err("the catch-all is refused");
        assert_eq!(refused.chunk, 3);
        assert!(
            refused.natural.contains(&format!("Cpu={}", 1 << 23)),
            "{refused}"
        );
        assert!(refused.to_string().contains("catch-all"), "{refused}");
    }
}
