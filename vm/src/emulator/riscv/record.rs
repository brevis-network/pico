use super::{
    event_types::{RvAddr, RvChunk},
    history::ExecutionHistory,
    history_view::{self, AluOps, CpuSteps, HistoryView},
    syscalls::precompiles::{PrecompileEvent, PrecompileEvents, PrecompileLocalMemory},
};
use crate::{
    chips::{
        chips::{
            alu::event::AluEvent,
            byte::event::{ByteLookupEvent, ByteRecordBehavior},
            riscv_global::{columns::NUM_GLOBAL_COLS, event::GlobalInteractionEvent},
            riscv_memory::{
                copy::event::MemoryCopyEvent,
                event::{MemoryInitializeFinalizeEvent, MemoryLocalEvent, MemoryRecordEnum},
            },
        },
        gadgets::curves::{
            weierstrass::{bls381::Bls381BaseField, bn254::Bn254BaseField, Bn254, Secp256k1},
            EllipticCurveParameters,
        },
        precompiles::{
            blake2b,
            fptower::{
                fp::num_fp_cols, fp2_addsub::num_fp2_addsub_cols, fp2_mul::num_fp2_mul_cols,
            },
            keccak256::sliced::SLOT_ROWS as KECCAK_SLOT_ROWS,
            sha256::{
                compress::columns::NUM_SHA_COMPRESS_COLS, extend::columns::NUM_SHA_EXTEND_COLS,
            },
            uint256::columns::NUM_UINT256_MUL_COLS,
            weierstrass::{
                weierstrass_add::num_weierstrass_add_cols,
                weierstrass_double::num_weierstrass_double_cols,
            },
        },
    },
    compiler::riscv::{opcode::Opcode, program::Program},
    emulator::{
        record::RecordBehavior,
        riscv::{
            public_values::PublicValues,
            syscalls::{SyscallCode, SyscallEvent},
        },
    },
    instances::compiler::shapes::riscv_shape::RiscvPadShape,
    iter::{PicoBridge, PicoIterator},
    mle::machine::shape::MLE_GLOBAL_LOG_HEIGHT,
    primitives::consts::LOCAL_MEMORY_DATAPAR,
};
#[cfg(feature = "cuda")]
use crate::{
    instances::preparer::{
        device_history::upload_chunk, DeviceHistory, DeviceHistoryError, PreparedGpuEvents,
    },
    mle::machine::trace_oracle,
};
#[cfg(feature = "cuda")]
use cudart::stream::CudaStream;
use hashbrown::HashMap;
use p3_field::PrimeCharacteristicRing;
use serde::{Deserialize, Serialize};
use std::{
    env,
    mem::take,
    ops::Range,
    sync::{Arc, OnceLock},
};
use tracing::info;

#[inline(always)]
fn encode_proof_addr_48(addr: u64) -> [u32; 3] {
    assert_eq!(
        addr >> 48,
        0,
        "memory event address 0x{addr:016x} exceeds the frozen 48-bit proof address contract",
    );
    [
        (addr & 0xFFFF) as u32,
        ((addr >> 16) & 0xFFFF) as u32,
        ((addr >> 32) & 0xFFFF) as u32,
    ]
}

/// Tail-merge gate (default ON): pack the deferred memory init/finalize buckets into shared
/// memory-only records (several finalize buckets per record, the initialize buckets riding on
/// the last one). Set `DEFERRED_TAIL_MERGE=0` for the fully legacy split (one standalone
/// deferred-memory record per bucket). Precompile
/// remainders form one record per kind under both settings. Nothing ships with the gate off: the
/// OFF branch was the FRI prover's, whose `fri_commit` could not hold a multi-pair memory record
/// on a 32 GB card, and that proving path left with the tag `legacy-fri-last`. The MLE prover
/// streams its RS commit and proves+verifies the merged records fine.
pub(crate) fn deferred_tail_merge() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("DEFERRED_TAIL_MERGE").map_or(true, |v| v != "0"))
}

/// Merge gate (cached): merge adjacent same-address MemoryLocal entries inside each precompile
/// record ([`merge_precompile_local_mem`]). Default on; `MLE_PRECOMPILE_LOCAL_MEM_MERGE=0` turns
/// it off (A/B and rollback). With the gate off every record is handed to the prover exactly as
/// split produced it.
///
/// The merge changes the MemoryLocal height of precompile records, so a
/// production VK whitelist built before it (or with it off) has to be rebuilt with the same gate
/// setting; the CI setting (`VK_VERIFICATION=false`) is unaffected.
pub(crate) fn precompile_local_mem_merge_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("MLE_PRECOMPILE_LOCAL_MEM_MERGE").map_or(true, |v| v != "0"))
}

/// Tail-merge cells calibration.
///
/// One "full tail block" worth of main-trace cells. Calibrated to the merge-path keccak
/// full block (~2^19 keccak rows at full trace width) that repeated gates proved on a
/// 32 GB card. Per-syscall thresholds derive from it as `TAIL_TARGET_CELLS / cells_per_event`,
/// which reproduces the tuned keccak threshold exactly and lifts the narrow chips
/// (EC/FP/uint256, 330-1711 cols at 1 row/event) whose legacy event-count thresholds sat
/// orders of magnitude below this level (e.g. BN254_DOUBLE at 4096 events = 6.7M cells).
const TAIL_TARGET_CELLS: u64 = 1_575_461_400;

/// Packing budget of a deferred-memory record in *padded* cells: each chip pads its rows to
/// a power of two before stacking, so a memory block costs `mem_tail_padded_cost` (the Global
/// table). Calibrated between two measured anchors on a 32 GB card (RTX 5090, MLE
/// prover, streaming RS commit): a 2.14e9-cell tail record proved and verified repeatedly, a
/// 2.52e9-cell one OOM'd (6.4 GB DeviceBuffer allocation while proving). 2.25e9 keeps ~5%
/// above the proven point and ~11% below the failing one. The legacy split
/// (`DEFERRED_TAIL_MERGE=0`) never reaches this path.
///
/// TODO(tail-merge): ALL tail-merge constants in this block (TAIL_TARGET_CELLS, this
/// budget, the row caps below) are calibrated on a 32 GB card only. The legacy per-syscall
/// thresholds were tier-aware (ProverHardwareConfig / PICO_GPU_MEM); under tail-merge a
/// 24 GB tier currently gets the 32 GB-calibrated sizes (e.g. 2^19-row keccak blocks vs
/// the old tier's 2^18). Before enabling DEFERRED_TAIL_MERGE as a default on smaller
/// tiers, either scale these constants per tier or fall back to legacy thresholds there.
const TAIL_MERGE_BUDGET_CELLS: u64 = 2_250_000_000;

/// Maximum deferred memory init+finalize events per tail record. Some prover buffer
/// scales superlinearly with a record's memory volume: an 8.39M-event record (reth-246)
/// tripped a 32 GB (2^35-byte) allocation, while 4.19M-event records proved repeatedly in
/// the earlier gates. Cap at the proven volume; longer streams take further records.
const TAIL_MERGE_MAX_MEM_EVENTS: usize = 1 << 22;

// There is no larger cap: the finalize stream is bucketed on its own
// (`deferred_memory_blocks`) and the init events ride on the last record, so a record under a
// 2^23 cap would hold eight finalize buckets and pad its MemoryFinalize trace to 2^23 -- past the
// whitelist's 22 for that chip (`mle/machine/shape.rs`, `memory_pair_fits_under_global`). Four
// buckets (2^22 - 4 events) is the proven, whitelist-compatible record; longer streams take more
// records of the same shape.

/// Maximum padded rows for a 1-row/event (EC/FP/uint256) tail chip. These chips are
/// interaction-dense (per-limb byte range checks), and the logup/GKR working set scales
/// with interactions × padded height — cells alone do not bound it. 2^17 rows proved
/// in-catch-all (reth-239's SECP256K1_DOUBLE remainder); 2^19 rows OOM'd a 32 GB
/// allocation (reth-246's 373K-event SECP256K1_DOUBLE block).
const TAIL_MERGE_MAX_WIDE_ROWS: usize = 1 << 17;

/// (rows_per_event, trace width) for the precompile chips that appear in deferred tail
/// chunks. Widths come from the chips' column structs at compile time
/// (`size_of::<Cols<u8>>()` — `#[repr(C)]`, all-scalar fields), so AIR width changes
/// (e.g. a column reduction) re-calibrate the tail thresholds automatically.
/// Returns None for syscalls without an entry; callers fall back to the legacy
/// event-count threshold, valued conservatively at one full block per threshold.
/// Keccak's `(rows_per_event, width)` for the tail tables, pinned at the 24-row, 2537-column
/// layout that preceded the sliced chip. The cells-derived threshold no longer applies to
/// Keccak (its full block is set from the slot layout in `split`), so the figure only feeds the
/// tail record's cost estimate; it stays where the tail budget was calibrated rather than moving
/// every keccak tail record's packing with the layout change. Above the sliced chip's 13.5 rows
/// x 1953 columns, so the estimate errs high.
const KECCAK_TAIL_ROWS_AND_WIDTH: (u64, usize) = (24, 2537);

/// Keccak permutations per full block: the 2^19-row block the tail budget was proven on, at two
/// permutations per 27-row slot of the sliced chip.
const KECCAK_PERMS_PER_BLOCK: usize = 2 * ((1 << 19) / KECCAK_SLOT_ROWS);

pub(crate) fn tail_rows_and_width(syscall_code: SyscallCode) -> Option<(u64, u64)> {
    let (rows, width) = match syscall_code {
        SyscallCode::KECCAK_PERMUTE => KECCAK_TAIL_ROWS_AND_WIDTH,
        SyscallCode::SHA_EXTEND => (48, NUM_SHA_EXTEND_COLS),
        SyscallCode::SHA_COMPRESS => (80, NUM_SHA_COMPRESS_COLS),
        SyscallCode::SECP256K1_ADD => (
            1,
            num_weierstrass_add_cols::<<Secp256k1 as EllipticCurveParameters>::BaseField>(),
        ),
        SyscallCode::SECP256K1_DOUBLE => (
            1,
            num_weierstrass_double_cols::<<Secp256k1 as EllipticCurveParameters>::BaseField>(),
        ),
        SyscallCode::BN254_ADD => (
            1,
            num_weierstrass_add_cols::<<Bn254 as EllipticCurveParameters>::BaseField>(),
        ),
        SyscallCode::BN254_DOUBLE => (
            1,
            num_weierstrass_double_cols::<<Bn254 as EllipticCurveParameters>::BaseField>(),
        ),
        SyscallCode::BN254_FP_ADD => (1, num_fp_cols::<Bn254BaseField>()),
        SyscallCode::BN254_FP2_ADD => (1, num_fp2_addsub_cols::<Bn254BaseField>()),
        SyscallCode::BN254_FP2_MUL => (1, num_fp2_mul_cols::<Bn254BaseField>()),
        SyscallCode::BLS12381_FP_ADD => (1, num_fp_cols::<Bls381BaseField>()),
        SyscallCode::BLS12381_FP2_MUL => (1, num_fp2_mul_cols::<Bls381BaseField>()),
        SyscallCode::UINT256_MUL => (1, NUM_UINT256_MUL_COLS),
        _ => return None,
    };
    Some((rows, width as u64))
}

/// Packing cost of a deferred memory block in *padded* cells: the Global table, which has one
/// fixed height per record whatever its event count (`MLE_GLOBAL_LOG_HEIGHT` at the production
/// stacked height, less under it). Every block is charged the whole table, though a record
/// carries one: the sum over a record's blocks never falls under the record's table, and the
/// TAIL_MERGE_MAX_MEM_EVENTS hard cap closes a record after a handful of blocks, far inside the
/// budget.
fn mem_tail_padded_cost(_events: u64) -> u64 {
    (NUM_GLOBAL_COLS as u64) << MLE_GLOBAL_LOG_HEIGHT
}

/// Per-record budget on estimated logup-GKR leaves (memory records).
///
/// The MLE prover allocates ONE device buffer for the whole logup-GKR fractional tree,
/// sized `2^(l_skip+n_logup)` Frac elements (32 B each) where
/// `total = Σ_air num_interactions × 2^max(log_height, l_skip)` and the stacked layout
/// pads to the next power of two ≥ `total + 1` (cuda-mle logup_zerocheck/mod.rs,
/// `calculate_n_logup` in mle-core's stacking protocol, verifier-enforced). Crossing the 2^28-leaf
/// step therefore doubles that buffer from 8 GiB to 16 GiB. reth-171's fused keccak tail
/// crossed it (used > 2.68e8 → 16 GiB) and OOM'd once a keccak force-JIT experiment added its
/// lmem residency (that experiment was since rolled back); reth-188's fused tail sits just under it
/// (~2.6e8 by this accounting; measured pad-to-2^28, proved + verified repeatedly).
/// The packer closes a memory record before its estimated leaves reach 2^28: `total` must
/// stay STRICTLY below 2^28 (pad goes to the next pow2 ≥ total+1, so hitting 2^28
/// exactly already doubles the buffer) — hence the `- 1`.
///
/// Like the cells budget above, this is an anchored proxy, not an exact replica of the
/// prover's accounting: per-row interaction counts are hand-derived from the AIRs (see
/// `tail_gkr_interactions`) and shared-chip heights are reconstructed from event counts.
/// The `CHUNK_SPLIT_DEBUG=1` probe prints the estimate per tail record; compare against
/// `G3_MEASURE=1` (cuda-mle) to recalibrate if the tables drift.
const TAIL_MERGE_MAX_GKR_LEAVES: u64 = (1 << 28) - 1;

/// riscv MLE proving lifts every active AIR's height to at least `2^l_skip` in the leaf
/// account; the riscv machine uses `riscv_params_with_128_bits_security` ⇒
/// `DEFAULT_RISCV_L_SKIP = 4` (mle-core/src/config/mod.rs).
const TAIL_GKR_L_SKIP: u32 = 4;

/// Conservative per-row interaction count for tail syscalls without a
/// `tail_gkr_interactions` entry, applied at 1 row/event (matches the
/// `tail_rows_and_width` fallback discipline: value unknown chips high so they close
/// records early rather than sneak a record over the pow2 step). It has to sit above the widest
/// AIR in the machine, which is what `interaction_counts_match_their_airs` asserts -- the widest
/// measures 1843/row today, so only the bound is pinned, not which AIR it is.
const TAIL_GKR_FALLBACK_INTERACTIONS: u64 = 2048;

/// Per-row interaction counts of the record-shared chips that every deferred record
/// activates alongside the precompile chips. Counted from the AIR eval code — one
/// `looking_*`/`looked_*` call = one interaction instance, loops multiplied out; counts
/// are structural per row, independent of multiplicities. Sources (current tree):
///   - Global 6/row: 1 looked Global + 5 byte-bus range instances, the 16-bit and 8-bit limbs
///     of `message[0]`, the U16Range and BitRange(9) limbs of `message[1]`, and `message[7]`
///     (riscv_global/constraints.rs). The table has `2^MLE_GLOBAL_LOG_HEIGHT` rows in every
///     record, so the chip enters as the constant `TAIL_GKR_GLOBAL_LEAVES`.
///   - MemoryInit/Finalize 14/row: 10 × U16 (initialize_finalize/constraints.rs:43-45) +
///     1 U16 for the top of memory + 1 U8 pair + 1 looking Global + 1 U16 inside
///     LtWordU16Gadget (gadgets/lt_word_u16.rs:190).
///   - MemoryLocal 44/row: 11 per event slot (local/constraints.rs, the per-entry loop: two
///     Global, two Memory-bus, the gated chunk-gap U16, the two limbs of the in-chunk clk-gap
///     check, two u8 pairs and two u16 limbs of the initial value) × LOCAL_MEMORY_DATAPAR(4)
///     slots/row.
///   - Syscall 4/row: U8(syscall_id) + U16(arg1[0]) (syscall/constraints.rs:27,29) +
///     looked/looking syscall (:51/:85) + looking Global (:62/:96).
///   - Byte 10/row × 2^17 fixed rows (byte/constraints.rs:33-63, byte/traces.rs:29).
///   - Program 2/row (riscv_program/constraints.rs): the instruction a Cpu row fetches, and the
///     code's range a store row checks against, × pow2(instruction count) rows.
const TAIL_GKR_GLOBAL_INTERACTIONS: u64 = 6;
const TAIL_GKR_GLOBAL_LEAVES: u64 = TAIL_GKR_GLOBAL_INTERACTIONS << MLE_GLOBAL_LOG_HEIGHT;
const TAIL_GKR_INIT_FIN_INTERACTIONS: u64 = 14;
const TAIL_GKR_MEMORY_LOCAL_INTERACTIONS: u64 = 11 * LOCAL_MEMORY_DATAPAR as u64;
const TAIL_GKR_SYSCALL_INTERACTIONS: u64 = 4;
const TAIL_GKR_BYTE_LEAVES: u64 = 10 * (1 << 17);
const TAIL_GKR_PROGRAM_INTERACTIONS: u64 = 2;

/// Per-row interaction count of each tail precompile chip's AIR. Same key set as
/// `tail_rows_and_width` — extend BOTH when admitting a new syscall to the tail tables.
///
/// Chips whose activation is driven by CPU execution rather than by precompile events are
/// deliberately absent, because a deferred record cannot activate them: `split` builds every
/// deferred record with only `precompile_events` populated and no execution history.
/// CPU-driven chips read no steps from deferred records.
/// Counted from the chips' AIR eval code (see `TAIL_GKR_GLOBAL_INTERACTIONS` note on
/// method). Unlike the widths (size_of-derived), these constants do NOT track AIR
/// changes automatically: re-count when a chip's lookups change. They only steer
/// packing, never soundness.
///
/// Each entry carries `+ 3n`, where `n` is the number of `SyscallAddrGadget` fields **in the
/// AIR this entry is measured against** (the gadget range-checks its three address limbs).
/// A gadget living in a sibling controller AIR does not count — see SHA_EXTEND/SHA_COMPRESS. Under-counting is what lets a
/// tail record cross the leaf budget and double the logup-GKR device buffer.
/// Every AIR that writes guest memory also carries `+ 3` for the code-range check of what it
/// writes: one lookup of the code's range and two u16 checks of the distance. Under the
/// same rule it is not counted where it lives in a controller.
///   - KECCAK_PERMUTE 280 = 277 + 3×1: SyscallAddr 1 + 25×AddrAdd 3 + 25×mem-access 4 +
///     looked_syscall 1 + 25×u16-range 4 (precompiles/keccak256/control.rs -- unlike the SHA
///     entries below, this one counts the sibling controller AIR, which is where the permute
///     chip's syscall and memory rows live);
///     mem-access = 2 Memory bus + 2 byte-bus u25 range (builder/riscv_memory.rs:46-235).
///     The controller's code-range check (+3) is not in the 280: the estimate is pinned, and its
///     margin over the two AIRs covers it (see the test).
///   - SHA_EXTEND 81 and SHA_COMPRESS 99 take **no** `+ 3n`: both chips keep their
///     `SyscallAddrGadget` in a separate controller AIR, which this table does not count.
///     SHA_EXTEND 81 = 3 + 5×AddrAdd 3 + 5×mem 4 + 6×rot/shift 4 + 4×xor 4 + add4 3
///     (precompiles/sha256/extend/constraints.rs); the chip's *constraint* count happens to
///     be 61, which is what this entry held before that.
///     SHA_COMPRESS 99 = 3 + (mem 4 + 3×AddrAdd 3) + (6×rot 4 + 7×xor 4 + 5×and 4 +
///     add5 3 + 3×add 2) + add 2 (precompiles/sha256/compress/constraints.rs).
///   - Weierstrass add 570 and double 572 (secp256k1 = bn254): measured. Both chips check a few
///     field equations rather than one field op per value, so the per-op closed form no longer
///     applies; the test below pins them (precompiles/weierstrass/weierstrass_{add,double}.rs).
///   - Fp/Fp2 add/sub, all 3×2 + 3 (bn254: L=32 W=62 WFE=4 WCP=8; bls381: L=48 W=94 WFE=6
///     WCP=12): fp = 22·WFE + (L+W) + 7 ⇒ 195 / 287; fp2 addsub = 22·WCP + 2·(L+W) + 8 ⇒ 378.
///     Fp2 mul 380 / 564 is measured, folded into two equations like the curve ops
///     (precompiles/fptower/*.rs).
///   - UINT256_MUL 240 = 231 + 3×2 + 3, 231 = 33·WFE + (L+W=95) + 4
///     (precompiles/uint256/constraints.rs).
///   - BLS12381 G2 add and double (precompiles/bls12381_g2): above the catch-all, so both need
///     an entry; the test below pins the numbers.
///
/// `interaction_counts_match_their_airs` below asserts all of this against real keygen —
/// it is the arbiter, not this comment.
fn tail_gkr_interactions(syscall_code: SyscallCode) -> Option<u64> {
    Some(match syscall_code {
        SyscallCode::KECCAK_PERMUTE => 280,
        SyscallCode::SHA_EXTEND => 81,
        SyscallCode::SHA_COMPRESS => 99,
        SyscallCode::SECP256K1_ADD | SyscallCode::BN254_ADD => 570,
        SyscallCode::SECP256K1_DOUBLE | SyscallCode::BN254_DOUBLE => 572,
        SyscallCode::BN254_FP_ADD => 195,
        SyscallCode::BN254_FP2_ADD => 378,
        SyscallCode::BN254_FP2_MUL => 380,
        SyscallCode::BLS12381_FP_ADD => 287,
        SyscallCode::BLS12381_FP2_MUL => 564,
        SyscallCode::UINT256_MUL => 240,
        SyscallCode::BLS12381_G2_ADD => 4670,
        SyscallCode::BLS12381_G2_DOUBLE => 4966,
        _ => return None,
    })
}

/// Running GKR-leaf account of the tail record being packed. Per-syscall main
/// chips are unique per record, so their pow2 padding is exact per item; the
/// record-shared chips (MemoryLocal/InitFin/Syscall) are re-padded
/// from running event totals on every probe, exactly like tracegen will size them.
///
/// Byte, Program and Global are height-invariant per record and enter as `base_leaves`
/// (all three are always active in a deferred record: byte/traces.rs:92,
/// riscv_program/traces.rs:191, and the Global table at its fixed height).
#[derive(Clone, Copy)]
struct TailGkrLeavesAccount {
    base_leaves: u64,
    precompile_leaves: u64,
    local_mem_events: u64,
    precompile_events: u64,
    init_events: u64,
    finalize_events: u64,
}

impl TailGkrLeavesAccount {
    fn new(program_instructions: u64) -> Self {
        Self {
            base_leaves: TAIL_GKR_BYTE_LEAVES
                + TAIL_GKR_GLOBAL_LEAVES
                + TAIL_GKR_PROGRAM_INTERACTIONS * Self::lift(program_instructions),
            precompile_leaves: 0,
            local_mem_events: 0,
            precompile_events: 0,
            init_events: 0,
            finalize_events: 0,
        }
    }

    /// pow2-padded, l_skip-lifted height of an active chip (0 rows = inactive chip).
    fn lift(rows: u64) -> u64 {
        if rows == 0 {
            0
        } else {
            rows.next_power_of_two().max(1 << TAIL_GKR_L_SKIP)
        }
    }

    fn add_precompile(&mut self, syscall_code: SyscallCode, events: u64, local_mem_events: u64) {
        let main = match (
            tail_gkr_interactions(syscall_code),
            tail_rows_and_width(syscall_code),
        ) {
            (Some(interactions), Some((rows_per_event, _))) => {
                interactions.saturating_mul(Self::lift(events.saturating_mul(rows_per_event)))
            }
            _ => TAIL_GKR_FALLBACK_INTERACTIONS.saturating_mul(Self::lift(events)),
        };
        self.precompile_leaves = self.precompile_leaves.saturating_add(main);
        self.local_mem_events += local_mem_events;
        self.precompile_events += events;
    }

    fn add_memory(&mut self, init_events: u64, finalize_events: u64) {
        self.init_events += init_events;
        self.finalize_events += finalize_events;
    }

    fn total_leaves(&self) -> u64 {
        let memory_local = TAIL_GKR_MEMORY_LOCAL_INTERACTIONS
            * Self::lift(self.local_mem_events.div_ceil(LOCAL_MEMORY_DATAPAR as u64));
        let init_fin = TAIL_GKR_INIT_FIN_INTERACTIONS
            * (Self::lift(self.init_events) + Self::lift(self.finalize_events));
        let syscall = TAIL_GKR_SYSCALL_INTERACTIONS * Self::lift(self.precompile_events);
        self.base_leaves
            .saturating_add(self.precompile_leaves)
            .saturating_add(memory_local)
            .saturating_add(init_fin)
            .saturating_add(syscall)
    }
}

pub const THRESHOLD_2POW12: usize = 1 << 12;
pub const THRESHOLD_2POW14: usize = 1 << 14;
pub const THRESHOLD_2POW15: usize = 1 << 15;
pub const THRESHOLD_2POW16: usize = 1 << 16;
pub const THRESHOLD_2POW17: usize = 1 << 17;
pub const THRESHOLD_2POW18: usize = 1 << 18;
pub const THRESHOLD_2POW19: usize = 1 << 19;
pub const THRESHOLD_2POW20: usize = 1 << 20;

/// pow2-aware packing of the deferred memory-init/finalize chunk.
///
/// A deferred (memory) record has one cross-chunk event per initialize and per finalize
/// event, and its MemoryInitialize and MemoryFinalize traces pad to the next power of two.
///
/// A bucket large enough for every init/finalize event (about 67M) packs them all
/// into a single deferred record, so e.g. reth-188's 2.55M finalize events would pad
/// to 2^22 = 4,194,304 rows (wasting ~1.65M rows). Bucketing each of the (separately
/// address-sorted) finalize and init streams into fixed-size buckets makes a "full" bucket
/// pad-free, and only the trailing record pads (e.g. 2.55M finalize -> [two full buckets] +
/// [~452K -> 2^19]).
///
/// Four full buckets share a record: 2^22 - 4 events, within the cap check in `split` and
/// the 2^22 rows of the Global table, with the init/finalize traces padding to 2^20.
///
/// The size is one under 2^20, which leaves four of the table's 2^22 rows unused in a full
/// record; a bucket of 2^20 would fit as well.
///
/// Address chaining across records is unchanged: init and finalize are still
/// consumed in sorted order as contiguous slices, and each record's
/// `last_*_addr_limbs` feeds the next record's `previous_*_addr_limbs`
/// (see `split`), which holds for any bucket size.
pub const DEFERRED_MEMORY_BUCKET: usize = (1 << 20) - 1;

/// The blocks the deferred memory stream is packed in, as `(init, finalize)` index ranges into
/// the address-sorted event vectors: every finalize bucket (`DEFERRED_MEMORY_BUCKET` events,
/// the last one shorter) on its own, then the initialize stream in buckets of the same size.
///
/// Finalize goes first because it is the bulk of the stream (one event per touched word, while
/// the initialize stream holds the registers and the nonzero hint-written words only), and
/// the init buckets last so that MemoryInitialize rows live in the trailing memory record(s)
/// and every record before them keeps a frozen init cursor (`split`). Bucketing the init stream
/// too keeps a MemoryInitialize trace under the 2^22 cap however many hint words a block has.
fn deferred_memory_blocks(
    init_events: usize,
    finalize_events: usize,
) -> Vec<(Range<usize>, Range<usize>)> {
    let mut blocks: Vec<(Range<usize>, Range<usize>)> = (0..finalize_events)
        .step_by(DEFERRED_MEMORY_BUCKET)
        .map(|start| {
            (
                0..0,
                start..(start + DEFERRED_MEMORY_BUCKET).min(finalize_events),
            )
        })
        .collect();
    blocks.extend(
        (0..init_events)
            .step_by(DEFERRED_MEMORY_BUCKET)
            .map(|start| {
                (
                    start..(start + DEFERRED_MEMORY_BUCKET).min(init_events),
                    finalize_events..finalize_events,
                )
            }),
    );
    blocks
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuMemoryTier {
    Tier24GB,
    Tier32GB,
}

pub struct ProverHardwareConfig {
    tier: GpuMemoryTier,
}

impl ProverHardwareConfig {
    pub fn tier(&self) -> GpuMemoryTier {
        self.tier
    }

    /// Returns the recommended hard limit for a specific syscall
    /// based on the active hardware tier.
    pub fn get_threshold(&self, syscall: SyscallCode) -> usize {
        match self.tier {
            GpuMemoryTier::Tier24GB => self.threshold_24gb(syscall),
            GpuMemoryTier::Tier32GB => self.threshold_32gb(syscall),
        }
    }

    // --- Internal Threshold Logic ---
    // TODO: double-check & testing here to optimize the parameters
    // TODO: MemoryInit/Finalize Split Threshold
    fn threshold_32gb(&self, syscall: SyscallCode) -> usize {
        match syscall {
            SyscallCode::KECCAK_PERMUTE => THRESHOLD_2POW18 / 24,
            SyscallCode::SHA_EXTEND => THRESHOLD_2POW20 / 48,
            SyscallCode::SHA_COMPRESS => THRESHOLD_2POW20 / 80,

            SyscallCode::SECP256K1_ADD => THRESHOLD_2POW15,
            SyscallCode::SECP256K1_DOUBLE => THRESHOLD_2POW16,
            SyscallCode::SECP256K1_FP_ADD => THRESHOLD_2POW16,

            SyscallCode::SECP256R1_ADD => THRESHOLD_2POW15,
            SyscallCode::SECP256R1_DOUBLE => THRESHOLD_2POW16,

            SyscallCode::BLS12381_FP_ADD
            | SyscallCode::POSEIDON2_PERMUTE
            | SyscallCode::UINT256_MUL
            | SyscallCode::BN254_FP_ADD => THRESHOLD_2POW15,

            SyscallCode::BLS12381_FP2_MUL
            | SyscallCode::BN254_FP2_MUL
            | SyscallCode::BLS12381_FP2_ADD
            | SyscallCode::BN254_FP2_ADD => THRESHOLD_2POW14,

            _ => THRESHOLD_2POW12,
        }
    }

    fn threshold_24gb(&self, syscall: SyscallCode) -> usize {
        match syscall {
            SyscallCode::KECCAK_PERMUTE => THRESHOLD_2POW17 / 24,
            SyscallCode::SHA_EXTEND => THRESHOLD_2POW19 / 48,
            SyscallCode::SHA_COMPRESS => THRESHOLD_2POW19 / 80,
            SyscallCode::BLS12381_FP_ADD => THRESHOLD_2POW15,
            SyscallCode::POSEIDON2_PERMUTE => THRESHOLD_2POW15,
            SyscallCode::BLS12381_ADD => THRESHOLD_2POW12,
            SyscallCode::BLS12381_FP2_MUL => THRESHOLD_2POW14,
            SyscallCode::BN254_FP2_MUL => THRESHOLD_2POW14,
            SyscallCode::ED_DECOMPRESS => THRESHOLD_2POW12,
            SyscallCode::UINT256_MUL => THRESHOLD_2POW15,
            SyscallCode::BLS12381_DOUBLE => THRESHOLD_2POW12,
            SyscallCode::BN254_DOUBLE => THRESHOLD_2POW12,
            SyscallCode::BLS12381_DECOMPRESS => THRESHOLD_2POW12,
            SyscallCode::SECP256K1_DECOMPRESS => THRESHOLD_2POW12,
            SyscallCode::SECP256R1_DECOMPRESS => THRESHOLD_2POW12,
            SyscallCode::ED_ADD => THRESHOLD_2POW12,
            SyscallCode::BN254_ADD => THRESHOLD_2POW12,
            SyscallCode::SECP256K1_FP_ADD => THRESHOLD_2POW16,
            SyscallCode::BN254_FP_ADD => THRESHOLD_2POW15,
            SyscallCode::SECP256K1_ADD => THRESHOLD_2POW14,
            SyscallCode::SECP256R1_ADD => THRESHOLD_2POW14,
            SyscallCode::BLS12381_FP2_ADD => THRESHOLD_2POW14,
            SyscallCode::BN254_FP2_ADD => THRESHOLD_2POW14,
            SyscallCode::SECP256K1_DOUBLE => THRESHOLD_2POW15,
            SyscallCode::SECP256R1_DOUBLE => THRESHOLD_2POW15,
            _ => THRESHOLD_2POW12,
        }
    }
}

static PROVER_HARDWARE_CONFIG: OnceLock<ProverHardwareConfig> = OnceLock::new();

/// The tier `PICO_GPU_MEM` names, if set: `5090`, `32gb` or `high` is the 32 GB tier, anything
/// else the 24 GB one.
pub fn gpu_memory_tier_from_env() -> Option<GpuMemoryTier> {
    let value = env::var("PICO_GPU_MEM").ok()?.to_lowercase();
    Some(match value.as_str() {
        "5090" | "32gb" | "high" => GpuMemoryTier::Tier32GB,
        _ => GpuMemoryTier::Tier24GB,
    })
}

/// [`init_prover_hardware_config`] found the config already latched to another tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the prover hardware config is already latched to {latched:?}, not {requested:?}: an earlier \
     emulation in this process read it first (set PICO_GPU_MEM to pin it)"
)]
pub struct TierAlreadySet {
    pub latched: GpuMemoryTier,
    pub requested: GpuMemoryTier,
}

/// Latch `tier` for the rest of the process. The config is read by every emulation's record split
/// and latched on first use, so a GPU prover calls this before its first emulation. Ok if the
/// config already holds `tier`.
pub fn init_prover_hardware_config(tier: GpuMemoryTier) -> Result<(), TierAlreadySet> {
    let latched = PROVER_HARDWARE_CONFIG
        .get_or_init(|| ProverHardwareConfig::logged(tier))
        .tier;
    if latched == tier {
        Ok(())
    } else {
        Err(TierAlreadySet {
            latched,
            requested: tier,
        })
    }
}

/// The process's hardware config; latched on first use from `PICO_GPU_MEM` unless
/// [`init_prover_hardware_config`] ran first.
pub fn get_prover_hardware_config() -> &'static ProverHardwareConfig {
    PROVER_HARDWARE_CONFIG.get_or_init(|| {
        // Unset means the 32 GB tier, the one the release is calibrated on; the CPU build has no
        // card to size for and keeps that default too.
        ProverHardwareConfig::logged(gpu_memory_tier_from_env().unwrap_or(GpuMemoryTier::Tier32GB))
    })
}

impl ProverHardwareConfig {
    fn logged(tier: GpuMemoryTier) -> Self {
        let config = ProverHardwareConfig { tier };

        info!(
            tier = ?config.tier,

            // --- Hashing & Permutation ---
            keccak_permute = config.get_threshold(SyscallCode::KECCAK_PERMUTE),
            sha_extend     = config.get_threshold(SyscallCode::SHA_EXTEND),
            sha_compress   = config.get_threshold(SyscallCode::SHA_COMPRESS),
            poseidon2      = config.get_threshold(SyscallCode::POSEIDON2_PERMUTE),

            // --- SECP256K1 Operations ---
            secp_add        = config.get_threshold(SyscallCode::SECP256K1_ADD),
            secp_double     = config.get_threshold(SyscallCode::SECP256K1_DOUBLE),
            secp_fp_add     = config.get_threshold(SyscallCode::SECP256K1_FP_ADD),
            secp_decompress = config.get_threshold(SyscallCode::SECP256K1_DECOMPRESS),

            // --- SECP256R1 Operations ---
            secp_add        = config.get_threshold(SyscallCode::SECP256R1_ADD),
            secp_double     = config.get_threshold(SyscallCode::SECP256R1_DOUBLE),
            secp_decompress = config.get_threshold(SyscallCode::SECP256R1_DECOMPRESS),

            // --- BN254 Operations ---
            bn254_add     = config.get_threshold(SyscallCode::BN254_ADD),
            bn254_double  = config.get_threshold(SyscallCode::BN254_DOUBLE),
            bn254_fp_add  = config.get_threshold(SyscallCode::BN254_FP_ADD),
            bn254_fp2_add = config.get_threshold(SyscallCode::BN254_FP2_ADD),
            bn254_fp2_mul = config.get_threshold(SyscallCode::BN254_FP2_MUL),

            // --- BLS12381 Operations ---
            bls_add        = config.get_threshold(SyscallCode::BLS12381_ADD),
            bls_double     = config.get_threshold(SyscallCode::BLS12381_DOUBLE),
            bls_fp_add     = config.get_threshold(SyscallCode::BLS12381_FP_ADD),
            bls_fp2_add    = config.get_threshold(SyscallCode::BLS12381_FP2_ADD),
            bls_fp2_mul    = config.get_threshold(SyscallCode::BLS12381_FP2_MUL),
            bls_decompress = config.get_threshold(SyscallCode::BLS12381_DECOMPRESS),

            // --- Edwards & Others ---
            ed_add        = config.get_threshold(SyscallCode::ED_ADD),
            ed_decompress = config.get_threshold(SyscallCode::ED_DECOMPRESS),
            uint256_mul   = config.get_threshold(SyscallCode::UINT256_MUL),

            "Initialized Pico GPU Prover Config"
        );

        config
    }
}

/// A record of the emulation of a program.
///
/// CPU execution is stored in the history; derived events are kept beside it.
#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub struct EmulationRecord {
    /// The program.
    pub program: Arc<Program>,

    /// ADD events produced during trace augmentation: the additions behind DivRem's absolute
    /// values, which the add chip proves after the history's own.
    pub add_events: Vec<AluEvent>,
    /// A trace of the byte lookups that are needed.
    pub byte_lookups: HashMap<ByteLookupEvent, usize>,
    /// A trace of the memory initialize events.
    pub memory_initialize_events: Vec<MemoryInitializeFinalizeEvent>,
    /// A trace of the memory finalize events.
    pub memory_finalize_events: Vec<MemoryInitializeFinalizeEvent>,
    /// A trace of all the chunk's local memory events.
    pub cpu_local_memory_access: Vec<MemoryLocalEvent>,
    /// Public values
    pub public_values: PublicValues<u32, u32>,
    /// Whether this record represents the main CPU chunk.
    pub is_cpu_chunk: bool,
    /// A trace of the precompile events.
    pub precompile_events: PrecompileEvents,
    /// A trace of all the global interaction events.
    pub global_lookup_events: Vec<GlobalInteractionEvent>,
    /// The chunk's MEMCPY and MEMSET calls, in the order it ran them: the `MemoryCopy` chip's
    /// rows. A CPU chunk's own, like its memory windows; `defer` leaves them here.
    pub memory_copy_events: Vec<MemoryCopyEvent>,
    /// The shape of the proof.
    pub shape: Option<RiscvPadShape>,
    /// Last record flag.
    pub is_last: bool,
    /// The CPU chunk's execution history; deferred records carry none. In a process that bounds
    /// the records it holds at once, its tables are in a slot of the history arena, which goes
    /// back when the record drops ([`super::record_slots`]).
    pub history: Option<ExecutionHistory>,
}

impl EmulationRecord {
    #[must_use]
    pub fn new(program: Arc<Program>) -> Self {
        Self {
            program,
            // Not `Default`'s `false`: every chunk record is born here, and the split sets the
            // flag the other way on the deferred records it makes.
            is_cpu_chunk: true,
            ..Default::default()
        }
    }

    /// The ADD events produced during trace augmentation.
    ///
    /// # Panics
    ///
    /// If `opcode` is not an ADD opcode.
    #[inline]
    pub fn alu_events_mut(&mut self, opcode: Opcode) -> &mut Vec<AluEvent> {
        assert_eq!(AluStream::of(opcode), AluStream::Add);
        &mut self.add_events
    }

    /// The execution history and its program, for a record that carries one.
    #[must_use]
    pub fn history_view(&self) -> Option<HistoryView<'_>> {
        self.history.as_ref().map(|history| HistoryView {
            history,
            program: &self.program,
        })
    }

    /// The operations proved by the ALU chip that `stream` names.
    #[must_use]
    pub fn alu_ops(&self, stream: AluStream) -> AluOps<'_> {
        AluOps::of(self, stream)
    }

    /// The CPU steps.
    #[must_use]
    pub fn cpu_steps(&self) -> CpuSteps<'_> {
        CpuSteps::of(self)
    }

    /// The syscalls sent to the syscall chip.
    #[must_use]
    pub fn syscalls(&self) -> &[SyscallEvent] {
        history_view::syscalls(self)
    }

    /// Add a batch of alu events to the execution record.
    pub fn add_alu_events(&mut self, mut alu_events: HashMap<Opcode, Vec<AluEvent>>) {
        for (opcode, value) in &mut alu_events {
            self.alu_events_mut(*opcode).append(value);
        }
    }

    #[inline]
    /// Add a precompile event to the execution record.
    pub fn add_precompile_event(
        &mut self,
        syscall_code: SyscallCode,
        syscall_event: SyscallEvent,
        event: PrecompileEvent,
    ) {
        self.precompile_events
            .add_event(syscall_code, syscall_event, event);
    }

    /// Get all the precompile events for a syscall code.
    #[inline]
    #[must_use]
    pub fn get_precompile_events(
        &self,
        syscall_code: SyscallCode,
    ) -> &Vec<(SyscallEvent, PrecompileEvent)> {
        self.precompile_events
            .get_events(syscall_code)
            .expect("Precompile events not found")
    }

    /// Get all the local memory events.
    #[inline]
    pub fn get_local_mem_events(&self) -> impl Iterator<Item = &MemoryLocalEvent> {
        let precompile_local_mem_events = self.precompile_events.get_local_mem_events();
        precompile_local_mem_events.chain(self.cpu_local_memory_access.iter())
    }

    /// Return the number of rows needed for a chip, according to the proof shape specified in the
    /// struct.
    pub fn shape_chip_size(&self, chip_name: &str) -> Option<usize> {
        self.shape
            .as_ref()
            .map(|shape| {
                shape.inner.get(chip_name).unwrap_or_else(|| {
                    panic!(
                        "Chip {} not found in specified shape, full shape: {:?}, ",
                        chip_name, self.shape
                    )
                })
            })
            .copied()
    }

    /// Take out events from the [`EmulationRecord`] that should be deferred to a separate chunk.
    ///
    /// Note: we usually defer events that would increase the recursion cost significantly if
    /// included in every chunk.
    #[must_use]
    pub fn defer(&mut self) -> EmulationRecord {
        let mut emulation_record = EmulationRecord::new(self.program.clone());
        emulation_record.is_cpu_chunk = false;
        emulation_record.precompile_events = take(&mut self.precompile_events);
        // emulation_record.uint256_mul_events = take(&mut self.uint256_mul_events);
        emulation_record.memory_initialize_events = take(&mut self.memory_initialize_events);
        emulation_record.memory_finalize_events = take(&mut self.memory_finalize_events);
        emulation_record
    }

    /// Splits the deferred [`EmulationRecord`] into multiple [`EmulationRecord`]s, each which
    /// contain a "reasonable" number of deferred events.
    ///
    /// Per syscall, full threshold-sized groups become standalone records, and the per-syscall
    /// remainder becomes one more record of that kind alone. The deferred memory buckets are
    /// packed into memory-only records (tail-merge). Order: full blocks (sorted) → one record
    /// per remainder → deferred-memory records.
    ///
    /// # Arguments
    /// * `last` - Whether this is the last record in emulation (triggers MemoryInit/Finalize processing)
    /// * `committed_batch_idx` - The current batch_idx that sequencer has processed.
    ///   Only events with `chunk <= committed_batch_idx + 1` are considered.
    ///   Use `u32::MAX` to disable filtering (legacy behavior).
    pub fn split(&mut self, last: bool, committed_batch_idx: u32) -> Vec<EmulationRecord> {
        use crate::mle::ledger::{SplitPhase, SplitPhases};
        // Only the last split is timed. The per-kind map runs in parallel, so its phases are
        // summed thread time; the whole split's wall is timed apart.
        let phases = SplitPhases::start(last);
        let t_split = phases.mark();
        let hardware_config = get_prover_hardware_config();

        // committed_chunk matches SyscallEvent.chunk semantics (= batch_idx + 1)
        // Use saturating_add to handle u32::MAX case (disable filtering)
        let committed_chunk = committed_batch_idx.saturating_add(1);
        let program = self.program.clone();

        // Per-syscall: full threshold-sized groups become standalone records; the per-syscall
        // remainder (< threshold events) is handed back separately and becomes its own record
        // below, after all full blocks.
        //
        // Under tail-merge, full-block thresholds are calibrated per chip class, every
        // bound anchored to a gate-proven scale (the legacy path, gate off, is untouched):
        //   - KECCAK: cells-derived (TAIL_TARGET_CELLS / cells_per_event ⇒ its proven
        //     2^19-row block). Keccak is wide but interaction-light.
        //   - SHA extend/compress: keep the legacy thresholds (proven 2^20-row blocks);
        //     cells-derivation would over-raise them by an order of magnitude.
        //   - 1-row/event EC/FP/uint256 chips: cells-derived but capped at
        //     TAIL_MERGE_MAX_WIDE_ROWS — they are interaction-dense and the GKR working
        //     set scales with interactions × padded height, which cells alone do not
        //     bound (2^17 rows proven, 2^19 OOM'd — see the constant).
        //   - Syscalls without a cells entry keep the hardware-tier threshold.
        let effective_threshold = |syscall_code: SyscallCode| {
            let legacy = hardware_config.get_threshold(syscall_code);
            if !deferred_tail_merge() {
                return legacy;
            }
            match tail_rows_and_width(syscall_code) {
                Some((rows_per_event, width)) => {
                    let cells_derived =
                        (TAIL_TARGET_CELLS / (rows_per_event * width).max(1)) as usize;
                    match syscall_code {
                        // The proven 2^19-row block: the sliced layout packs two permutations
                        // per 27-row slot, so it holds 2 * floor(2^19 / 27) = 38836.
                        SyscallCode::KECCAK_PERMUTE => KECCAK_PERMS_PER_BLOCK,
                        SyscallCode::SHA_EXTEND | SyscallCode::SHA_COMPRESS => legacy,
                        _ => cells_derived
                            .min(TAIL_MERGE_MAX_WIDE_ROWS / (rows_per_event as usize).max(1)),
                    }
                }
                None => legacy,
            }
        };
        let per_syscall = self
            .precompile_events
            .iter_mut()
            .pico_bridge()
            .map(|(syscall_code, events)| {
                let mut local_records = Vec::new();
                if events.is_empty() {
                    return (local_records, None);
                }

                let threshold = effective_threshold(*syscall_code);
                let t_extract = phases.mark();

                // Skip the extract+sort+putback churn when this bucket can't emit a chunk yet:
                // a below-threshold non-last batch would swap_remove every committed event, sort
                // them (moving the large EC/keccak event structs), then `extend` them straight
                // back — pure churn repeated every batch (e.g. SECP256K1_DOUBLE/ADD do not reach
                // their thresholds until `last`). A cheap count (no moves) lets us bail; the events
                // stay in place and the identical set is sorted/split once it can actually emit.
                let n_committed = events
                    .iter()
                    .filter(|e| e.0.chunk <= committed_chunk)
                    .count();
                let can_emit = if *syscall_code == SyscallCode::BLAKE2B_ROUNDS {
                    let rounds: usize = events
                        .iter()
                        .filter(|e| e.0.chunk <= committed_chunk)
                        .map(|(_, e)| blake2b_rounds_of(e))
                        .sum();
                    rounds >= 1 << blake2b::ROUNDS_PER_BLOCK_LOG
                        || n_committed >= 1 << blake2b::CALLS_PER_BLOCK_LOG
                } else {
                    n_committed >= threshold
                };
                if !can_emit && !last {
                    return (local_records, None);
                }

                let mut committed = Vec::new();

                // 1. Extract committed events using swap_remove (O(N) scan, O(1) removal)
                let mut i = 0;
                while i < events.len() {
                    if events[i].0.chunk <= committed_chunk {
                        committed.push(events.swap_remove(i));
                        // Don't increment i, check the swapped-in element
                    } else {
                        i += 1;
                    }
                }
                phases.add(SplitPhase::Extract, t_extract);

                if committed.is_empty() {
                    return (local_records, None);
                }

                // 2. Sort committed events by (chunk, clk) for deterministic order
                let t_sort = phases.mark();
                committed.sort_by_key(|(se, _)| {
                    let clk32: u32 = se.clk.try_into().expect("SyscallEvent.clk overflows u32");
                    ((se.chunk as u64) << 32) | (clk32 as u64)
                });
                phases.add(SplitPhase::Sort, t_sort);

                // 3. Split into blocks: `threshold` calls each (BLAKE2b's counted in rounds,
                // `blake2b_block_len`), or fewer where the cross-chunk events of more would not
                // fit the Global table.
                let t_records = phases.mark();
                let mut committed_iter = committed.into_iter();
                loop {
                    let remaining = committed_iter.as_slice();
                    let block = if *syscall_code == SyscallCode::BLAKE2B_ROUNDS {
                        // `None`: the calls ran out before a cap closed a block, the remainder.
                        match blake2b_block_len(remaining, 1 << MLE_GLOBAL_LOG_HEIGHT) {
                            Some(block) => block,
                            None => break,
                        }
                    } else {
                        let block = precompile_block_len(
                            remaining
                                .iter()
                                .map(|(_, event)| precompile_local_mem(event).len()),
                            threshold,
                            1 << MLE_GLOBAL_LOG_HEIGHT,
                        );
                        // Fewer calls than a block and none after them: the remainder.
                        if block < threshold && block == remaining.len() {
                            break;
                        }
                        block
                    };

                    let chunk: Vec<_> = committed_iter.by_ref().take(block).collect();
                    let mut rec = EmulationRecord::new(program.clone());
                    rec.is_cpu_chunk = false;
                    rec.precompile_events.insert(*syscall_code, chunk);
                    merge_precompile_local_mem(&mut rec.precompile_events);
                    local_records.push(rec);
                }

                // 4. Remainder: hand back for its own tail record (last) or put back for next batch
                let mut remainder_out = None;
                let remainder: Vec<_> = committed_iter.collect();
                if !remainder.is_empty() {
                    if last {
                        if deferred_tail_merge() {
                            remainder_out = Some((*syscall_code, remainder));
                        } else {
                            // Legacy: one standalone record per syscall remainder.
                            let mut rec = EmulationRecord::new(program.clone());
                            rec.is_cpu_chunk = false;
                            rec.precompile_events.insert(*syscall_code, remainder);
                            merge_precompile_local_mem(&mut rec.precompile_events);
                            local_records.push(rec);
                        }
                    } else {
                        // Put back remaining committed events for next batch
                        events.extend(remainder);
                    }
                }
                phases.add(SplitPhase::Records, t_records);
                (local_records, remainder_out)
            })
            .collect::<Vec<_>>();

        let t_records = phases.mark();
        let mut chunk_records: Vec<EmulationRecord> = Vec::new();
        let mut remainders = Vec::new();
        for (records, remainder) in per_syscall {
            chunk_records.extend(records);
            if let Some(r) = remainder {
                remainders.push(r);
            }
        }

        // Sort records deterministically to ensure consistent order across runs/machines
        // IMPORTANT: We must find the syscall_code with actual events, not just iter().next()
        // because PrecompileEvents::default() pre-inserts empty Vecs for all syscall_codes,
        // and HashMap iteration order is non-deterministic across machines.
        chunk_records.sort_by(|a, b| {
            let get_info = |rec: &EmulationRecord| {
                // Find the first syscall_code that has non-empty events
                for (code, events) in rec.precompile_events.iter() {
                    if !events.is_empty() {
                        // Use first event's chunk and clk as secondary sort key
                        let first_key = events
                            .first()
                            .map(|(se, _)| {
                                let clk32: u32 =
                                    se.clk.try_into().expect("SyscallEvent.clk overflows u32");
                                ((se.chunk as u64) << 32) | (clk32 as u64)
                            })
                            .unwrap_or(0);
                        return Some((*code, first_key));
                    }
                }
                None
            };

            match (get_info(a), get_info(b)) {
                (Some((code_a, key_a)), Some((code_b, key_b))) => match code_a.cmp(&code_b) {
                    std::cmp::Ordering::Equal => key_a.cmp(&key_b),
                    other => other,
                },
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            }
        });

        // Tail records: one record per precompile remainder, then memory-only records for the
        // deferred init/finalize buckets. Full blocks above are untouched; tail records sit at a
        // fixed position after them. A remainder never shares a record with another kind or
        // with memory, so every tail record has one of the shapes the production shape system
        // enumerates: a single precompile chip with its companion chips, or the memory family.
        // (A record mixing k kinds would need a shape per combination of k independent heights;
        // with the 18 kinds that leave remainders that is far beyond any enumerable set.) A
        // remainder is smaller than a full block of its kind and, like a block, fits the Global
        // table (`precompile_block_len`), so it needs no budget of its own.
        //
        // Determinism: remainders are taken in ascending syscall_code order, and each
        // remainder's events are already (chunk, clk)-sorted above.
        if last {
            let new_tail_record = |program: &Arc<Program>| {
                let mut rec = EmulationRecord::new(program.clone());
                rec.is_cpu_chunk = false;
                rec
            };

            let mut current = new_tail_record(&program);
            let mut occupied = false;

            // 1) Precompile remainders, one record each.
            remainders.sort_by_key(|(code, _)| *code);
            for (syscall_code, remainder) in remainders {
                if occupied {
                    chunk_records.push(std::mem::replace(&mut current, new_tail_record(&program)));
                }
                current.precompile_events.insert(syscall_code, remainder);
                merge_precompile_local_mem(&mut current.precompile_events);
                occupied = true;
            }
            if occupied {
                chunk_records.push(std::mem::replace(&mut current, new_tail_record(&program)));
                occupied = false;
            }
            phases.add(SplitPhase::Records, t_records);
            let t_memory = phases.mark();

            // 2) Deferred memory. The finalize stream is bucketed (DEFERRED_MEMORY_BUCKET) and
            // the buckets packed into memory-only records under the cells budget, the
            // memory-event cap and the GKR-leaves line; the initialize stream -- the registers
            // and the nonzero hint-written words only: a zero-initial word's first-touch
            // MemoryLocal entry declares its initial state and gets no MemoryInitialize event
            // (`riscv_memory/event.rs`) -- is bucketed the same way and
            // appended to the last record, opening records of its own when it would not fit
            // (`deferred_memory_blocks`). A block costs mem_tail_padded_cost (the Global
            // table). Address chaining is preserved: each stream is consumed as contiguous
            // sorted slices in order, and each record carrying memory sets previous_*/last_*
            // limbs (previous_* on its first block). A record without MemoryInitialize keeps
            // `previous_init == last_init`, the frozen cursor the recursion checks for a chunk
            // without that chip (`mle/compiler/recursion/lowering.rs`), so only the record with
            // the init block moves it, and the finalize cursor is frozen the same way on an
            // init-only record.
            self.memory_initialize_events
                .sort_by_key(|event| event.addr);
            self.memory_finalize_events.sort_by_key(|event| event.addr);
            let mut init_addr_limbs = [0u32; 3];
            let mut finalize_addr_limbs = [0u32; 3];
            let fold_memory = deferred_tail_merge();
            let budget = TAIL_MERGE_BUDGET_CELLS;
            let mut acc: u64 = 0;
            // GKR-leaves line: a record also closes before its estimated logup-GKR leaves
            // cross the 2^28 allocation step (see TAIL_MERGE_MAX_GKR_LEAVES).
            let program_rows = program.instructions.len() as u64;
            let mut gkr_leaves = TailGkrLeavesAccount::new(program_rows);
            // Every memory record closes under the one proven cap (`TAIL_MERGE_MAX_MEM_EVENTS`).
            for (init_range, finalize_range) in deferred_memory_blocks(
                self.memory_initialize_events.len(),
                self.memory_finalize_events.len(),
            ) {
                let mem_init_chunk = &self.memory_initialize_events[init_range];
                let mem_finalize_chunk = &self.memory_finalize_events[finalize_range];
                if fold_memory {
                    let cost = mem_tail_padded_cost(
                        (mem_init_chunk.len() + mem_finalize_chunk.len()) as u64,
                    );
                    let block_events = mem_init_chunk.len() + mem_finalize_chunk.len();
                    let current_mem_events = current.memory_initialize_events.len()
                        + current.memory_finalize_events.len();
                    let mut leaves_probe = gkr_leaves;
                    leaves_probe
                        .add_memory(mem_init_chunk.len() as u64, mem_finalize_chunk.len() as u64);
                    if occupied
                        && (acc.saturating_add(cost) > budget
                            // `>=`: keep every tail chunk strictly below the cap, which is
                            // also the height of the Global table (one row per memory event
                            // here). Buckets are sized one under 2^20 (DEFERRED_MEMORY_BUCKET)
                            // so four buckets stay at 2^22 - 4 and fit; this guard then closes
                            // on the fifth, and on the init block when it would reach the cap.
                            || current_mem_events + block_events >= TAIL_MERGE_MAX_MEM_EVENTS
                            || leaves_probe.total_leaves() > TAIL_MERGE_MAX_GKR_LEAVES)
                    {
                        chunk_records
                            .push(std::mem::replace(&mut current, new_tail_record(&program)));
                        acc = 0;
                        gkr_leaves = TailGkrLeavesAccount::new(program_rows);
                    }
                    gkr_leaves
                        .add_memory(mem_init_chunk.len() as u64, mem_finalize_chunk.len() as u64);
                    if current.memory_initialize_events.is_empty()
                        && current.memory_finalize_events.is_empty()
                    {
                        current.public_values.previous_init_addr_limbs = init_addr_limbs;
                        current.public_values.previous_finalize_addr_limbs = finalize_addr_limbs;
                    }
                    current
                        .memory_initialize_events
                        .extend_from_slice(mem_init_chunk);
                    if let Some(last_event) = mem_init_chunk.last() {
                        init_addr_limbs = encode_proof_addr_48(last_event.addr);
                    }
                    current.public_values.last_init_addr_limbs = init_addr_limbs;

                    current
                        .memory_finalize_events
                        .extend_from_slice(mem_finalize_chunk);
                    if let Some(last_event) = mem_finalize_chunk.last() {
                        finalize_addr_limbs = encode_proof_addr_48(last_event.addr);
                    }
                    current.public_values.last_finalize_addr_limbs = finalize_addr_limbs;

                    acc = acc.saturating_add(cost);
                    occupied = true;
                } else {
                    // Legacy: one standalone deferred-memory record per block (a finalize
                    // bucket, or the init block).
                    let mut memory_chunk = new_tail_record(&program);
                    memory_chunk
                        .memory_initialize_events
                        .extend_from_slice(mem_init_chunk);
                    memory_chunk.public_values.previous_init_addr_limbs = init_addr_limbs;
                    if let Some(last_event) = mem_init_chunk.last() {
                        init_addr_limbs = encode_proof_addr_48(last_event.addr);
                    }
                    memory_chunk.public_values.last_init_addr_limbs = init_addr_limbs;

                    memory_chunk
                        .memory_finalize_events
                        .extend_from_slice(mem_finalize_chunk);
                    memory_chunk.public_values.previous_finalize_addr_limbs = finalize_addr_limbs;
                    if let Some(last_event) = mem_finalize_chunk.last() {
                        finalize_addr_limbs = encode_proof_addr_48(last_event.addr);
                    }
                    memory_chunk.public_values.last_finalize_addr_limbs = finalize_addr_limbs;

                    chunk_records.push(memory_chunk);
                }
            }

            if occupied {
                chunk_records.push(current);
            }
            phases.add(SplitPhase::Memory, t_memory);
        }
        phases.add(SplitPhase::Wall, t_split);
        phases.finish();

        // `CHUNK_SPLIT_DEBUG=1` (default silent): tail-chunk composition — which syscall (or
        // deferred memory init/finalize) each non-CPU chunk carries and how many events, the
        // input for the tail-merge decision.
        if super::chunk_split::split_debug() {
            for (i, rec) in chunk_records.iter().enumerate() {
                // Sort by syscall_code so the probe output is diff-able across runs
                // (precompile_events is a HashMap; its iteration order is not stable).
                let mut items: Vec<_> = rec
                    .precompile_events
                    .iter()
                    .filter(|(_, events)| !events.is_empty())
                    .map(|(code, events)| (*code, events.len()))
                    .collect();
                items.sort_by_key(|(code, _)| *code);
                let precompile: Vec<String> = items
                    .into_iter()
                    .map(|(code, n)| format!("{code:?}x{n}"))
                    .collect();
                // Which events, not just how many: an event that lands in the wrong record
                // leaves every full block exactly `threshold` long, so the counts above cannot
                // see it. The pair is the (chunk, clk) key the split orders on.
                let groups = rec.precompile_events.sorted_groups();
                let key = |(se, _): &(SyscallEvent, PrecompileEvent)| (se.chunk, se.clk);
                let first_key = groups.first().and_then(|(_, e)| e.first()).map(key);
                let last_key = groups.last().and_then(|(_, e)| e.last()).map(key);
                // Estimated GKR-leaf account of the record, for calibration against
                // the prover's `G3_MEASURE=1` per-chunk total_interactions.
                let mut leaves = TailGkrLeavesAccount::new(rec.program.instructions.len() as u64);
                for (code, events) in rec.precompile_events.iter() {
                    if !events.is_empty() {
                        leaves.add_precompile(
                            *code,
                            events.len() as u64,
                            events.get_local_mem_events().into_iter().count() as u64,
                        );
                    }
                }
                leaves.add_memory(
                    rec.memory_initialize_events.len() as u64,
                    rec.memory_finalize_events.len() as u64,
                );
                tracing::info!(
                    "[chunk-split] tail-chunk {i} (last={last}): precompile=[{}] first_key={first_key:?} last_key={last_key:?} mem_init={} mem_finalize={} gkr_leaves~{}",
                    precompile.join(", "),
                    rec.memory_initialize_events.len(),
                    rec.memory_finalize_events.len(),
                    leaves.total_leaves(),
                );
            }
        }

        chunk_records
    }
}

/// How many of the calls ahead make the next precompile block: `threshold`, or fewer when the
/// cross-chunk events of more would overflow a Global table of `global_event_cap` rows.
///
/// `local_mem_entries` gives each call's local memory entries, in order. A call raises one
/// syscall event and at most two events per entry (the merge of a block's entries only removes
/// some), so `calls + 2 * entries` never undercounts the block's table rows.
fn precompile_block_len(
    local_mem_entries: impl Iterator<Item = usize>,
    threshold: usize,
    global_event_cap: usize,
) -> usize {
    let mut global_events = 0usize;
    let mut calls = 0;
    for entries in local_mem_entries.take(threshold) {
        global_events += 1 + 2 * entries;
        // A block has at least one call; no single call comes near the cap.
        if global_events > global_event_cap && calls > 0 {
            break;
        }
        calls += 1;
    }
    calls
}

/// The rounds a `BLAKE2B_ROUNDS` event runs.
fn blake2b_rounds_of(event: &PrecompileEvent) -> usize {
    match event {
        PrecompileEvent::Blake2bRounds(e) => e.rounds as usize,
        _ => unreachable!("a BLAKE2B_ROUNDS group holds another event"),
    }
}

/// How many of the `BLAKE2B_ROUNDS` calls ahead make the next block, or `None` when they run out
/// before a cap closes one: they are the remainder. Its round chip takes a row per round and a
/// call runs a caller-chosen number of them, so a block is counted in rounds: it closes once it
/// holds `2^ROUNDS_PER_BLOCK_LOG` rounds or `2^CALLS_PER_BLOCK_LOG` calls, before a call that
/// would take it past the rounds, and, as every kind's does (`precompile_block_len`), before a
/// call whose cross-chunk events would overflow a Global table of `global_event_cap` rows. A call
/// touches 32 dwords, so a block of `2^CALLS_PER_BLOCK_LOG` calls raises at most 65 times as many
/// events, about a quarter of a 2^22-row table: the last cap does not close one in practice.
fn blake2b_block_len(
    calls_ahead: &[(SyscallEvent, PrecompileEvent)],
    global_event_cap: usize,
) -> Option<usize> {
    let (max_rounds, max_calls) = (
        1usize << blake2b::ROUNDS_PER_BLOCK_LOG,
        1usize << blake2b::CALLS_PER_BLOCK_LOG,
    );
    let (mut rounds, mut global_events) = (0, 0);
    for (calls, (_, event)) in calls_ahead.iter().enumerate() {
        let n = blake2b_rounds_of(event);
        assert!(
            n <= max_rounds,
            "a BLAKE2b call of {n} rounds outgrows a block"
        );
        let events = 1 + 2 * precompile_local_mem(event).len();
        if calls > 0 && (rounds + n > max_rounds || global_events + events > global_event_cap) {
            return Some(calls);
        }
        rounds += n;
        global_events += events;
        if rounds == max_rounds || calls + 1 == max_calls {
            return Some(calls + 1);
        }
    }
    None
}

/// The local-memory entries one precompile event carries: the per-event view of
/// [`PrecompileLocalMemory`], which only flattens a whole group and so loses which syscall an
/// entry belongs to.
fn precompile_local_mem(event: &PrecompileEvent) -> &[MemoryLocalEvent] {
    match event {
        PrecompileEvent::ShaExtend(e) => &e.local_mem_access,
        PrecompileEvent::ShaCompress(e) => &e.local_mem_access,
        PrecompileEvent::KeccakPermute(e) => &e.local_mem_access,
        PrecompileEvent::EdDecompress(e) => &e.local_mem_access,
        PrecompileEvent::EdAdd(e)
        | PrecompileEvent::Secp256k1Add(e)
        | PrecompileEvent::Secp256r1Add(e)
        | PrecompileEvent::Bn254Add(e)
        | PrecompileEvent::Bls12381Add(e)
        | PrecompileEvent::Bls12381G2Add(e) => &e.local_mem_access,
        PrecompileEvent::Secp256k1Double(e)
        | PrecompileEvent::Secp256r1Double(e)
        | PrecompileEvent::Bn254Double(e)
        | PrecompileEvent::Bls12381Double(e)
        | PrecompileEvent::Bls12381G2Double(e) => &e.local_mem_access,
        PrecompileEvent::Secp256k1Decompress(e)
        | PrecompileEvent::Secp256r1Decompress(e)
        | PrecompileEvent::K256Decompress(e)
        | PrecompileEvent::Bls12381Decompress(e) => &e.local_mem_access,
        PrecompileEvent::Bn254Fp(e)
        | PrecompileEvent::Bls12381Fp(e)
        | PrecompileEvent::Secp256k1Fp(e) => &e.local_mem_access,
        PrecompileEvent::Bn254Fp2AddSub(e) | PrecompileEvent::Bls12381Fp2AddSub(e) => {
            &e.local_mem_access
        }
        PrecompileEvent::Bn254Fp2Mul(e) | PrecompileEvent::Bls12381Fp2Mul(e) => &e.local_mem_access,
        PrecompileEvent::Uint256Mul(e) => &e.local_mem_access,
        PrecompileEvent::Poseidon2Permute(e) => &e.local_mem_access,
        PrecompileEvent::Blake2bRounds(e) => &e.local_mem_access,
    }
}

/// Mutable twin of [`precompile_local_mem`]: the same match arms, handing out the entry vector
/// itself so a caller can rewrite and drop entries.
fn precompile_local_mem_mut(event: &mut PrecompileEvent) -> &mut Vec<MemoryLocalEvent> {
    match event {
        PrecompileEvent::ShaExtend(e) => &mut e.local_mem_access,
        PrecompileEvent::ShaCompress(e) => &mut e.local_mem_access,
        PrecompileEvent::KeccakPermute(e) => &mut e.local_mem_access,
        PrecompileEvent::EdDecompress(e) => &mut e.local_mem_access,
        PrecompileEvent::EdAdd(e)
        | PrecompileEvent::Secp256k1Add(e)
        | PrecompileEvent::Secp256r1Add(e)
        | PrecompileEvent::Bn254Add(e)
        | PrecompileEvent::Bls12381Add(e)
        | PrecompileEvent::Bls12381G2Add(e) => &mut e.local_mem_access,
        PrecompileEvent::Secp256k1Double(e)
        | PrecompileEvent::Secp256r1Double(e)
        | PrecompileEvent::Bn254Double(e)
        | PrecompileEvent::Bls12381Double(e)
        | PrecompileEvent::Bls12381G2Double(e) => &mut e.local_mem_access,
        PrecompileEvent::Secp256k1Decompress(e)
        | PrecompileEvent::Secp256r1Decompress(e)
        | PrecompileEvent::K256Decompress(e)
        | PrecompileEvent::Bls12381Decompress(e) => &mut e.local_mem_access,
        PrecompileEvent::Bn254Fp(e)
        | PrecompileEvent::Bls12381Fp(e)
        | PrecompileEvent::Secp256k1Fp(e) => &mut e.local_mem_access,
        PrecompileEvent::Bn254Fp2AddSub(e) | PrecompileEvent::Bls12381Fp2AddSub(e) => {
            &mut e.local_mem_access
        }
        PrecompileEvent::Bn254Fp2Mul(e) | PrecompileEvent::Bls12381Fp2Mul(e) => {
            &mut e.local_mem_access
        }
        PrecompileEvent::Uint256Mul(e) => &mut e.local_mem_access,
        PrecompileEvent::Poseidon2Permute(e) => &mut e.local_mem_access,
        PrecompileEvent::Blake2bRounds(e) => &mut e.local_mem_access,
    }
}

/// Merge the MemoryLocal entries of one freshly formed precompile record.
///
/// Every precompile syscall carries its own local-memory table, one entry per address it touched
/// (`syscalls/syscall_context.rs`; addresses are aligned dwords). When two calls of the same
/// kind in the same emulation chunk touch the same address back to back, the earlier call's
/// `final_mem_access` and the later call's `initial_mem_access` are the same record: on the
/// Global bus the earlier entry sends it
/// and the later entry receives it, and on the Regional bus the later call's first access
/// looks it up as `prev` (`looking`) while the later entry provides it as `initial` (`looked`).
/// Both pairs cancel inside this one proof, so the two entries collapse into
/// `{addr, earlier.initial, later.final}` and the record loses one entry per merge (two Global
/// events and two Regional tuples' worth of Memory-bus
/// traffic). The MemoryLocal AIR is untouched: the merged entry still has `final_chunk` equal to
/// the chunk of its initial access when both calls sit in one chunk (`final_clk - initial_clk -
/// 1` stays below 2^25), and an initial access from an earlier chunk keeps the `starts_earlier`
/// path of the first entry unchanged.
///
/// Strictly record-local: a handoff between two records has to stay on the Global bus, because
/// the two proofs' Regional buses balance separately. CPU records and memory records never pass
/// through here. Deterministic: the result depends only on the (chunk, clk)-sorted input order.
fn merge_precompile_local_mem(events: &mut PrecompileEvents) {
    if !precompile_local_mem_merge_enabled() {
        return;
    }
    for (code, group) in events.iter_mut() {
        if group.is_empty() {
            continue;
        }
        let before: usize = group
            .iter()
            .map(|(_, pe)| precompile_local_mem(pe).len())
            .sum();
        let merges = merge_precompile_local_mem_inner(group);
        if merges > 0 {
            tracing::debug!(
                "[local-mem-merge] {code:?}: merged {merges} of {before} local-memory entries over {} calls",
                group.len()
            );
        }
    }
}

/// The merge itself for one syscall kind's group, which must be sorted by `(chunk, clk)` of its
/// `SyscallEvent` (split sorts every group it forms). Returns the number of entries removed.
///
/// One pass over the entries in event order, keeping for each `(SyscallEvent.chunk, addr)` the
/// position of the open entry (the last one not yet closed by a mismatch). An entry whose
/// `initial_mem_access` equals the open entry's `final_mem_access` (chunk, timestamp and value)
/// extends the open entry's final access and is dropped; any other entry becomes the open one.
/// Dropped entries are marked and removed at the end with `retain`, so the entry order inside
/// every event is preserved and the open-entry positions stay valid during the pass. O(entries).
fn merge_precompile_local_mem_inner(group: &mut [(SyscallEvent, PrecompileEvent)]) -> usize {
    debug_assert!(
        group
            .windows(2)
            .all(|w| (w[0].0.chunk, w[0].0.clk) <= (w[1].0.chunk, w[1].0.clk)),
        "precompile group must be (chunk, clk)-sorted before merging"
    );
    let mut open: HashMap<(RvChunk, RvAddr), (usize, usize)> = HashMap::new();
    // (event index, entry index) of every dropped entry, in scan order, hence sorted.
    let mut dropped: Vec<(usize, usize)> = Vec::new();
    for i in 0..group.len() {
        let chunk = group[i].0.chunk;
        let n = precompile_local_mem(&group[i].1).len();
        for j in 0..n {
            let e = precompile_local_mem(&group[i].1)[j];
            let key = (chunk, e.addr);
            let extends_open = open.get(&key).copied().filter(|&(oi, oj)| {
                precompile_local_mem(&group[oi].1)[oj].final_mem_access == e.initial_mem_access
            });
            match extends_open {
                Some((oi, oj)) => {
                    precompile_local_mem_mut(&mut group[oi].1)[oj].final_mem_access =
                        e.final_mem_access;
                    dropped.push((i, j));
                }
                None => {
                    open.insert(key, (i, j));
                }
            }
        }
    }
    let merges = dropped.len();
    let mut k = 0;
    while k < merges {
        let i = dropped[k].0;
        let start = k;
        while k < merges && dropped[k].0 == i {
            k += 1;
        }
        let idxs = &dropped[start..k];
        let (mut next, mut j) = (0usize, 0usize);
        precompile_local_mem_mut(&mut group[i].1).retain(|_| {
            let drop_it = next < idxs.len() && idxs[next].1 == j;
            next += usize::from(drop_it);
            j += 1;
            !drop_it
        });
    }
    merges
}

impl RecordBehavior for EmulationRecord {
    fn name(&self) -> String {
        "RiscvEmulationRecord".to_string()
    }

    fn stats(&self) -> HashMap<String, usize> {
        let mut stats = HashMap::new();
        let steps = self.cpu_steps();
        stats.insert("Cpu Events".to_string(), steps.len());

        /*
        Arithmetic-related
         */
        for (name, stream) in [
            ("Add Events", AluStream::Add),
            ("Mul Events", AluStream::Mul),
            ("Sub Events", AluStream::Sub),
            ("Bitwise Events", AluStream::Bitwise),
            ("Shift Left Events", AluStream::ShiftLeft),
            ("Shift Right Events", AluStream::ShiftRight),
            ("Divrem Events", AluStream::DivRem),
            ("Lt Events", AluStream::Lt),
        ] {
            stats.insert(name.to_string(), AluOps::recorded(self, stream).len());
        }
        /*
        Memory-related
         */
        stats.insert(
            "Memory Initialize Events".to_string(),
            self.memory_initialize_events.len(),
        );
        stats.insert(
            "Memory Finalize Events".to_string(),
            self.memory_finalize_events.len(),
        );
        stats.insert("Memory Read-Write Events".to_string(), steps.memory().len());
        stats.insert(
            "Local Memory Access Events".to_string(),
            self.cpu_local_memory_access.len(),
        );

        /*
        Lookup-related
         */
        stats.insert("Global Events".to_string(), self.global_lookup_events.len());
        stats.insert("Byte Lookups".to_string(), self.byte_lookups.len());
        stats.insert(
            "Memory Copy Rows".to_string(),
            self.memory_copy_events
                .iter()
                .map(MemoryCopyEvent::rows)
                .sum(),
        );

        /*
        Syscall-related
         */
        for (syscall_code, events) in self.precompile_events.iter() {
            stats.insert(format!("syscall {syscall_code:?}"), events.len());
        }

        // Filter out the empty events.
        stats.retain(|_, v| *v != 0);
        stats
    }

    fn append(&mut self, extra: &mut EmulationRecord) {
        self.add_events.append(&mut extra.add_events);
        self.memory_initialize_events
            .append(&mut extra.memory_initialize_events);
        self.memory_finalize_events
            .append(&mut extra.memory_finalize_events);
        self.cpu_local_memory_access
            .append(&mut extra.cpu_local_memory_access);
        self.precompile_events.append(&mut extra.precompile_events);
        if self.byte_lookups.is_empty() {
            self.byte_lookups = std::mem::take(&mut extra.byte_lookups);
        } else {
            for (event, mult) in &extra.byte_lookups {
                *self.byte_lookups.entry(*event).or_insert(0) += mult;
            }
        }
        self.global_lookup_events
            .append(&mut extra.global_lookup_events);
        self.memory_copy_events
            .append(&mut extra.memory_copy_events);
        // The later history's rows move into this one's tables; its slot goes back as it drops.
        match (&mut self.history, extra.history.take()) {
            (Some(history), Some(mut later)) => history.append(&mut later),
            (None, Some(_)) => panic!(
                "a history appended to a record with none: the record would be traced from a \
                 history of its appended part alone"
            ),
            (_, None) => {}
        }
    }

    fn public_values<F: PrimeCharacteristicRing>(&self) -> Vec<F> {
        // The tally is read off the events rather than kept by the emulator, which carries the
        // rest of the public values from one chunk into the next.
        let mut pvs = self.public_values;
        (pvs.commits, pvs.commit_mask) =
            crate::chips::chips::riscv_ecall::traces::commit_tally(self);
        pvs.to_vec()
    }

    fn chunk_index(&self) -> usize {
        self.public_values.chunk as usize
    }
}

#[cfg(feature = "cuda")]
impl EmulationRecord {
    /// The record's execution history on the device, its fill owned by `stream`; `None` for a
    /// record no chip reads a history of, which allocates and copies nothing.
    pub fn gpu_upload_history<'a>(
        &'a self,
        stream: &'a CudaStream,
        device_id: usize,
        prepared_gpu_events: &'a PreparedGpuEvents,
    ) -> Result<Option<DeviceHistory<'a>>, DeviceHistoryError> {
        let (Some(view), Some(counts)) = (
            self.history_view(),
            prepared_gpu_events.event_counter.history_header,
        ) else {
            return Ok(None);
        };
        let fill = upload_chunk(view.history, view.program, counts, device_id, stream)?;
        if let Some(corruption) = trace_oracle::corrupt::armed() {
            let changed = corruption
                .applied(view.history, view.program)
                .unwrap_or_else(|err| panic!("chunk {}: {corruption}: {err}", self.chunk_index()));
            fill.overwrite_row(corruption.table, corruption.row, &changed)?;
        }
        Ok(Some(fill))
    }
}

/// The ALU operation groups, one per chip.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum AluStream {
    Add,
    Sub,
    Mul,
    Bitwise,
    ShiftLeft,
    ShiftRight,
    Lt,
    DivRem,
}

impl AluStream {
    /// The stream `opcode`'s events go to.
    ///
    /// # Panics
    ///
    /// If `opcode` is not an ALU opcode.
    #[inline]
    #[must_use]
    pub fn of(opcode: Opcode) -> Self {
        match opcode {
            Opcode::ADD | Opcode::ADDW => Self::Add,
            Opcode::MUL | Opcode::MULH | Opcode::MULHU | Opcode::MULHSU | Opcode::MULW => Self::Mul,
            Opcode::SUB | Opcode::SUBW => Self::Sub,
            Opcode::XOR | Opcode::OR | Opcode::AND => Self::Bitwise,
            Opcode::SLL | Opcode::SLLW => Self::ShiftLeft,
            Opcode::SRL | Opcode::SRA | Opcode::SRLW | Opcode::SRAW => Self::ShiftRight,
            Opcode::SLT | Opcode::SLTU => Self::Lt,
            Opcode::DIV
            | Opcode::DIVU
            | Opcode::REM
            | Opcode::REMU
            | Opcode::DIVW
            | Opcode::DIVUW
            | Opcode::REMW
            | Opcode::REMUW => Self::DivRem,
            _ => panic!("Invalid opcode: {opcode:?}"),
        }
    }
}

#[derive(Debug, Copy, Clone, Default)]
pub struct MemoryAccessRecord {
    /// The memory access of the `a` register.
    pub a: Option<MemoryRecordEnum>,
    /// The memory access of the `b` register.
    pub b: Option<MemoryRecordEnum>,
    /// The memory access of the `c` register.
    pub c: Option<MemoryRecordEnum>,
    /// The memory access of the `memory` register.
    pub memory: Option<MemoryRecordEnum>,
}

impl ByteRecordBehavior for EmulationRecord {
    fn add_byte_lookup_event(&mut self, blu_event: ByteLookupEvent) {
        *self.byte_lookups.entry(blu_event).or_insert(0) += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::EmulationRecord;
    use crate::{
        chips::chips::alu::event::AluEvent,
        compiler::riscv::{opcode::Opcode, program::Program},
    };
    use hashbrown::HashMap;
    use std::sync::Arc;

    /// BLAKE2b blocks close at either cap: on the rounds, before a call that would overflow them
    /// and as soon as they are reached exactly; on the calls; and, as every kind's, before the
    /// Global table would overflow. What is left when the calls run out is the remainder.
    #[test]
    fn blake2b_blocks_close_at_either_cap() {
        use super::{blake2b, blake2b_block_len, MLE_GLOBAL_LOG_HEIGHT};
        use crate::emulator::riscv::syscalls::{
            precompiles::{Blake2bRoundsEvent, PrecompileEvent},
            SyscallEvent,
        };
        let calls = |rounds: &[u32]| -> Vec<(SyscallEvent, PrecompileEvent)> {
            rounds
                .iter()
                .map(|&rounds| {
                    (
                        SyscallEvent::default(),
                        PrecompileEvent::Blake2bRounds(Blake2bRoundsEvent {
                            rounds,
                            ..Default::default()
                        }),
                    )
                })
                .collect()
        };
        // The blocks the split cuts and the remainder it leaves, walked as `split` walks them.
        let split = |rounds: &[u32], global_event_cap: usize| -> (Vec<usize>, usize) {
            let calls = calls(rounds);
            let (mut blocks, mut at) = (Vec::new(), 0);
            while let Some(block) = blake2b_block_len(&calls[at..], global_event_cap) {
                blocks.push(block);
                at += block;
            }
            (blocks, calls.len() - at)
        };
        let global = 1 << MLE_GLOBAL_LOG_HEIGHT;
        let max_rounds = 1u32 << blake2b::ROUNDS_PER_BLOCK_LOG;
        let max_calls = 1usize << blake2b::CALLS_PER_BLOCK_LOG;

        // 524 calls of 1000 rounds fit; the 525th would not, so it starts the next block.
        assert_eq!(split(&[1000; 1100], global), (vec![524, 524], 52));
        // Exactly the round cap closes the block at once.
        let exact = [max_rounds / 2, max_rounds / 2, 7];
        assert_eq!(split(&exact, global), (vec![2], 1));
        // So does the call cap, and a run of calls that only reaches a cap leaves no remainder.
        assert_eq!(split(&vec![1; max_calls + 3], global), (vec![max_calls], 3));
        assert_eq!(split(&vec![1; max_calls], global), (vec![max_calls], 0));
        assert_eq!(split(&[12, 12], global), (vec![], 2));
        // A call raises a global event for its syscall and two per local entry (none here), so a
        // table of 4 rows holds 4 calls.
        assert_eq!(split(&[1; 10], 4), (vec![4, 4], 2));
    }

    #[test]
    fn wide_alu_opcodes_select_their_chip() {
        use super::AluStream;
        for (opcode, stream) in [
            (Opcode::ADDW, AluStream::Add),
            (Opcode::SUBW, AluStream::Sub),
            (Opcode::SLLW, AluStream::ShiftLeft),
            (Opcode::SRLW, AluStream::ShiftRight),
            (Opcode::SRAW, AluStream::ShiftRight),
            (Opcode::MULW, AluStream::Mul),
            (Opcode::DIVW, AluStream::DivRem),
            (Opcode::DIVUW, AluStream::DivRem),
            (Opcode::REMW, AluStream::DivRem),
            (Opcode::REMUW, AluStream::DivRem),
        ] {
            assert_eq!(AluStream::of(opcode), stream);
        }
    }

    #[test]
    fn add_alu_events_appends_wide_adds() {
        let mut record = EmulationRecord::new(Arc::new(Program::default()));
        let event = AluEvent::new(1, Opcode::ADDW, 1, 2, 3, false);
        record.add_alu_events(HashMap::from_iter([(Opcode::ADDW, vec![event])]));
        assert_eq!(record.add_events.len(), 1);
        assert_eq!(record.add_events[0].opcode, Opcode::ADDW);
    }

    #[test]
    #[should_panic(expected = "assertion `left == right` failed")]
    fn augmentation_refuses_non_add_events() {
        let mut record = EmulationRecord::default();
        record.alu_events_mut(Opcode::MULW);
    }
}

/// Binds the tail-merge GKR-leaf interaction constants to the AIRs they are supposed to describe.
///
/// These are hand-derived per-row interaction counts. Unlike the widths in `tail_rows_and_width`
/// (`size_of`-derived, so they track their AIRs automatically) nothing makes them follow an AIR
/// change. They only steer packing, never soundness — but **under**-counting is the dangerous
/// direction: it lets a record cross the 2^28-leaf line undetected, which doubles the logup-GKR
/// allocation from 8 GiB to 16 GiB and can OOM a 32 GB card. An under-count is also invisible on
/// inspection: `SHA_EXTEND` shipped as `61`, which is that chip's *constraint* count sitting one
/// column away from its interaction count (81) in the same keygen log line. So assert the counts
/// against what keygen actually derives, through the same path the prover uses.
#[cfg(test)]
mod tail_merge_constants {
    use super::{
        tail_gkr_interactions, tail_rows_and_width, KECCAK_SLOT_ROWS, TAIL_GKR_BYTE_LEAVES,
        TAIL_GKR_FALLBACK_INTERACTIONS, TAIL_GKR_GLOBAL_INTERACTIONS,
        TAIL_GKR_INIT_FIN_INTERACTIONS, TAIL_GKR_MEMORY_LOCAL_INTERACTIONS,
        TAIL_GKR_PROGRAM_INTERACTIONS, TAIL_GKR_SYSCALL_INTERACTIONS,
    };
    use crate::{
        compiler::riscv::{instruction::Instruction, opcode::Opcode, program::Program},
        emulator::riscv::syscalls::SyscallCode,
        mle::machine::riscv::{air_id, mle_riscv_air_refs, RISCV_APP_PREP_AIR_IDS},
    };
    use pico_mle_core::{config::riscv_params_with_128_bits_security, StarkEngine};
    use pico_mle_cpu::KoalaBearPoseidon2CpuEngine;
    use std::sync::Arc;

    #[test]
    fn interaction_counts_match_their_airs() {
        // Any log_stacked_height keygens the same AIR set; interaction counts are structural.
        let engine: KoalaBearPoseidon2CpuEngine =
            StarkEngine::new(riscv_params_with_128_bits_security(20));
        // Keygen builds the Program chip's preprocessed table, which debug-asserts a non-empty
        // instruction list, so `Program::default()` will not do. Interaction counts are structural
        // — they do not depend on what the program computes — so one instruction is enough.
        // The base sits inside the guest address range: the Program chip's preprocessed table
        // asserts every pc below `0x7800_0000` at keygen (`riscv_program/traces.rs`), and a `Pc`
        // has two u16 limbs, so a base at or above 2^32 would fail keygen here.
        let program = Arc::new(Program::new(
            vec![Instruction::new(Opcode::ADD, 0, 0, 0, false, false)],
            0x1000_0000,
            0x1000_0000,
        ));
        let airs = mle_riscv_air_refs(program, false);
        let (pk, _) = engine.keygen_with_app_prep_and_required(
            &airs,
            RISCV_APP_PREP_AIR_IDS,
            crate::mle::machine::riscv::RISCV_REQUIRED_AIR_IDS,
        );

        // `air_name` carries the chip's generic parameters, so a prefix plus (for the curve chips)
        // a parameter fragment identifies one AIR exactly. Requiring a unique match is deliberate:
        // if the AIR set changes shape this fails loudly instead of silently asserting nothing.
        let measured = |prefix: &str, param: Option<&str>| -> u64 {
            let hits: Vec<_> = pk
                .per_air
                .iter()
                .filter(|a| {
                    a.air_name.starts_with(prefix) && param.is_none_or(|p| a.air_name.contains(p))
                })
                .collect();
            assert_eq!(
                hits.len(),
                1,
                "expected exactly one AIR matching {prefix:?}/{param:?}, found {:?}",
                hits.iter().map(|a| &a.air_name).collect::<Vec<_>>()
            );
            hits[0].vk.num_interactions() as u64
        };

        // Record-shared chips multiply into *every* deferred record, so an error here is systemic
        // rather than confined to one syscall.
        assert_eq!(
            measured("GlobalAir", None),
            TAIL_GKR_GLOBAL_INTERACTIONS,
            "TAIL_GKR_GLOBAL_INTERACTIONS is stale"
        );
        assert_eq!(
            measured("MemoryLocalChip", None),
            TAIL_GKR_MEMORY_LOCAL_INTERACTIONS,
            "TAIL_GKR_MEMORY_LOCAL_INTERACTIONS is stale"
        );
        // Initialize and Finalize are two AIRs of one type; both must match the single constant.
        for a in pk
            .per_air
            .iter()
            .filter(|a| a.air_name.starts_with("MemoryInitializeFinalizeChip"))
        {
            assert_eq!(
                a.vk.num_interactions() as u64,
                TAIL_GKR_INIT_FIN_INTERACTIONS,
                "TAIL_GKR_INIT_FIN_INTERACTIONS is stale for {}",
                a.air_name
            );
        }
        for a in pk
            .per_air
            .iter()
            .filter(|a| a.air_name.starts_with("SyscallChip"))
        {
            assert_eq!(
                a.vk.num_interactions() as u64,
                TAIL_GKR_SYSCALL_INTERACTIONS,
                "TAIL_GKR_SYSCALL_INTERACTIONS is stale for {}",
                a.air_name
            );
        }

        // The byte table's per-row count is the largest single term in `base_leaves`, and the
        // Program table's is the multiplier on the instruction count. Both were hand-copied.
        assert_eq!(
            pk.per_air[air_id::BYTE].vk.num_interactions() as u64 * (1 << 17),
            TAIL_GKR_BYTE_LEAVES,
            "TAIL_GKR_BYTE_LEAVES is stale"
        );
        assert_eq!(
            pk.per_air[air_id::PROGRAM].vk.num_interactions() as u64,
            TAIL_GKR_PROGRAM_INTERACTIONS,
            "TAIL_GKR_PROGRAM_INTERACTIONS is stale"
        );

        // Every entry of the per-precompile table, against its own AIR. Keep this list in step with
        // `tail_gkr_interactions`: a syscall present there but missing here is untested.
        let table: &[(SyscallCode, &str, Option<&str>)] = &[
            (SyscallCode::SHA_EXTEND, "ShaExtendChip", None),
            (SyscallCode::SHA_COMPRESS, "ShaCompressChip", None),
            (
                SyscallCode::SECP256K1_ADD,
                "WeierstrassAddAssignChip",
                Some("Secp256k1Parameters"),
            ),
            (
                SyscallCode::BN254_ADD,
                "WeierstrassAddAssignChip",
                Some("Bn254Parameters"),
            ),
            (
                SyscallCode::SECP256K1_DOUBLE,
                "WeierstrassDoubleAssignChip",
                Some("Secp256k1Parameters"),
            ),
            (
                SyscallCode::BN254_DOUBLE,
                "WeierstrassDoubleAssignChip",
                Some("Bn254Parameters"),
            ),
            (
                SyscallCode::BN254_FP_ADD,
                "FpOpChip",
                Some("Bn254BaseField"),
            ),
            (
                SyscallCode::BN254_FP2_ADD,
                "Fp2AddSubChip",
                Some("Bn254BaseField"),
            ),
            (
                SyscallCode::BN254_FP2_MUL,
                "Fp2MulChip",
                Some("Bn254BaseField"),
            ),
            (
                SyscallCode::BLS12381_FP_ADD,
                "FpOpChip",
                Some("Bls381BaseField"),
            ),
            (
                SyscallCode::BLS12381_FP2_MUL,
                "Fp2MulChip",
                Some("Bls381BaseField"),
            ),
            (SyscallCode::UINT256_MUL, "Uint256MulChip", None),
            (SyscallCode::BLS12381_G2_ADD, "Bls12381G2AddChip", None),
            (
                SyscallCode::BLS12381_G2_DOUBLE,
                "Bls12381G2DoubleChip",
                None,
            ),
        ];
        // The catch-all bounds every AIR not in the table above, so it has to sit above the
        // widest of them -- under-counting there is what lets a record cross the 2^28-leaf line
        // undetected. An AIR in the table is held to its own constant below.
        let widest = pk
            .per_air
            .iter()
            .filter(|a| {
                !table.iter().any(|&(_, prefix, param)| {
                    a.air_name.starts_with(prefix) && param.is_none_or(|p| a.air_name.contains(p))
                })
            })
            .map(|a| a.vk.num_interactions() as u64)
            .max()
            .expect("keygen produced no AIRs");
        assert!(
            widest <= TAIL_GKR_FALLBACK_INTERACTIONS,
            "TAIL_GKR_FALLBACK_INTERACTIONS={TAIL_GKR_FALLBACK_INTERACTIONS} under-counts the \
             widest AIR outside the table ({widest})"
        );
        // Collect every mismatch rather than tripping on the first: the constants move as a
        // group when a shared gadget changes, and one-at-a-time bisecting hides the pattern.
        let mut stale = Vec::new();
        for &(code, prefix, param) in table {
            let expected = tail_gkr_interactions(code)
                .unwrap_or_else(|| panic!("{code:?} has no tail_gkr_interactions entry"));
            let actual = measured(prefix, param);
            println!("MEASURED {code:?} = {actual} (constant {expected})");
            if actual != expected {
                stale.push(format!("{code:?}: measured {actual}, constant {expected}"));
            }
        }
        assert!(
            stale.is_empty(),
            "tail_gkr_interactions is stale:\n  {}",
            stale.join("\n  ")
        );

        // KECCAK_PERMUTE is not in that table. Its syscall, memory and range-check work lives
        // in the sibling `KeccakControlChip` -- one row per permutation, where the permute chip
        // has 24 -- which leaves the permute AIR at two interactions a row while the constant
        // still carries the combined count from before that split. Both branches carry the same
        // two AIRs, so this is not a divergence to repair here: the constant feeds the split
        // probe's estimate and has to mean the same thing on both. So pin it, and assert the
        // direction that matters -- it may sit above the two AIRs together, never below.
        let estimate_per_row = tail_gkr_interactions(SyscallCode::KECCAK_PERMUTE)
            .expect("KECCAK_PERMUTE has no tail_gkr_interactions entry");
        assert_eq!(
            estimate_per_row, 280,
            "the keccak estimate is pinned at 280; changing it here alone makes probe output \
             incomparable across builds"
        );
        let (keccak_rows, _) = tail_rows_and_width(SyscallCode::KECCAK_PERMUTE)
            .expect("KECCAK_PERMUTE has no tail_rows_and_width entry");
        // The sliced chip proves two permutations per 27-row slot, 13.5 rows per event.
        let real = measured("KeccakSlicedChip", None) * KECCAK_SLOT_ROWS as u64 / 2
            + measured("KeccakControlChip", None);
        let estimated = estimate_per_row * keccak_rows;
        println!("MEASURED KECCAK_PERMUTE(+control) = {real} per event (estimate {estimated})");
        assert!(
            estimated >= real,
            "tail_gkr_interactions under-counts a keccak event: estimate {estimated}, \
             KeccakSlicedChip + KeccakControlChip {real}"
        );
    }
}

#[cfg(test)]
mod tail_merge_cap_tests {
    use super::*;

    /// A precompile block is `threshold` calls unless their cross-chunk events would overflow the
    /// Global table: then it stops at the last call that still fits. Calls left over are the
    /// remainder only when they are fewer than a block and nothing follows them.
    #[test]
    fn a_precompile_block_fits_the_global_table() {
        // 16 entries a call: 33 events each.
        let calls = |n: usize| std::iter::repeat_n(16usize, n);
        // The table has room: the block is the call threshold.
        assert_eq!(precompile_block_len(calls(10), 4, 1 << 22), 4);
        // Fewer calls than a block are all taken (the caller treats them as the remainder).
        assert_eq!(precompile_block_len(calls(3), 4, 1 << 22), 3);
        assert_eq!(precompile_block_len(calls(0), 4, 1 << 22), 0);
        // A table of 100 rows holds three calls (99 events), not four (132).
        assert_eq!(precompile_block_len(calls(10), 4, 100), 3);
        assert_eq!(precompile_block_len(calls(10), 4, 99), 3);
        assert_eq!(precompile_block_len(calls(10), 4, 98), 2);
        // The kinds that touch 16 dwords a call reach a 2^22 table before a 2^17-call block.
        let block = precompile_block_len(calls(1 << 17), 1 << 17, 1 << 22);
        assert_eq!(block, (1 << 22) / 33);
        assert!(block * 33 <= 1 << 22 && (block + 1) * 33 > 1 << 22);
        // A block always has a call, even one no table could hold.
        assert_eq!(precompile_block_len(calls(5), 4, 10), 1);
    }

    /// Finalize buckets first (the last one short), then the init stream in buckets.
    #[test]
    fn blocks_are_finalize_buckets_then_init_buckets() {
        let b = DEFERRED_MEMORY_BUCKET;
        assert_eq!(
            deferred_memory_blocks(40, 2 * b + 5),
            vec![
                (0..0, 0..b),
                (0..0, b..2 * b),
                (0..0, 2 * b..2 * b + 5),
                (0..40, 2 * b + 5..2 * b + 5),
            ]
        );
        assert_eq!(deferred_memory_blocks(0, 3), vec![(0..0, 0..3)]);
        assert_eq!(deferred_memory_blocks(7, 0), vec![(0..7, 0..0)]);
        // A large init stream (many nonzero hint words) is bucketed like finalize.
        assert_eq!(
            deferred_memory_blocks(2 * b + 5, 3),
            vec![
                (0..0, 0..3),
                (0..b, 3..3),
                (b..2 * b, 3..3),
                (2 * b..2 * b + 5, 3..3),
            ]
        );
        assert!(deferred_memory_blocks(0, 0).is_empty());
    }

    /// Cap-only replay of the packing loop in `split` over `deferred_memory_blocks` (the cells
    /// budget and the GKR line sit well above the cap for memory-only records): `(init,
    /// finalize)` events per record.
    fn plan(init: usize, finalize: usize) -> Vec<(usize, usize)> {
        let (mut out, mut cur_i, mut cur_f) = (Vec::new(), 0usize, 0usize);
        for (ir, fr) in deferred_memory_blocks(init, finalize) {
            let block = ir.len() + fr.len();
            if cur_i + cur_f > 0 && cur_i + cur_f + block >= TAIL_MERGE_MAX_MEM_EVENTS {
                out.push((cur_i, cur_f));
                cur_i = 0;
                cur_f = 0;
            }
            cur_i += ir.len();
            cur_f += fr.len();
        }
        if cur_i + cur_f > 0 {
            out.push((cur_i, cur_f));
        }
        out
    }

    /// Four buckets per record under the one 2^22 cap (a stream of 10 or 14 buckets packs as
    /// [4][4][2] or [4][4][4][2]), and the init block rides on the last record unless it would
    /// push that record to the cap.
    #[test]
    fn finalize_buckets_pack_and_init_rides_on_the_last_record() {
        let b = DEFERRED_MEMORY_BUCKET;
        // Four full buckets, a remainder and a large init stream: the remainder and the init
        // share the last record, the four buckets stand at 2^22 - 4 with no MemoryInitialize.
        assert_eq!(
            plan(1_190_000, 4 * b + 567_000),
            vec![(0, 4 * b), (1_190_000, 567_000)]
        );
        // Exactly four buckets: the init block would reach the cap and opens its own record.
        assert_eq!(plan(100, 4 * b), vec![(0, 4 * b), (100, 0)]);
        // Longer streams: more records of four buckets each, never a 2^23 record.
        assert_eq!(plan(32, 10 * b), vec![(0, 4 * b), (0, 4 * b), (32, 2 * b)]);
        assert_eq!(
            plan(32, 14 * b),
            vec![(0, 4 * b), (0, 4 * b), (0, 4 * b), (32, 2 * b)]
        );
        assert_eq!(
            plan(32, 16 * b),
            vec![(0, 4 * b), (0, 4 * b), (0, 4 * b), (0, 4 * b), (32, 0)]
        );
        // Small streams: one record.
        assert_eq!(plan(40, 1000), vec![(40, 1000)]);
        // No init at all (every touched word fresh, no registers used): no MemoryInitialize
        // anywhere.
        assert_eq!(plan(0, 2 * b + 5), vec![(0, 2 * b + 5)]);
    }
}

#[cfg(test)]
mod ga1_merge_tests {
    use super::{
        merge_precompile_local_mem_inner, precompile_local_mem, precompile_local_mem_mut,
        MemoryLocalEvent, PrecompileEvent, RvAddr, RvChunk, SyscallEvent,
    };
    use crate::{
        chips::chips::riscv_memory::event::MemoryRecord,
        emulator::riscv::{
            event_types::{RvClk, RvTimestamp, RvValue},
            syscalls::precompiles::EllipticCurveDoubleEvent,
        },
    };
    use std::collections::BTreeMap;

    type Group = Vec<(SyscallEvent, PrecompileEvent)>;

    const ADDRS: usize = 8;

    fn addr(k: usize) -> RvAddr {
        0x1000 + 8 * k as RvAddr
    }

    fn record(chunk: RvChunk, timestamp: RvTimestamp, value: RvValue) -> MemoryRecord {
        MemoryRecord {
            chunk,
            timestamp,
            value,
        }
    }

    fn entry(addr: RvAddr, initial: MemoryRecord, last: MemoryRecord) -> MemoryLocalEvent {
        MemoryLocalEvent {
            addr,
            initial_mem_access: initial,
            final_mem_access: last,
        }
    }

    /// A Secp256k1 double call: the variant with the fewest fields, everything but the
    /// local-memory table left at its default (the merge reads nothing else).
    fn double_call(
        chunk: RvChunk,
        clk: RvClk,
        entries: Vec<MemoryLocalEvent>,
    ) -> (SyscallEvent, PrecompileEvent) {
        let syscall = SyscallEvent {
            chunk,
            clk,
            ..Default::default()
        };
        let event = EllipticCurveDoubleEvent {
            chunk,
            clk,
            local_mem_access: entries,
            ..Default::default()
        };
        (syscall, PrecompileEvent::Secp256k1Double(event))
    }

    fn entries(group: &Group, i: usize) -> &[MemoryLocalEvent] {
        precompile_local_mem(&group[i].1)
    }

    fn total_entries(group: &Group) -> usize {
        group
            .iter()
            .map(|(_, pe)| precompile_local_mem(pe).len())
            .sum()
    }

    // The access records of the fixture, by address index.
    fn fresh(k: usize) -> MemoryRecord {
        record(0, 0, 100 + k as RvValue)
    }
    fn f_rec(k: usize) -> MemoryRecord {
        record(1, 11, 200 + k as RvValue)
    }
    fn g_rec(k: usize) -> MemoryRecord {
        record(1, 21, 300 + k as RvValue)
    }
    fn h_rec(k: usize) -> MemoryRecord {
        record(1, 31, 400 + k as RvValue)
    }
    /// Same value as `g_rec` with the timestamp of an access in between: not `g_rec`.
    fn x_rec(k: usize) -> MemoryRecord {
        record(1, 22, 300 + k as RvValue)
    }
    fn j_rec(k: usize) -> MemoryRecord {
        record(2, 6, 500 + k as RvValue)
    }

    /// Four calls over the same eight addresses. A, B, C sit in chunk 1 at clk 10, 20, 30; D in
    /// chunk 2 at clk 5. B continues every address of A (merge); C continues A+B on the even
    /// addresses (chained merge) and starts from a different record on the odd ones (no merge,
    /// and the kept entries interleave with the dropped ones); D continues C's finals but in
    /// another chunk (no merge).
    fn fixture() -> Group {
        let a = double_call(
            1,
            10,
            (0..ADDRS)
                .map(|k| entry(addr(k), fresh(k), f_rec(k)))
                .collect(),
        );
        let b = double_call(
            1,
            20,
            (0..ADDRS)
                .map(|k| entry(addr(k), f_rec(k), g_rec(k)))
                .collect(),
        );
        let c = double_call(
            1,
            30,
            (0..ADDRS)
                .map(|k| {
                    let initial = if k.is_multiple_of(2) {
                        g_rec(k)
                    } else {
                        x_rec(k)
                    };
                    entry(addr(k), initial, h_rec(k))
                })
                .collect(),
        );
        let d = double_call(
            2,
            5,
            (0..ADDRS)
                .map(|k| entry(addr(k), h_rec(k), j_rec(k)))
                .collect(),
        );
        vec![a, b, c, d]
    }

    /// The record's net Memory-bus multiset: every entry receives `(addr, initial)` and sends
    /// `(addr, final)`, and a send and a receive of one tuple cancel. Plain tuples as keys
    /// because `MemoryRecord` is not `Ord`.
    fn net_global_tuples(group: &Group) -> BTreeMap<(RvAddr, RvChunk, RvTimestamp, RvValue), i64> {
        let mut net = BTreeMap::new();
        for (_, pe) in group {
            for e in precompile_local_mem(pe) {
                let key = |r: MemoryRecord| (e.addr, r.chunk, r.timestamp, r.value);
                *net.entry(key(e.initial_mem_access)).or_insert(0) -= 1;
                *net.entry(key(e.final_mem_access)).or_insert(0) += 1;
            }
        }
        net.retain(|_, n| *n != 0);
        net
    }

    #[test]
    fn merges_adjacent_same_address_entries_within_one_chunk() {
        let mut group = fixture();
        assert_eq!(total_entries(&group), 4 * ADDRS);

        let merges = merge_precompile_local_mem_inner(&mut group);

        // A <- B on all eight addresses, then A <- C on the four even ones.
        assert_eq!(merges, ADDRS + ADDRS / 2);
        assert_eq!(total_entries(&group), 4 * ADDRS - merges);

        // A keeps every address in order; initial stays A's, final is the last merged call's.
        let a = entries(&group, 0);
        assert_eq!(a.len(), ADDRS);
        for (k, e) in a.iter().enumerate() {
            assert_eq!(e.addr, addr(k));
            assert_eq!(e.initial_mem_access, fresh(k));
            let expected = if k.is_multiple_of(2) {
                h_rec(k)
            } else {
                g_rec(k)
            };
            assert_eq!(e.final_mem_access, expected, "addr index {k}");
        }

        // B is absorbed entirely.
        assert!(entries(&group, 1).is_empty());

        // C keeps exactly the odd addresses, in order and untouched.
        let c = entries(&group, 2);
        assert_eq!(c.len(), ADDRS / 2);
        for (n, e) in c.iter().enumerate() {
            let k = 2 * n + 1;
            assert_eq!(e.addr, addr(k));
            assert_eq!(e.initial_mem_access, x_rec(k));
            assert_eq!(e.final_mem_access, h_rec(k));
        }

        // D matches C's finals but lives in another chunk: untouched.
        let d = entries(&group, 3);
        assert_eq!(d.len(), ADDRS);
        for (k, e) in d.iter().enumerate() {
            assert_eq!(e.addr, addr(k));
            assert_eq!(e.initial_mem_access, h_rec(k));
            assert_eq!(e.final_mem_access, j_rec(k));
        }
    }

    #[test]
    fn net_global_tuples_are_unchanged_by_the_merge() {
        let mut group = fixture();
        let before = net_global_tuples(&group);
        // Not vacuous: 8 fresh receives, 4 odd-address G sends, 4 X receives, 8 chunk-2 sends.
        assert_eq!(before.len(), ADDRS + ADDRS / 2 + ADDRS / 2 + ADDRS);

        merge_precompile_local_mem_inner(&mut group);

        assert_eq!(net_global_tuples(&group), before);
    }

    #[test]
    fn requires_full_record_equality_and_same_chunk() {
        // Same chunk and timestamp, different value: the later initial is not the earlier final.
        let mut value_off = vec![
            double_call(1, 10, vec![entry(addr(0), fresh(0), f_rec(0))]),
            double_call(
                1,
                20,
                vec![entry(addr(0), record(1, 11, f_rec(0).value + 1), g_rec(0))],
            ),
        ];
        assert_eq!(merge_precompile_local_mem_inner(&mut value_off), 0);
        assert_eq!(total_entries(&value_off), 2);
        assert_eq!(entries(&value_off, 0)[0].final_mem_access, f_rec(0));

        // Identical records but the calls sit in different emulation chunks.
        let mut chunk_off = vec![
            double_call(1, 10, vec![entry(addr(0), fresh(0), f_rec(0))]),
            double_call(2, 5, vec![entry(addr(0), f_rec(0), g_rec(0))]),
        ];
        assert_eq!(merge_precompile_local_mem_inner(&mut chunk_off), 0);
        assert_eq!(total_entries(&chunk_off), 2);

        // Different addresses never meet.
        let mut addr_off = vec![
            double_call(1, 10, vec![entry(addr(0), fresh(0), f_rec(0))]),
            double_call(1, 20, vec![entry(addr(1), f_rec(0), g_rec(0))]),
        ];
        assert_eq!(merge_precompile_local_mem_inner(&mut addr_off), 0);
        assert_eq!(total_entries(&addr_off), 2);

        let mut empty: Group = Vec::new();
        assert_eq!(merge_precompile_local_mem_inner(&mut empty), 0);
    }

    #[test]
    fn a_mismatch_reopens_the_chain_from_the_later_entry() {
        // A -> B merge; C breaks the chain; D continues C, so D merges into C, not into A.
        let mut group = vec![
            double_call(1, 10, vec![entry(addr(0), fresh(0), f_rec(0))]),
            double_call(1, 20, vec![entry(addr(0), f_rec(0), g_rec(0))]),
            double_call(1, 30, vec![entry(addr(0), x_rec(0), h_rec(0))]),
            double_call(1, 40, vec![entry(addr(0), h_rec(0), j_rec(0))]),
        ];
        assert_eq!(merge_precompile_local_mem_inner(&mut group), 2);
        assert_eq!(entries(&group, 0).len(), 1);
        assert_eq!(entries(&group, 0)[0].initial_mem_access, fresh(0));
        assert_eq!(entries(&group, 0)[0].final_mem_access, g_rec(0));
        assert!(entries(&group, 1).is_empty());
        assert_eq!(entries(&group, 2).len(), 1);
        assert_eq!(entries(&group, 2)[0].initial_mem_access, x_rec(0));
        assert_eq!(entries(&group, 2)[0].final_mem_access, j_rec(0));
        assert!(entries(&group, 3).is_empty());
    }

    #[test]
    fn entries_in_any_order_within_a_call_still_merge() {
        // A call's table is drained from a HashMap, so its entries come in no particular order.
        // Reverse B's entries: every pair still meets through the (chunk, addr) key, and A keeps
        // its own order.
        let mut group = fixture();
        precompile_local_mem_mut(&mut group[1].1).reverse();
        let merges = merge_precompile_local_mem_inner(&mut group);
        assert_eq!(merges, ADDRS + ADDRS / 2);
        assert_eq!(total_entries(&group), 4 * ADDRS - merges);
        let a = entries(&group, 0);
        assert_eq!(a.len(), ADDRS);
        for (k, e) in a.iter().enumerate() {
            assert_eq!(e.addr, addr(k));
            assert_eq!(e.initial_mem_access, fresh(k));
            let expected = if k.is_multiple_of(2) {
                h_rec(k)
            } else {
                g_rec(k)
            };
            assert_eq!(e.final_mem_access, expected, "addr index {k}");
        }
        assert!(entries(&group, 1).is_empty());
        assert_eq!(entries(&group, 2).len(), ADDRS / 2);
        assert_eq!(entries(&group, 3).len(), ADDRS);

        // The other way round: A reversed, B in address order. A's output order is A's input
        // order, reversed.
        let mut group = fixture();
        precompile_local_mem_mut(&mut group[0].1).reverse();
        let merges = merge_precompile_local_mem_inner(&mut group);
        assert_eq!(merges, ADDRS + ADDRS / 2);
        let a = entries(&group, 0);
        assert_eq!(a.len(), ADDRS);
        for (n, e) in a.iter().enumerate() {
            let k = ADDRS - 1 - n;
            assert_eq!(e.addr, addr(k));
            assert_eq!(e.initial_mem_access, fresh(k));
            let expected = if k.is_multiple_of(2) {
                h_rec(k)
            } else {
                g_rec(k)
            };
            assert_eq!(e.final_mem_access, expected, "addr index {k}");
        }
        assert!(entries(&group, 1).is_empty());
    }

    #[test]
    fn empty_calls_are_skipped() {
        // A call with no local-memory entries neither blocks a merge across it nor contributes
        // entries, wherever it sits in the group.
        let a = || {
            double_call(
                1,
                10,
                (0..ADDRS)
                    .map(|k| entry(addr(k), fresh(k), f_rec(k)))
                    .collect(),
            )
        };
        let c = |clk| {
            double_call(
                1,
                clk,
                (0..ADDRS)
                    .map(|k| entry(addr(k), f_rec(k), g_rec(k)))
                    .collect(),
            )
        };
        let empty = |clk| double_call(1, clk, Vec::new());

        let mut mid: Group = vec![a(), empty(20), c(30)];
        let before = net_global_tuples(&mid);
        assert_eq!(merge_precompile_local_mem_inner(&mut mid), ADDRS);
        assert_eq!(total_entries(&mid), ADDRS);
        assert!(entries(&mid, 1).is_empty());
        assert!(entries(&mid, 2).is_empty());
        for (k, e) in entries(&mid, 0).iter().enumerate() {
            assert_eq!(e.addr, addr(k));
            assert_eq!(e.initial_mem_access, fresh(k));
            assert_eq!(e.final_mem_access, g_rec(k));
        }
        assert_eq!(net_global_tuples(&mid), before);

        let mut first: Group = vec![empty(5), a(), c(30)];
        assert_eq!(merge_precompile_local_mem_inner(&mut first), ADDRS);
        assert_eq!(total_entries(&first), ADDRS);
        assert!(entries(&first, 0).is_empty());
        assert_eq!(entries(&first, 1).len(), ADDRS);
        assert!(entries(&first, 2).is_empty());

        let mut last: Group = vec![a(), c(30), empty(40)];
        assert_eq!(merge_precompile_local_mem_inner(&mut last), ADDRS);
        assert_eq!(total_entries(&last), ADDRS);
        assert_eq!(entries(&last, 0).len(), ADDRS);
        assert!(entries(&last, 1).is_empty());
        assert!(entries(&last, 2).is_empty());
    }
}
