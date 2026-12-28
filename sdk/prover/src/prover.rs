//! The prover: keygen once, prove many, verify before returning.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroUsize,
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

use pico_mle_core::{
    config::{
        compress_params_with_128_bits_security, recursion_params_with_128_bits_security,
        try_riscv_params_with_128_bits_security, MAX_RISCV_LOG_STACKED_HEIGHT,
    },
    p3_field::PrimeField32,
    AirRef, StarkEngine,
};
#[cfg(feature = "cuda")]
use pico_vm::proverchain::riscv::default_pipeline_workers;
use pico_vm::{
    compiler::riscv::{
        compiler::{Compiler, SourceType},
        program::Program,
    },
    emulator::{
        opts::{EmulatorOpts, ReplayWorkers, SnapshotMainMode},
        riscv::{
            chunk_split::{event_limit_scale, event_limits_off, ChunkSplitConfig},
            record::EmulationRecord,
            syscalls::SyscallCode,
        },
    },
    instances::chiptype::riscv_chiptype::RiscvChipType,
    machine::{chip::ChipBehavior, report::EmulationReport},
    mle::machine::{
        apex::MleApexVerifier,
        combine::CombineMachine,
        compress::CompressMachine,
        convert::{ConvertMachine, ProofWithVk},
        deferred::{chain_digest, DeferredMachine},
        exe::RiscvVmVk,
        global_logup_nodes::GlobalLogUpNodeMachine,
        recursion::extract_recursion_vk_layout,
        riscv::{self, RiscvMachine, RiscvProof},
        vk_bundle::encode_vk_bundle_v3,
        vk_map::{vk_identity, MleVkMap, VkMapError},
    },
    primitives::consts::MAX_LOG_NUMBER_OF_CHUNKS,
    proverchain::riscv::{check_pipeline_ahead, max_pipeline_workers},
};
#[cfg(feature = "aot")]
use {
    crate::AotLibrary,
    pico_aot_runtime::AotProgram,
    sha2::{Digest, Sha256},
};

use crate::{
    artifact::{LoadedPayload, ProofArtifact},
    binding,
    cost::{CostEstimate, RowTally},
    error::{ClaimMismatch, ProveError, SubProofRefusal},
    phase::Phase,
    proof::{digest_words, Payload, Proof},
    pure::{elf_sha256, PureOptions},
    stdin::Stdin,
    types::{Kb, Sc, VerifyingKey},
    ExecuteEngine, PureExecution, PureLibrary, PureProgram,
};

/// The one stacked height whitelist mode proves at. Its shapes pad `Cpu`, `MemoryReadWrite` and
/// `Global` to `2^23`, which a lower stack cannot pack, and its recursion tiers are sized for a
/// RISC-V proof at 23 (`vm/src/mle/machine/shape.rs`).
pub(crate) const WHITELIST_LOG_STACKED_HEIGHT: usize = riscv::DEFAULT_LOG_STACKED_HEIGHT;

/// One chunk per emulation batch, matching the VM's own pin — a larger batch drops a batch's own
/// precompile events at the sequencer (`vm/src/emulator/opts.rs`).
const CHUNK_BATCH_SIZE: u32 = 1;

/// Chunks proved at once when [`ProverBuilder::concurrency`] is not called. Stated rather than
/// left to `PROVE_CONCURRENCY`, which the VM would otherwise consult; the value is the VM's own
/// default: up to 4, fewer on a host of less than 20 GiB, 1 in a `cuda` build.
fn default_concurrency() -> NonZeroUsize {
    NonZeroUsize::new(riscv::default_prove_concurrency()).expect("at least one chunk at a time")
}

/// Most replay workers a build runs without being told how many. Each holds the snapshot memory of
/// the batch it replays, so the default stops here rather than following the core count up on a
/// large machine; [`ProverBuilder::emulation_workers`] raises it.
pub(crate) const DEFAULT_MAX_EMULATION_WORKERS: usize = 16;

/// Recursion keys a machine keeps between proves at natural heights. A layout there follows each
/// chunk's per-AIR heights, so new inputs bring new keys and an unbounded cache grows with every
/// distinct input a long-lived prover serves. Convert keys past the bound go least recently used
/// first; combine, compress, embed and deferred-node keys past it are dropped all at once.
///
/// In whitelist mode convert keys take [`MAX_RETAINED_WHITELIST_CONVERT_KEYS`], combine node keys
/// are kept (they are among the [`CombineMachine::standard_node_count`] standard nodes, each
/// keygened the first time a tree needs it, about 0.27 GiB of host memory per node key), the
/// global LogUp's node keys are kept too (at most a group node per group size and an image node
/// per image tier, in either mode), and
/// compress, embed and the deferred nodes keep this bound (in whitelist mode compress has one
/// key, the whitelist's compress leaf, and the deferred nodes one, the whitelist's deferred leaf).
const MAX_RETAINED_KEYS: usize = 16;

/// Convert keys a whitelist-mode prover keeps between proves, least recently used dropped first.
/// Whitelist layouts repeat across inputs (the GPU pipeline's 80 p99 reth blocks share 184, 32 per
/// block on average and up to 40), and a convert key with its program holds about 0.35 GiB of host
/// memory (0.75 GiB for the catch-all row), so the bound holds about 11 GiB.
const MAX_RETAINED_WHITELIST_CONVERT_KEYS: usize = 32;

/// The largest chunk whose clock, four ticks per instruction, fits the AIRs' chunk-clock limbs.
/// The emulator asserts it rather than reporting it. The tallest stack the backend admits is no
/// wider, so `resolved_chunk_size`'s chunk-width check refuses every chunk past it.
const MAX_CHUNK_SIZE: u32 = 1 << (ChunkSplitConfig::MAX_CHUNK_CLK_BITS - 2);
const _: () = assert!(1u64 << MAX_RISCV_LOG_STACKED_HEIGHT <= MAX_CHUNK_SIZE as u64);

/// Which program a proof attests to, at the operating point it was proved at.
///
/// The VM-layer exe identity — program-table commitment, entry pc, initial memory summary — folded
/// into one digest. It moves with the operating point, because the program-table commitment does;
/// that is why a stored proof records the operating point beside it.
///
/// It depends on [`ProverBuilder::verify_keys`] too: whitelist mode pads the program table to a
/// fixed height before committing to it, so one ELF has one id per mode. The whitelist-mode id is
/// the one an on-chain verifier pins, as [`Self::vkey_hash`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProgramId([u32; 8]);

impl ProgramId {
    pub fn as_words(&self) -> [u32; 8] {
        self.0
    }

    /// The id as the wrap circuit's `vkey_hash` public input: the eight words packed base `2^31`,
    /// first word most significant, into one BN254 element, as 32 big-endian bytes.
    ///
    /// Eight KoalaBear words fill 248 bits, below the BN254 modulus, so the packing never reduces.
    pub fn vkey_hash(&self) -> [u8; 32] {
        let mut limbs = [0u64; 4];
        for word in self.0 {
            let mut carry = u128::from(word);
            for limb in &mut limbs {
                let wide = (u128::from(*limb) << 31) + carry;
                *limb = wide as u64;
                carry = wide >> 64;
            }
        }
        let mut out = [0u8; 32];
        for (chunk, limb) in out
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(limbs.iter().rev())
        {
            chunk.copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn from_words(words: [u32; 8]) -> Self {
        Self(words)
    }

    /// An id read from a file. [`Self::vkey_hash`] is injective only on canonical KoalaBear words,
    /// so a word at or above the modulus could print as the same hex as a different id.
    pub(crate) fn from_stored_words(words: [u32; 8]) -> Result<Self, ProveError> {
        if words.iter().any(|&word| word >= Kb::ORDER_U32) {
            return Err(ProveError::Format(format!(
                "the stored program id {words:?} is not eight canonical KoalaBear words"
            )));
        }
        Ok(Self(words))
    }
}

/// The on-chain spelling, `0x` and [`ProgramId::vkey_hash`] in hex, so a printed id and the one an
/// error names compare as they are.
impl std::fmt::Display for ProgramId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("0x")?;
        for byte in self.vkey_hash() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for ProgramId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ProgramId({self})")
    }
}

/// What one emulation produced. **Not proof-authenticated**: nothing here has been proved, so
/// `committed_bytes` is what the emulator says the guest wrote, not what a proof attests to. The
/// authenticated form is [`Proof::committed`], and the two types are deliberately different.
#[derive(Debug)]
pub struct Execution {
    /// The bytes the guest committed, in commit order.
    pub committed_bytes: Vec<u8>,
    /// The emulator's final global clock.
    pub cycles: u64,
    /// How many chunks the run took. Not the record count: the deferred split emits records after
    /// the guest halts.
    pub chunks: u32,
    /// One per emulation batch, in order. Cycle tracking and cost estimation are emulator options
    /// this builder does not expose, so their fields are `None` here; what remains is the per-batch
    /// shape of the run.
    pub reports: Vec<EmulationReport>,
    /// How many times the guest called each precompile, by the exact code it called. The
    /// emulator's own syscall counts coalesce some codes into one — `BLS12381_FP_SUB` and
    /// `BLS12381_FP_MUL` into `BLS12381_FP_ADD`, through `SyscallCode::count_map` — and these do
    /// not. A precompile the run never called has no entry.
    pub precompile_calls: BTreeMap<SyscallCode, u64>,
    /// Loads and stores whose address is not a multiple of their width (Zicclsm), outside
    /// unconstrained blocks: the count the standard RISC-V target asks every proof to report.
    pub misaligned_accesses: u64,
}

/// Refuse a run bound for the GPU pipeline in a process whose pipeline no longer proves
/// ([`ProveError::GpuPoisoned`]), before the host does any work for it.
#[cfg(feature = "cuda")]
fn refuse_poisoned() -> Result<(), ProveError> {
    if distributed_vm::mle::embed::poisoned() {
        return Err(ProveError::GpuPoisoned);
    }
    Ok(())
}

/// A run of the GPU pipeline: its verified root, or the compress proof over it, and what its
/// emulation reports.
#[cfg(feature = "cuda")]
struct GpuRun {
    proof: Box<ProofWithVk>,
    committed: Vec<u8>,
    chunks: usize,
    misaligned_accesses: u64,
}

/// One emulation: the records proving needs, and what [`Execution`] reports about them.
pub(crate) struct Emulation {
    pub(crate) records: Vec<EmulationRecord>,
    pub(crate) execution: Execution,
}

/// Where a whitelist-mode prover's whitelist comes from.
enum VkMapSource {
    Path(PathBuf),
    Shipped,
}

/// Which emulator makes a run's records. Either way `execute`, and a `cuda` build's GPU prove,
/// run the snapshot pipeline with `workers` interpreters replaying its snapshot thread.
#[derive(Clone, Copy, Debug)]
enum EmulationPath {
    /// One interpreter, on the calling thread: [`ProverBuilder::serial_emulation`].
    Serial,
    /// The snapshot pipeline: a snapshot thread runs ahead, on the registered AOT program or an
    /// interpreter as `snapshot_main` says, and `workers` replay its snapshots into the records,
    /// on interpreters or on the AOT program as `replay_workers` says.
    Pipeline {
        workers: NonZeroUsize,
        snapshot_main: SnapshotMainMode,
        replay_workers: ReplayWorkers,
    },
}

/// Options for a [`Prover`].
///
/// Every knob here outranks the environment. What the options do **not** cover is stated in the
/// crate documentation, variable by variable.
#[cfg_attr(
    not(feature = "aot"),
    doc = "\n\nEmulating with AOT-compiled code needs the crate's `aot` feature; without it there is \
           no `aot` method:\n\n```compile_fail,E0599\nlet _ = \
           pico_prover::Prover::builder(&[]).aot(todo!());\n```"
)]
pub struct ProverBuilder {
    elf: Vec<u8>,
    log_stacked_height: usize,
    chunk_size: Option<u32>,
    concurrency: NonZeroUsize,
    verify_keys: bool,
    vk_map: Option<VkMapSource>,
    trusted_vk_root: Option<[u32; 8]>,
    #[cfg(feature = "aot")]
    aot: Option<AotCode>,
    #[cfg(feature = "aot")]
    replay_workers: ReplayWorkers,
    emulation_workers: Option<NonZeroUsize>,
    serial_emulation: bool,
    #[cfg(feature = "cuda")]
    gpu_event_pool_size: Option<NonZeroUsize>,
    #[cfg(feature = "cuda")]
    interpreted_aot_runtime: bool,
    pure: PureOptions,
    /// The decoded ELF and its SHA-256, for [`Self::execute`]: a host keeps one builder and
    /// executes many inputs, and a large ELF takes a noticeable share of each run to decode and
    /// hash.
    pure_program: OnceLock<(Arc<Program>, [u8; 32])>,
}

/// The AOT code a builder emulates with: linked into the binary, or loaded at run time.
#[cfg(feature = "aot")]
#[derive(Clone, Copy, Debug)]
enum AotCode {
    Linked(&'static AotProgram),
    Loaded(&'static AotLibrary),
}

#[cfg(feature = "aot")]
impl AotCode {
    fn program(self) -> &'static AotProgram {
        match self {
            Self::Linked(program) => program,
            Self::Loaded(library) => library.program(),
        }
    }
}

/// How the AOT program a prover emulates with is registered: for good, when the prover was built,
/// or for each run, so another guest's program can take the process's AOT slot between runs.
#[derive(Clone, Copy, Debug)]
enum AotRegistration {
    /// Nothing, or a program registered for the life of the process.
    Fixed,
    /// Activated for each run: a loaded library's program, or `None` for the interpreted runtime.
    #[cfg(any(feature = "aot", feature = "cuda"))]
    PerRun(Option<&'static pico_aot_runtime::AotProgram>),
}

impl AotRegistration {
    /// What keeps the program in place for one run: a lease, for a program activated per run.
    fn lease(self) -> Result<Option<pico_aot_runtime::AotLease>, ProveError> {
        match self {
            Self::Fixed => Ok(None),
            #[cfg(any(feature = "aot", feature = "cuda"))]
            Self::PerRun(program) => program
                .map_or_else(
                    pico_aot_runtime::activate_interpreted,
                    pico_aot_runtime::activate,
                )
                .map(Some)
                .map_err(ProveError::AotRegistration),
        }
    }

    /// Whether the process can take the program, checked when the prover is set up rather than at
    /// its first run. Another guest's run in flight ([`AotError::Busy`]) is no refusal: it ends,
    /// and each run takes its own lease.
    ///
    /// [`AotError::Busy`]: pico_aot_runtime::AotError::Busy
    #[cfg(any(feature = "aot", feature = "cuda"))]
    fn check(self) -> Result<(), ProveError> {
        match self.lease() {
            Err(ProveError::AotRegistration(pico_aot_runtime::AotError::Busy { .. })) => Ok(()),
            result => result.map(drop),
        }
    }
}

impl ProverBuilder {
    pub(crate) fn new(elf: &[u8]) -> Self {
        Self {
            elf: elf.to_vec(),
            log_stacked_height: riscv::DEFAULT_LOG_STACKED_HEIGHT,
            chunk_size: None,
            concurrency: default_concurrency(),
            verify_keys: false,
            vk_map: None,
            trusted_vk_root: None,
            #[cfg(feature = "aot")]
            aot: None,
            #[cfg(feature = "aot")]
            replay_workers: ReplayWorkers::Interpreter,
            emulation_workers: None,
            serial_emulation: false,
            #[cfg(feature = "cuda")]
            gpu_event_pool_size: None,
            #[cfg(feature = "cuda")]
            interpreted_aot_runtime: true,
            pure: PureOptions::default(),
            pure_program: OnceLock::new(),
        }
    }

    /// Log2 of the stacked trace height the chain proves at. Defaults to 23.
    pub fn log_stacked_height(mut self, n: usize) -> Self {
        self.log_stacked_height = n;
        self
    }

    /// Instructions per emulation chunk. Defaults to `1 << log_stacked_height`.
    ///
    /// The snapshot pipeline gives every chunk a memory from its pool, gigabytes of address space,
    /// and resets it before it is used again, so a chunk far below the default makes a long run
    /// slow there; [`Self::serial_emulation`] keeps one memory for the whole run.
    ///
    /// Fixed for the life of the [`Prover`], not per `prove`: in a `cuda` build the pinned host
    /// buffers are sized from this once per process, so two provers in one process would otherwise
    /// silently share whichever resolved first.
    pub fn chunk_size(mut self, n: u32) -> Self {
        self.chunk_size = Some(n);
        self
    }

    /// How many proofs are in flight at once: RISC-V chunks, and on the host the recursion
    /// proofs after them, the convert leaves and the nodes of each layer of the tree. Defaults
    /// to a count taken from the host's memory, 4 at most (below), in both modes; to 1 in a
    /// `cuda` build, where a card proves one chunk at a time and the recursion proofs are not
    /// bounded.
    ///
    /// Always passed through as an argument, so `PROVE_CONCURRENCY` never decides it. The bound
    /// caps the peak memory of each phase: one full proving working set per in-flight proof.
    /// Key generation is outside it: the convert programs of a run, one per distinct chunk
    /// shape, are keygen'd together before the leaves are proved.
    ///
    /// Peak resident memory proving reth block 18884864 (9 RISC-V chunks plus 6 precompile
    /// chunks) to [`Phase::Combine`] in whitelist mode at the default stacked height, with the
    /// peak in the RISC-V phase each time: 124 GiB at 1, 150 GiB at 2 and 261 GiB at 4. 4 is the
    /// largest of 1, 2 and 4 whose peak stays within 75% of a 920 GiB machine; a smaller machine
    /// needs a lower setting. Left unset, the builder takes 4 only where the host's memory (or
    /// its container's limit) is 20 GiB or more, and fewer below that, down to 1: a floor for
    /// small guests, not a measure of this one. With every chunk forced onto the catch-all
    /// shape, proving one at a time peaks at about 413 GiB (measured to [`Phase::Riscv`]), so a
    /// block whose chunks fall to the catch-all should be proved at concurrency 1 even there.
    /// Every figure of reth here was taken with the 3.0 CPU prover and has not been measured
    /// since.
    ///
    /// A run that a `cuda` build proves on its GPU pipeline, a whitelist-mode run to
    /// [`Phase::Combine`] or past it, does not read this setting.
    pub fn concurrency(mut self, n: NonZeroUsize) -> Self {
        self.concurrency = n;
        self
    }

    /// Prove against a finite whitelist of recursion verifying keys: shapes are padded to a fixed
    /// set, and every key a run uses must be a member. Off by default.
    ///
    /// On, it requires both [`Self::vk_map`] and [`Self::trusted_vk_root`]: the artifact can only
    /// prove itself self-consistent, and a root pinned out of band is what makes it authentic. It
    /// also requires the default stacked height, the one its shape tables are sized for.
    pub fn verify_keys(mut self, on: bool) -> Self {
        self.verify_keys = on;
        self
    }

    /// Whether the prover [`Self::build`] makes runs in whitelist mode, known before its keygen.
    pub fn whitelist_mode(&self) -> bool {
        self.verify_keys
    }

    /// The whitelist artifact as `mle_build_vk_map` writes it: the `.bin` form, which is what the
    /// repo ships (`vm/src/mle/shape_vk_bins/`), or its `.json` twin. Read by extension.
    pub fn vk_map(mut self, path: impl Into<PathBuf>) -> Self {
        self.vk_map = Some(VkMapSource::Path(path.into()));
        self
    }

    /// Whitelist mode under the whitelist compiled into this build, pinned to the root shipped
    /// beside it; no file is read at runtime. A [`Self::trusted_vk_root`], when set, must match.
    pub fn shipped_whitelist(mut self) -> Self {
        self.verify_keys = true;
        self.vk_map = Some(VkMapSource::Shipped);
        self
    }

    /// The whitelist root this caller trusts, obtained from somewhere other than the artifact — the
    /// release notes, a configuration file, a contract. The artifact is rejected unless it rebuilds
    /// exactly this.
    ///
    /// Root and entries both live in the artifact, so an attacker who replaces the two together
    /// passes every check the file can make about itself. This is the check it cannot forge.
    pub fn trusted_vk_root(mut self, root: [u32; 8]) -> Self {
        self.trusted_vk_root = Some(root);
        self
    }

    /// Emulate with `program`, the guest's AOT-compiled code — what `cargo pico aot` generates as
    /// `pico_aot_dispatch::AOT` — running ahead of the interpreters that make the records.
    ///
    /// [`Self::build`] refuses the bootstrap stub ([`ProveError::AotNotGenerated`]), code
    /// generated from another ELF ([`ProveError::AotElfMismatch`]), and a program the process
    /// cannot register ([`ProveError::AotRegistration`]). [`Self::execute_chunked`] checks the same.
    ///
    /// **One linked AOT program per process.** The registry is process-wide and keeps the first
    /// program a `build` or an `execute` registers, so a builder given a different one is refused
    /// for as long as the process lives. A server proving several guests loads each one's library
    /// at run time instead ([`Self::aot_library`]).
    ///
    /// **Prover-side only.** The AOT code produces the witness and nothing else: the circuits, the
    /// verifier and the [`ProgramId`] are the interpreter's, so a proof made with it verifies
    /// wherever one made without it does. An AOT fault fails the prove, or yields output bytes the
    /// output binding refuses.
    #[cfg(feature = "aot")]
    pub fn aot(mut self, program: &'static AotProgram) -> Self {
        self.aot = Some(AotCode::Linked(program));
        self
    }

    /// [`Self::aot`] with the program of a library loaded at run time ([`AotLibrary::load`], built
    /// by `build_aot_library`), for a host that receives the ELF only then.
    ///
    /// Checked as [`Self::aot`] is. Unlike a linked program, it is registered for each run rather
    /// than for the life of the process: the prover takes the process's AOT slot while a prove or
    /// an emulation runs, so a process can prove one guest's library after another's. Runs of two
    /// guests at the same time are refused ([`ProveError::AotRegistration`]), as is a library after
    /// a linked program. [`Self::aot_workers`] replays on its recording entry point.
    #[cfg(feature = "aot")]
    pub fn aot_library(mut self, library: &'static AotLibrary) -> Self {
        self.aot = Some(AotCode::Loaded(library));
        self
    }

    /// Replay the snapshot pipeline's chunks on [`Self::aot`]'s program too, rather than on
    /// interpreters: its recording blocks write the records the interpreter would. Needs `aot` with
    /// a program that has a recording entry point, which `cargo pico aot` always generates;
    /// [`Self::build`] and [`Self::execute_chunked`] refuse it otherwise.
    #[cfg(feature = "aot")]
    pub fn aot_workers(mut self) -> Self {
        self.replay_workers = ReplayWorkers::Aot;
        self
    }

    /// Replay workers the snapshot pipeline runs beside its snapshot thread, with or without
    /// `aot`. [`Self::serial_emulation`] has none, and is refused with this.
    ///
    /// Defaults to this machine's core count, at most 16; a `cuda` build's GPU prove defaults to
    /// [`default_pipeline_workers`](pico_vm::proverchain::riscv::default_pipeline_workers)
    /// instead, beside the cards' preparers and provers. [`Self::build`] accepts no more than the
    /// core count: the pipeline runs one replay worker per core at most.
    ///
    /// With `aot`, or in a `cuda` build on the interpreted AOT runtime, a worker holds an emulator
    /// memory from a pool of `MEMORY_POOL_SIZE` while it replays. Unset, the pool is 16 (4 in a
    /// `cuda` build on a low-memory host, see `PICO_HOST_MEM`), raised
    /// where that is fewer to one per worker plus the batch being cut, so every worker replays at
    /// once; a smaller size caps how many do, and [`Self::build`] refuses only a pool that cannot
    /// hold the batch being cut.
    pub fn emulation_workers(mut self, n: NonZeroUsize) -> Self {
        self.emulation_workers = Some(n);
        self
    }

    /// Records the GPU prove holds at once, each in a pinned host history slot of one chunk; they
    /// bound how far emulation runs ahead of the cards. All are pinned on the first GPU prove and
    /// stay pinned at that count, so a later prove asking for another count is refused. Defaults
    /// to [`distributed_vm::mle::embed::default_event_pool_size`], sized to the host's memory;
    /// `MLE_HISTORY_SLOTS` does not apply here. A size that cannot hold one chunk's replay
    /// segments is refused when proving starts, without poisoning the process.
    #[cfg(feature = "cuda")]
    pub fn gpu_event_pool_size(mut self, n: NonZeroUsize) -> Self {
        self.gpu_event_pool_size = Some(n);
        self
    }

    /// Whether, without [`Self::aot`], the snapshot thread is the AOT runtime interpreting every
    /// block (no compiled code, any ELF) rather than the VM's interpreter. Defaults to `true`:
    /// the runtime's interpreter and precompile backends emulate a reth block in about half the
    /// time. It changes how records are made, not what is proved. [`Self::serial_emulation`]
    /// overrides it.
    ///
    /// The runtime takes the process's AOT slot for each run, as a loaded library's program does
    /// (`aot_library`), so either may follow the other between runs. An [`Self::aot`] program
    /// takes the slot for the life of the process instead: after a default builder's `build`,
    /// `execute` or `estimate_cost`, a builder with [`Self::aot`] is refused
    /// ([`ProveError::AotRegistration`]), and after one with [`Self::aot`], a default builder is
    /// refused the same way; `interpreted_aot_runtime(false)` registers nothing and works after
    /// either.
    #[cfg(feature = "cuda")]
    pub fn interpreted_aot_runtime(mut self, on: bool) -> Self {
        self.interpreted_aot_runtime = on;
        self
    }

    /// Emulate on one interpreter, on the calling thread, instead of through the snapshot
    /// pipeline. For a machine the pipeline's workers do not fit, and for comparing the two paths,
    /// whose records are equal.
    ///
    /// Refused by [`Self::build`] and [`Self::execute_chunked`] together with [`Self::emulation_workers`]
    /// or `aot`, which both need the pipeline.
    pub fn serial_emulation(mut self) -> Self {
        self.serial_emulation = true;
        self
    }

    /// Run [`Self::execute`] on `program`, the guest's pure-mode AOT code linked into this build:
    /// the generated dispatch crate's `PURE`.
    pub fn pure_aot(mut self, program: &'static PureProgram) -> Self {
        self.pure.set_static(program);
        self
    }

    /// Run [`Self::execute`] on the guest's pure-mode AOT code from a dynamic library, as
    /// [`PureLibrary::load`] loads one. Several builders, for several guests, may hold libraries
    /// at once.
    pub fn pure_aot_library(mut self, library: Arc<PureLibrary>) -> Self {
        self.pure.set_library(library);
        self
    }

    /// Have [`Self::execute`] refuse to run without pure-mode AOT code
    /// ([`ProveError::PureAotRequired`]) rather than fall back to the stepping interpreter, so that
    /// a measurement cannot silently take the slow path.
    pub fn require_pure_aot(mut self, on: bool) -> Self {
        self.pure.require_aot(on);
        self
    }

    /// Record why the guest has no pure-mode AOT code, say a library that would not build; logs it
    /// as a warning now, and [`Self::execute_fallback_reason`] reports it.
    pub fn pure_aot_unavailable(mut self, reason: impl Into<String>) -> Self {
        self.pure.unavailable(reason.into());
        self
    }

    /// Turn pure-mode AOT code off on purpose: [`Self::execute`] runs the stepping interpreter
    /// without the warning a missing program logs. For a caller with an opt-out switch. It drops a
    /// program set before it; one set after it turns pure mode back on.
    pub fn disable_pure_aot(mut self) -> Self {
        self.pure.disable();
        self
    }

    /// What [`Self::execute`] runs on.
    pub fn execute_engine(&self) -> ExecuteEngine {
        self.pure.engine()
    }

    /// Why [`Self::execute`] runs the interpreter, if it does and a reason was recorded.
    pub fn execute_fallback_reason(&self) -> Option<&str> {
        self.pure.fallback_reason()
    }

    /// Run the guest to its halt, and report what it committed and how many instructions it ran:
    /// none of what proving needs, so no chunks, records or keygen. On the guest's pure-mode AOT
    /// code when it has some ([`Self::pure_aot`], [`Self::pure_aot_library`]), else on the stepping
    /// interpreter, with a warning. [`Self::execute_chunked`] emulates as proving does.
    ///
    /// A run past the cycle limit [`Self::execute_chunked`] applies fails the same way.
    ///
    /// A run that passes is not necessarily provable. Pure execution keeps plain memory, so it
    /// cannot tell a dword the guest wrote as zero from one it never wrote: a `HINT_READ` into the
    /// former passes here and fails [`Self::execute_chunked`] with `InvalidHintRead`. Only a guest
    /// bug reads a hint into memory it already wrote.
    pub fn execute(&self, stdin: Stdin) -> Result<PureExecution, ProveError> {
        check_stdin(&stdin)?;
        let max_cycles = emulator_opts(self.checked_chunk_size()?).max_cycles;
        let (program, sha) = match self.pure_program.get() {
            Some(cached) => cached.clone(),
            None => {
                let parsed = (compile(&self.elf)?, elf_sha256(&self.elf));
                self.pure_program.get_or_init(|| parsed).clone()
            }
        };
        self.pure.execute(program, sha, stdin, max_cycles)
    }

    /// Emulate without proving: no keygen, no whitelist. Chunks exactly as the built prover would.
    ///
    /// On the snapshot pipeline, each record is dropped as soon as its counts are read.
    ///
    /// The whitelist's artifact options go unchecked: they bind proving only. `verify_keys` is
    /// read, since a whitelist prover closes its chunks while a row of the core ladder holds them
    /// (`EmulatorOpts::ladder_fit`).
    pub fn execute_chunked(&self, stdin: Stdin) -> Result<Execution, ProveError> {
        let (program, opts, path, registration) = self.emulation_setup()?;
        let _lease = registration.lease()?;
        execute_program(program, opts, path, stdin)
    }

    /// Emulate without proving, and report what proving the run would fill per RISC-V AIR. No
    /// keygen and no trace generation: see [`CostEstimate`] for what the rows count.
    pub fn estimate_cost(&self, stdin: Stdin) -> Result<CostEstimate, ProveError> {
        self.emulate(stdin).map(CostEstimate::from_emulation)
    }

    /// [`Self::execute_chunked`] and [`Self::estimate_cost`] from one emulation, with the same
    /// results as the two calls. On the snapshot pipeline, the default, each record is counted as
    /// the run hands it on and then dropped. Counting is slower than replay and the replayed records
    /// queue behind it unbounded, so the peak can still approach `estimate_cost`'s. The serial path
    /// keeps the run's records as `estimate_cost` does, and counts them once the run is over.
    pub fn execute_with_cost(&self, stdin: Stdin) -> Result<(Execution, CostEstimate), ProveError> {
        let (program, opts, path, registration) = self.emulation_setup()?;
        let _lease = registration.lease()?;
        execute_program_with_cost(program, opts, path, stdin)
    }

    /// The emulation behind [`Self::execute_chunked`] and [`Self::estimate_cost`], with the options
    /// [`Self::build`] would give the prover.
    fn emulate(&self, stdin: Stdin) -> Result<Emulation, ProveError> {
        let (program, opts, path, registration) = self.emulation_setup()?;
        let _lease = registration.lease()?;
        emulate_program(program, opts, path, stdin)
    }

    /// What an emulation of [`Self::execute_chunked`] or [`Self::emulate`] runs with.
    fn emulation_setup(
        &self,
    ) -> Result<(Arc<Program>, EmulatorOpts, EmulationPath, AotRegistration), ProveError> {
        #[cfg(feature = "cuda")]
        check_host_mem_setting()?;
        let chunk_size = self.resolved_chunk_size()?;
        let opts = emulator_opts(chunk_size).with_ladder_fit(self.verify_keys);
        let path = self.resolved_emulation(chunk_size)?;
        let program = compile(&self.elf)?;
        let registration = self.register_aot()?;
        // The tier latches on first read, so a whitelist builder that emulates before `build`
        // must pick the cards' tier here, not lock in the default.
        #[cfg(feature = "cuda")]
        if self.verify_keys {
            latch_gpu_memory_tier()?;
        }
        Ok((program, opts, path, registration))
    }

    /// Keygen the RISC-V air set and check the options against each other.
    pub fn build(self) -> Result<Prover, ProveError> {
        #[cfg(feature = "cuda")]
        check_host_mem_setting()?;
        let chunk_size = self.resolved_chunk_size()?;
        let emulation = self.resolved_emulation(chunk_size)?;

        let vk_map = if self.verify_keys {
            if self.log_stacked_height != WHITELIST_LOG_STACKED_HEIGHT {
                return Err(ProveError::InconsistentOptions(format!(
                    "verify_keys(true) proves at log_stacked_height \
                     {WHITELIST_LOG_STACKED_HEIGHT} only, the height its shape tables are sized \
                     for; got {}",
                    self.log_stacked_height
                )));
            }
            let source = self.vk_map.as_ref().ok_or_else(|| {
                ProveError::InconsistentOptions(
                    "verify_keys(true) needs vk_map(path) or shipped_whitelist(): the whitelist \
                     is an artifact, and a whitelist built from this run's own keys would only \
                     be as trustworthy as this run"
                        .into(),
                )
            })?;
            let (map, pinned) = match source {
                VkMapSource::Path(path) => {
                    let pinned = self.trusted_vk_root.ok_or_else(|| {
                        ProveError::InconsistentOptions(
                            "verify_keys(true) needs trusted_vk_root(root): the artifact carries \
                             its own root, so loading it proves consistency, never authenticity"
                                .into(),
                        )
                    })?;
                    (load_vk_map(path)?, pinned)
                }
                // Checked against the shipped root on load; a caller's root pins it further.
                VkMapSource::Shipped => {
                    let map = MleVkMap::shipped()?;
                    let pinned = self
                        .trusted_vk_root
                        .unwrap_or_else(|| digest_words(&map.root()));
                    (map, pinned)
                }
            };
            let loaded = digest_words(&map.root());
            if loaded != pinned {
                return Err(ProveError::VkRootMismatch { loaded, pinned });
            }
            Some(Arc::new(map))
        } else {
            if self.vk_map.is_some() || self.trusted_vk_root.is_some() {
                return Err(ProveError::InconsistentOptions(
                    "a whitelist was supplied with verify_keys(false); nothing would read it"
                        .into(),
                ));
            }
            None
        };

        // A whitelist prover proves Combine on the GPU: latch the cards' memory tier before any
        // emulation of this prover reads the default.
        #[cfg(feature = "cuda")]
        if vk_map.is_some() {
            latch_gpu_memory_tier()?;
        }

        let program = compile(&self.elf)?;

        // The riscv machine below keygens on the GPU in a `cuda` build, which needs the pool, and
        // on card 0, where the GPU pipeline adopts it.
        #[cfg(feature = "cuda")]
        {
            pico_vm::mle::machine::riscv::init_mle_gpu_pool(0);
            pico_vm::mle::cuda_mle::runtime::context::set_device(0)
                .map_err(|e| ProveError::Gpu(format!("cannot bind card 0: {e:?}")))?;
        }

        // Built once and handed on: the fit check and keygen need the same air set, and in
        // whitelist mode building it pads the program table to its bucket.
        let airs = riscv::mle_riscv_air_refs(program.clone(), self.verify_keys);
        check_preprocessed_fit(&airs, self.log_stacked_height)?;

        let machine = RiscvMachine::from_airs(airs, self.log_stacked_height, self.verify_keys)?
            .try_with_program(&program)
            .map_err(|err| {
                ProveError::InconsistentOptions(format!(
                    "{err}, at log_stacked_height {}",
                    self.log_stacked_height
                ))
            })?
            .with_concurrency(self.concurrency);
        // The machine committed the program's memory image when it was given the program; the
        // identity is assembled from that commitment rather than committing the image again.
        let program_identity = machine
            .program_identity()
            .expect("the machine was given its program");
        let riscv_vm_vk = RiscvVmVk::from_identity(machine.vk(), &program_identity);
        let program_id = ProgramId(digest_words(&riscv_vm_vk.digest()));
        let expected_vk_pre_hash = machine.vk().pre_hash;
        // Every id keygen marked, so the recomputed pre-hash and the commitments pinned beside it
        // cover the same split. An id with no preprocessed table has no commitment to pin.
        let expected_app_commits = riscv::RISCV_APP_PREP_AIR_IDS
            .iter()
            .filter_map(|&id| {
                machine.vk().inner.per_air[id]
                    .preprocessed_data
                    .as_ref()
                    .map(|prep| (id, prep.commit))
            })
            .collect();

        let combine = combine_machine(riscv_vm_vk.clone(), self.verify_keys, self.concurrency);

        // One verifier for every later `verify_artifact`, rather than one engine per proof checked.
        let apex = vk_map.as_ref().map(|map| {
            MleApexVerifier::new(
                recursion_params_with_128_bits_security(),
                compress_params_with_128_bits_security(),
                Arc::clone(map),
                riscv_vm_vk.clone(),
                map.root(),
            )
        });

        #[cfg(any(feature = "cuda", test))]
        let claim_site = binding::has_claim_site(&program);

        // Last, because it is the one step with an effect that outlives this builder.
        let aot_registration = self.register_aot()?;

        Ok(Prover {
            aot_registration,
            pure: self.pure.clone(),
            elf_sha256: elf_sha256(&self.elf),
            program,
            opts: emulator_opts(chunk_size).with_ladder_fit(self.verify_keys),
            emulation,
            log_stacked_height: self.log_stacked_height,
            concurrency: self.concurrency,
            verify_keys: self.verify_keys,
            vk_map,
            riscv: Arc::new(machine),
            riscv_vm_vk,
            program_id,
            expected_vk_pre_hash,
            expected_app_commits,
            program_identity,
            convert: None,
            global_logup_nodes: None,
            deferred: None,
            combine,
            apex,
            compress: None,
            #[cfg(test)]
            earlier: None,
            #[cfg(test)]
            runs_proved: 0,
            #[cfg(all(test, feature = "cuda"))]
            pipeline_runs: 0,
            #[cfg(any(feature = "cuda", test))]
            claim_site,
            #[cfg(any(feature = "cuda", test))]
            most_cycles_to_name: MOST_CYCLES_TO_NAME,
            #[cfg(feature = "cuda")]
            gpu_compress: None,
            #[cfg(feature = "multi-field-transcript")]
            embed: None,
            #[cfg(feature = "cuda")]
            elf: Arc::from(self.elf.as_slice()),
            #[cfg(feature = "cuda")]
            gpu_event_pool_size: self
                .gpu_event_pool_size
                .unwrap_or_else(distributed_vm::mle::embed::default_event_pool_size),
            // Beside the GPU's preparers and provers, not the AOT path's one per core.
            #[cfg(feature = "cuda")]
            gpu_emulation_workers: self
                .emulation_workers
                .unwrap_or_else(default_pipeline_workers),
        })
    }

    /// The chunk size these options resolve to, checked against the stacked height and the chunk
    /// clock, with the chunk-split variables that would void the height check refused. Shared by
    /// [`Self::build`] and [`Self::execute_chunked`], so the two cannot chunk differently.
    pub(crate) fn resolved_chunk_size(&self) -> Result<u32, ProveError> {
        let chunk_size = self.checked_chunk_size()?;

        // The height check holds only with the memory-event limit on at scale 1. Without it,
        // whether a chunk's memory events outgrow the stacked height depends on the guest's data,
        // so it cannot be checked here and would fail mid-proof. Read through the VM's own readers,
        // which resolve each variable once per process, so what is refused is what the emulator
        // uses.
        if event_limits_off() {
            return Err(ProveError::InconsistentOptions(format!(
                "CHUNK_EVENT_LIMITS_OFF=1 removes the memory-event limit on a chunk, so its memory \
                 events can outgrow 2^{} and fail proving; unset it",
                self.log_stacked_height
            )));
        }
        let scale = event_limit_scale();
        if scale > 1.0 {
            return Err(ProveError::InconsistentOptions(format!(
                "CHUNK_EVENT_LIMIT_SCALE={scale} raises the memory-event limit on a chunk, so its \
                 memory events can outgrow 2^{} and fail proving; unset it",
                self.log_stacked_height
            )));
        }
        Ok(chunk_size)
    }

    /// The chunk size checked against the stacked height and the chunk clock, without the
    /// chunk-split variables: pure [`Self::execute`] chunks nothing and only takes its cycle limit
    /// from it.
    fn checked_chunk_size(&self) -> Result<u32, ProveError> {
        try_riscv_params_with_128_bits_security(self.log_stacked_height).map_err(|err| {
            ProveError::InconsistentOptions(format!(
                "log_stacked_height {} is not a height the backend can prove (maximum \
                 {MAX_RISCV_LOG_STACKED_HEIGHT}): {err}",
                self.log_stacked_height
            ))
        })?;
        let chunk_size = self.chunk_size.unwrap_or(1u32 << self.log_stacked_height);

        // `max_cycles` is derived from the chunk size, so a zero caps the run at zero cycles and
        // every emulation fails on its first instruction — a bad option reported as a mid-run
        // emulation failure. `EmulatorOpts::from_env_chunk_size` drops a zero from the environment
        // for the same reason; an explicit one is named here instead.
        if chunk_size == 0 {
            return Err(ProveError::InconsistentOptions(
                "chunk_size 0 leaves no cycles to emulate: pass the instructions per chunk, or \
                 leave it unset for 2^log_stacked_height"
                    .into(),
            ));
        }

        // A chunk holds one CPU row per instruction, so a full chunk of `2^n` instructions needs a
        // stacked height of at least `n`. A wider chunk proves the wrong shape.
        if u64::from(chunk_size) > (1u64 << self.log_stacked_height) {
            return Err(ProveError::InconsistentOptions(format!(
                "chunk_size {chunk_size} exceeds 2^{}: a chunk of 2^n instructions needs a \
                 stacked height of at least n",
                self.log_stacked_height
            )));
        }
        Ok(chunk_size)
    }

    /// The emulator these options resolve to, with an AOT program checked against the ELF and the
    /// pipeline against this machine. Shared by [`Self::build`] and [`Self::execute_chunked`], so the two
    /// emulate alike; neither registers the program before its last fallible step.
    fn resolved_emulation(&self, chunk_size: u32) -> Result<EmulationPath, ProveError> {
        #[cfg(feature = "aot")]
        if self.aot.is_none() && self.replay_workers == ReplayWorkers::Aot {
            return Err(ProveError::InconsistentOptions(
                "aot_workers() was set without aot(program); the replay workers run the program \
                 aot registers"
                    .into(),
            ));
        }
        if self.serial_emulation {
            if let Some(workers) = self.emulation_workers {
                return Err(ProveError::InconsistentOptions(format!(
                    "emulation_workers({workers}) was set with serial_emulation(); the serial \
                     path runs no replay workers"
                )));
            }
            #[cfg(feature = "aot")]
            if self.aot.is_some() {
                return Err(ProveError::InconsistentOptions(
                    "aot(program) was set with serial_emulation(); only the snapshot pipeline \
                     runs AOT code"
                        .into(),
                ));
            }
            return Ok(EmulationPath::Serial);
        }

        #[cfg(feature = "aot")]
        let compiled = self.aot.is_some();
        #[cfg(not(feature = "aot"))]
        let compiled = false;
        // A `cuda` build without a compiled program puts the AOT runtime, interpreting every
        // block, on the snapshot thread (see `interpreted_aot_runtime`).
        #[cfg(feature = "cuda")]
        let interpreted_runtime = self.interpreted_aot_runtime;
        #[cfg(not(feature = "cuda"))]
        let interpreted_runtime = false;
        let snapshot_main = if compiled || interpreted_runtime {
            SnapshotMainMode::Aot
        } else {
            SnapshotMainMode::Interpreter
        };
        #[cfg(feature = "aot")]
        let replay_workers = self.replay_workers;
        #[cfg(not(feature = "aot"))]
        let replay_workers = ReplayWorkers::Interpreter;

        // Checked here because the pipeline would refuse it only once a prove had started.
        let cores = max_pipeline_workers();
        let workers = self.emulation_workers.unwrap_or_else(|| {
            NonZeroUsize::new(cores.min(DEFAULT_MAX_EMULATION_WORKERS)).unwrap_or(NonZeroUsize::MIN)
        });
        if workers.get() > cores {
            return Err(ProveError::InconsistentOptions(format!(
                "emulation_workers({workers}) exceeds this machine's {cores} cores; the pipeline \
                 runs at most one replay worker per core"
            )));
        }
        // The pipeline refuses the same, but only once a prove has started. The replay workers stay
        // out of it: they need the program registered, which comes last, and `aot_workers` without
        // `aot` is refused above.
        check_pipeline_ahead(
            workers,
            &EmulatorOpts {
                snapshot_main,
                ..emulator_opts(chunk_size)
            },
        )
        .map_err(|e| ProveError::InconsistentOptions(e.to_string()))?;

        #[cfg(feature = "aot")]
        if let Some(program) = self.aot.map(AotCode::program) {
            if program.is_stub() {
                return Err(ProveError::AotNotGenerated);
            }
            let elf: [u8; 32] = Sha256::digest(&self.elf).into();
            if program.elf_sha256() != elf {
                return Err(ProveError::AotElfMismatch {
                    generated_from: program.elf_sha256(),
                    elf,
                });
            }
            // Refused before anything registers; the pipeline would refuse it only once a prove
            // has started. Nothing falls back.
            if self.replay_workers == ReplayWorkers::Aot && program.record_entry().is_none() {
                return Err(ProveError::InconsistentOptions(
                    "aot_workers() was set with a program that has no recording entry point, \
                     which the AOT replay workers run; regenerate it from the guest's ELF with \
                     `cargo pico aot`"
                        .into(),
                ));
            }
        }
        Ok(EmulationPath::Pipeline {
            workers,
            snapshot_main,
            replay_workers,
        })
    }

    /// Registers the AOT program, or in a `cuda` build the interpreted runtime, for the process:
    /// what the pipeline's snapshot thread will run. A linked program is registered for good; a
    /// loaded library's program and the interpreted runtime are checked here, so a refusal surfaces
    /// now ([`AotRegistration::check`]), and leased for each run ([`AotRegistration::lease`]).
    fn register_aot(&self) -> Result<AotRegistration, ProveError> {
        #[cfg(feature = "aot")]
        match self.aot {
            Some(AotCode::Linked(program)) => {
                pico_aot_runtime::register(program).map_err(ProveError::AotRegistration)?;
                return Ok(AotRegistration::Fixed);
            }
            Some(AotCode::Loaded(library)) => {
                let registration = AotRegistration::PerRun(Some(library.program()));
                registration.check()?;
                return Ok(registration);
            }
            None => {}
        }
        #[cfg(feature = "cuda")]
        if self.interpreted_aot_runtime && !self.serial_emulation {
            let registration = AotRegistration::PerRun(None);
            registration.check()?;
            return Ok(registration);
        }
        Ok(AotRegistration::Fixed)
    }
}

fn combine_machine(
    riscv_vm_vk: RiscvVmVk,
    verify_keys: bool,
    concurrency: NonZeroUsize,
) -> CombineMachine {
    let mut combine = CombineMachine::new(
        recursion_params_with_128_bits_security(),
        riscv_vm_vk,
        verify_keys,
    );
    combine.set_concurrency(concurrency);
    combine
}

fn compile(elf: &[u8]) -> Result<Arc<Program>, ProveError> {
    Ok(Compiler::new(SourceType::RISCV, elf)
        .map_err(|e| ProveError::InvalidElf(e.to_string()))?
        .compile())
}

/// Refuse a bad `PICO_HOST_MEM` while it is still an option: the host-memory tier latches on its
/// first read, which emulation and this prover's defaults make.
#[cfg(feature = "cuda")]
fn check_host_mem_setting() -> Result<(), ProveError> {
    pico_vm::machine::host_memory::host_mem_setting()
        .map(drop)
        .map_err(ProveError::InconsistentOptions)
}

/// Latch the visible cards' memory tier (`PICO_GPU_MEM` overrides) before any emulation reads
/// the default.
#[cfg(feature = "cuda")]
fn latch_gpu_memory_tier() -> Result<(), ProveError> {
    distributed_vm::mle::embed::init_memory_tier()
        .map(drop)
        .map_err(|e| ProveError::from_embed(e, 0))
}

/// The one emulation entry point, behind proving and both `execute`s, on any [`EmulationPath`].
///
/// Any abort the emulator still has on guest or caller input is returned as an error, and every
/// record's digests are made final. The emulator is built inside the call and dropped with it, so
/// nothing an unwind interrupted outlives it.
fn emulate_program(
    program: Arc<Program>,
    opts: EmulatorOpts,
    path: EmulationPath,
    stdin: Stdin,
) -> Result<Emulation, ProveError> {
    check_stdin(&stdin)?;
    let stdin = stdin.into_emulator_stdin();
    let mut emulated = std::panic::catch_unwind(AssertUnwindSafe(|| match path {
        EmulationPath::Serial => riscv::emulate_with_opts(program, &stdin, opts),
        EmulationPath::Pipeline {
            workers,
            snapshot_main,
            replay_workers,
        } => riscv::emulate_with_pipeline(
            program,
            &stdin,
            EmulatorOpts {
                snapshot_main,
                replay_workers,
                ..opts
            },
            workers,
        ),
    }))
    .map_err(|payload| ProveError::EmulationAborted(panic_message(&*payload)))?
    .map_err(ProveError::from_emulate)?;
    binding::backfill_final_digests(&mut emulated.records);
    let mut precompile_calls = BTreeMap::new();
    for record in &emulated.records {
        count_precompile_calls(&mut precompile_calls, record);
    }
    // Each report carries the running count; the last one ends the run.
    let misaligned_accesses = emulated
        .reports
        .last()
        .map_or(0, |report| report.misaligned_accesses);
    Ok(Emulation {
        records: emulated.records,
        execution: Execution {
            committed_bytes: emulated.committed_bytes,
            cycles: emulated.cycles,
            chunks: emulated.chunks,
            reports: emulated.reports,
            precompile_calls,
            misaligned_accesses,
        },
    })
}

/// [`emulate_program`]'s [`Execution`], without keeping the records: on the snapshot pipeline
/// each is dropped as soon as its precompile calls are counted.
fn execute_program(
    program: Arc<Program>,
    opts: EmulatorOpts,
    path: EmulationPath,
    stdin: Stdin,
) -> Result<Execution, ProveError> {
    stream_program(program, opts, path, stdin, drop)
}

/// [`execute_program`]'s [`Execution`] and the [`CostEstimate`] [`emulate_program`]'s records
/// give, from the one emulation: each record's rows are counted as it is handed on, and the
/// record is then dropped.
fn execute_program_with_cost(
    program: Arc<Program>,
    opts: EmulatorOpts,
    path: EmulationPath,
    stdin: Stdin,
) -> Result<(Execution, CostEstimate), ProveError> {
    let mut tally = RowTally::new();
    let execution = stream_program(program, opts, path, stdin, |record| tally.add(record))?;
    let cost = tally.finish(execution.cycles);
    Ok((execution, cost))
}

/// [`execute_program`], each record handed to `on_record` once its precompile calls are counted.
/// On the snapshot pipeline it gets them in chunk order as the run makes them; on the serial path,
/// in the same order once the run is over.
fn stream_program(
    program: Arc<Program>,
    opts: EmulatorOpts,
    path: EmulationPath,
    stdin: Stdin,
    mut on_record: impl FnMut(EmulationRecord) + Send,
) -> Result<Execution, ProveError> {
    let EmulationPath::Pipeline {
        workers,
        snapshot_main,
        replay_workers,
    } = path
    else {
        let emulated = emulate_program(program, opts, path, stdin)?;
        for record in emulated.records {
            on_record(record);
        }
        // Ends the ledger run, as dropping a prove's records does.
        pico_vm::mle::ledger::drop_records(Vec::new());
        return Ok(emulated.execution);
    };
    check_stdin(&stdin)?;
    let stdin = stdin.into_emulator_stdin();
    let opts = EmulatorOpts {
        snapshot_main,
        replay_workers,
        ..opts
    };
    let mut calls = BTreeMap::new();
    let executed = std::panic::catch_unwind(AssertUnwindSafe(|| {
        riscv::emulate_with_pipeline_streaming(program, &stdin, opts, workers, |record| {
            count_precompile_calls(&mut calls, &record);
            on_record(record);
        })
    }))
    .map_err(|payload| ProveError::EmulationAborted(panic_message(&*payload)))?
    .map_err(ProveError::from_emulate)?;
    // Ends the ledger run, as dropping a prove's records does.
    pico_vm::mle::ledger::drop_records(Vec::new());
    // Each report carries the running count; the last one ends the run.
    let misaligned_accesses = executed
        .reports
        .last()
        .map_or(0, |report| report.misaligned_accesses);
    Ok(Execution {
        committed_bytes: executed.committed_bytes,
        cycles: executed.cycles,
        chunks: executed.chunks,
        reports: executed.reports,
        precompile_calls: calls,
        misaligned_accesses,
    })
}

/// Adds `record`'s calls per precompile to `calls`, by the code the guest called.
///
/// Read from each event's own id rather than from the group it is filed under, because the
/// field-arithmetic precompiles file a `SUB` or `MUL` event under their `ADD`'s code. The id is the
/// low byte of the code, and the codes one group coalesces differ in nothing else.
fn count_precompile_calls(calls: &mut BTreeMap<SyscallCode, u64>, record: &EmulationRecord) {
    for (&filed_under, events) in &record.precompile_events.events {
        for (event, _) in events {
            let called = if event.syscall_id == filed_under.syscall_id() {
                filed_under
            } else {
                SyscallCode::try_from_u32((filed_under as u32 & !0xff) | event.syscall_id)
                    .filter(|code| code.count_map() == filed_under.count_map())
                    .unwrap_or_else(|| {
                        panic!(
                            "a precompile event with syscall id {:#x} is filed under \
                             {filed_under}, which does not coalesce it",
                            event.syscall_id
                        )
                    })
            };
            *calls.entry(called).or_insert(0) += 1;
        }
    }
    // MEMCPY and MEMSET are proven in their chunk, so their events are the chunk's own.
    for event in &record.memory_copy_events {
        let code = if event.is_copy {
            SyscallCode::MEMCPY
        } else {
            SyscallCode::MEMSET
        };
        *calls.entry(code).or_insert(0) += 1;
    }
}

/// Load a whitelist artifact by extension, the naming `mle_build_vk_map` writes: `.bin` is the
/// bincode form, anything else JSON. Not `MleVkMap::try_load`, which would also hold the file to
/// `MLE_VK_ROOT` and so let the environment refuse a whitelist the caller pinned with
/// `trusted_vk_root`.
pub(crate) fn load_vk_map(path: &Path) -> Result<MleVkMap, VkMapError> {
    if path.extension().is_some_and(|e| e == "bin") {
        MleVkMap::try_load_bin(path)
    } else {
        MleVkMap::try_load_json(path)
    }
}

/// The longest run, in cycles, that [`Prover::precheck_claims`] keeps whole in the host's memory to
/// name how a guest's claims differ from its sub-proofs: eight chunks of the default size, some
/// 6 GiB of records.
#[cfg(any(feature = "cuda", test))]
const MOST_CYCLES_TO_NAME: u64 = 1 << 26;

/// Refuse a stacked height no preprocessed table of this program fits in.
///
/// The backend's stacked commitment aborts on that pair rather than reporting it
/// (`mle-core/src/keygen/mod.rs`, the `stacked_commit(..).unwrap()`), and it is a caller's option
/// that produced it, so it is answered here while it is still one.
///
/// Neither RISC-V preprocessed AIR declares its geometry, so `preprocessed_dims` generates the byte
/// and program tables to read their heights, and keygen generates them again.
fn check_preprocessed_fit(
    airs: &[AirRef<Sc>],
    log_stacked_height: usize,
) -> Result<(), ProveError> {
    let tallest = airs
        .iter()
        .filter_map(|air| air.preprocessed_dims())
        .map(|dims| dims.height.next_power_of_two().trailing_zeros() as usize)
        .max()
        .unwrap_or(0);
    if tallest > log_stacked_height {
        return Err(ProveError::InconsistentOptions(format!(
            "this program's preprocessed tables need a stacked height of at least 2^{tallest}; \
             log_stacked_height is {log_stacked_height}"
        )));
    }
    Ok(())
}

/// Refuse a run that used a chip with no AIR in the RISC-V machine, before anything is proved.
///
/// A guard for a chip added to the pool without an MLE air: proving a record that used one would
/// abort in trace assembly (`riscv::build_ctx` panics) rather than return an error. Every chip in
/// `RiscvChipType::all_chip_variants` has an air today, so this refuses nothing. Records straight
/// from the emulator carry no shape, so `is_active` here is the event-driven test proving would
/// apply.
fn check_chips_provable(records: &[EmulationRecord]) -> Result<(), ProveError> {
    let unprovable: Vec<RiscvChipType<Kb>> = RiscvChipType::<Kb>::all_chip_variants()
        .into_iter()
        .filter(|chip| riscv::air_id_for(&chip.name()).is_none())
        .collect();
    let chips: BTreeSet<String> = records
        .iter()
        .flat_map(|record| {
            unprovable
                .iter()
                .filter(|chip| chip.is_active(record))
                .map(|chip| chip.name())
        })
        .collect();
    if chips.is_empty() {
        Ok(())
    } else {
        Err(ProveError::UnsupportedChip {
            chips: chips.into_iter().collect(),
        })
    }
}

/// Report an input element that would not serialize, before anything is emulated.
fn check_stdin(stdin: &Stdin) -> Result<(), ProveError> {
    match stdin.failure() {
        Some((index, message)) => Err(ProveError::InvalidInput {
            index,
            message: message.to_string(),
        }),
        None => Ok(()),
    }
}

/// Every emulator option stated, so no environment variable can decide one.
///
/// `EmulatorOpts::default` reads `CHUNK_SIZE` and `CHUNK_BATCH_SIZE`, and
/// `from_env_chunk_size` reads the first of them, so neither is a usable starting point here.
pub(crate) fn emulator_opts(chunk_size: u32) -> EmulatorOpts {
    EmulatorOpts {
        chunk_size,
        chunk_batch_size: CHUNK_BATCH_SIZE,
        max_cycles: Some((chunk_size as u64) * (2 << MAX_LOG_NUMBER_OF_CHUNKS)),
        cycle_tracker: false,
        cost_estimator: false,
        // The pipeline path states its own in `emulate_program`; `emulate_with_opts` refuses an
        // AOT request rather than silently interpreting it, so the serial path keeps this one.
        snapshot_main: SnapshotMainMode::Interpreter,
        replay_workers: ReplayWorkers::Interpreter,
        // The builder turns it on in whitelist mode (`verify_keys`).
        ladder_fit: false,
    }
}

/// Takes an ELF and an input, and returns a verified proof.
///
/// Keygen runs once, in [`ProverBuilder::build`]; each `prove` reuses it. The recursion machines —
/// convert, combine, compress and embed — keygen lazily per circuit shape and are kept here too, up
/// to a fixed number of keys per machine, so a second `prove` whose shapes repeat pays neither cost
/// again, which is why the proving methods take `&mut self`.
pub struct Prover {
    /// How its AOT program is registered; a per-run one is leased for each emulation.
    aot_registration: AotRegistration,
    program: Arc<Program>,
    pure: PureOptions,
    elf_sha256: [u8; 32],
    opts: EmulatorOpts,
    emulation: EmulationPath,
    log_stacked_height: usize,
    concurrency: NonZeroUsize,
    verify_keys: bool,
    vk_map: Option<Arc<MleVkMap>>,
    riscv: Arc<RiscvMachine>,
    riscv_vm_vk: RiscvVmVk,
    program_id: ProgramId,
    expected_vk_pre_hash: [Kb; 8],
    expected_app_commits: Vec<(usize, [Kb; 8])>,
    program_identity: riscv::ProgramIdentity,
    /// Built on the first prove that reaches [`Phase::Convert`], then extended in place, so a
    /// layout a later run repeats is keyed once while its key is retained.
    convert: Option<ConvertMachine>,
    /// The prover of the global LogUp's nodes, which lead the tree; built on the first prove
    /// that reaches [`Phase::Combine`].
    global_logup_nodes: Option<GlobalLogUpNodeMachine>,
    /// The prover of the deferred nodes, one per sub-proof of a run that has any
    /// ([`Self::prove_to_with_sub_proofs`]); built on the first such run. It proves on the host. In
    /// a `cuda` build's whitelist mode the GPU pipeline proves the nodes, and this one only makes
    /// the key that [`Self::check_deferred_key`] holds to the whitelist.
    deferred: Option<DeferredMachine>,
    combine: CombineMachine,
    /// The whitelist verifier, built with the map rather than per call. `None` without a
    /// whitelist, where [`Self::verify_artifact`] falls back to the machine that keygen'd.
    apex: Option<MleApexVerifier>,
    /// The final compression layer; built on the first prove that reaches [`Phase::Compress`]. In a
    /// `cuda` build it keygens and verifies, and `gpu_compress` proves.
    compress: Option<CompressMachine>,
    /// A `cuda` build's compress prover, beside `compress`, which keygens the same key and accepts
    /// the proof. Its device keys stay on card 0 until `bound_key_caches` drops them with `compress`.
    #[cfg(feature = "cuda")]
    gpu_compress: Option<pico_vm::mle::machine::compress::GpuCompressMachine>,
    #[cfg(feature = "multi-field-transcript")]
    embed: Option<pico_vm::mle::machine::embed::EmbedMachine>,
    /// The ELF the GPU pipeline compiles for itself.
    #[cfg(feature = "cuda")]
    elf: Arc<[u8]>,
    #[cfg(feature = "cuda")]
    gpu_event_pool_size: NonZeroUsize,
    /// The GPU prove's replay workers.
    #[cfg(feature = "cuda")]
    gpu_emulation_workers: NonZeroUsize,
    /// Tests only ([`Self::prove_to_keeping_earlier`]): while set, a run that goes past RISC-V
    /// keeps its RISC-V proof here, and one that goes past Combine its combine root.
    #[cfg(test)]
    earlier: Option<Vec<Proof>>,
    /// Tests only ([`Self::runs_proved`]): how many runs reached [`Self::prove_records`].
    #[cfg(test)]
    runs_proved: usize,
    /// Tests only ([`Self::pipeline_runs`]): how many runs reached [`Self::prove_root_gpu`].
    #[cfg(all(test, feature = "cuda"))]
    pipeline_runs: usize,
    /// Whether the program can make a claim through `pico-sdk` ([`binding::has_claim_site`]):
    /// what [`Self::precheck_claims`] emulates a run without sub-proofs first for.
    #[cfg(any(feature = "cuda", test))]
    claim_site: bool,
    /// [`MOST_CYCLES_TO_NAME`], which a test lowers.
    #[cfg(any(feature = "cuda", test))]
    pub(crate) most_cycles_to_name: u64,
}

impl std::fmt::Debug for Prover {
    /// The options and the identity; the keys and machines are megabytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prover")
            .field("program_id", &self.program_id)
            .field("log_stacked_height", &self.log_stacked_height)
            .field("chunk_size", &self.opts.chunk_size)
            .field("concurrency", &self.concurrency)
            .field("verify_keys", &self.verify_keys)
            .field("emulation", &self.emulation)
            .finish()
    }
}

impl Prover {
    /// Keygen for `elf` at the default operating point.
    pub fn new(elf: &[u8]) -> Result<Self, ProveError> {
        Self::builder(elf).build()
    }

    /// Keygen for `elf` with options.
    pub fn builder(elf: &[u8]) -> ProverBuilder {
        ProverBuilder::new(elf)
    }

    /// Tests only: how many runs this prover started to prove on the host, whatever came of them.
    /// A run refused before proving is not among them. A `cuda` build's GPU pipeline is counted
    /// apart (`pipeline_runs`).
    #[cfg(test)]
    pub(crate) fn runs_proved(&self) -> usize {
        self.runs_proved
    }

    /// Tests only: how many runs this prover handed to the GPU pipeline, whatever came of them.
    #[cfg(all(test, feature = "cuda"))]
    pub(crate) fn pipeline_runs(&self) -> usize {
        self.pipeline_runs
    }

    /// Tests only: the program's identity as the recursion machines take it.
    #[cfg(all(test, feature = "cuda"))]
    pub(crate) fn riscv_vm_vk(&self) -> &RiscvVmVk {
        &self.riscv_vm_vk
    }

    /// Tests only: whether the GPU pipeline's card 0 proves on this prover's riscv machine.
    #[cfg(all(test, feature = "cuda"))]
    pub(crate) fn card0_proves_on_own_riscv(&self) -> bool {
        distributed_vm::mle::embed::card0_riscv().is_some_and(|m| Arc::ptr_eq(&m, &self.riscv))
    }

    /// The program this prover attests to.
    pub fn program_id(&self) -> ProgramId {
        self.program_id
    }

    /// Log2 of the stacked trace height this prover proves at.
    pub fn log_stacked_height(&self) -> usize {
        self.log_stacked_height
    }

    /// Whether the whitelist is on.
    pub fn verify_keys(&self) -> bool {
        self.verify_keys
    }

    /// How many chunks this prover proves at once.
    pub fn concurrency(&self) -> NonZeroUsize {
        self.concurrency
    }

    /// Instructions per emulation chunk.
    pub fn chunk_size(&self) -> u32 {
        self.opts.chunk_size
    }

    /// The v2 VK bundle (`pico_verifier::bundle`) a verifier of this prover's proofs is handed:
    /// the program's exe identity, the pinned whitelist root, and the membership of every key a
    /// root or a compress proof can carry. Whitelist mode only. See [`Proof::export_v3`].
    pub fn vk_bundle(&self) -> Result<Vec<u8>, ProveError> {
        let map = self
            .vk_map
            .as_ref()
            .ok_or(ProveError::WhitelistModeRequired {
                what: "a VK bundle",
            })?;
        encode_vk_bundle_v3(&self.riscv_vm_vk, map)
            .map_err(|e| ProveError::Format(format!("cannot encode the VK bundle: {e}")))
    }

    /// How many replay workers the snapshot pipeline runs; `None` when this prover emulates
    /// serially ([`ProverBuilder::serial_emulation`]).
    pub fn emulation_workers(&self) -> Option<NonZeroUsize> {
        match self.emulation {
            EmulationPath::Serial => None,
            EmulationPath::Pipeline { workers, .. } => Some(workers),
        }
    }

    /// Whether the snapshot pipeline's snapshot thread runs the AOT program ([`ProverBuilder::aot`])
    /// rather than an interpreter; `false` when this prover emulates serially.
    pub fn emulates_with_aot(&self) -> bool {
        matches!(
            self.emulation,
            EmulationPath::Pipeline {
                snapshot_main: SnapshotMainMode::Aot,
                ..
            }
        )
    }

    /// Whether the snapshot pipeline's replay workers run the AOT program's recording blocks
    /// ([`ProverBuilder::aot_workers`]) rather than interpreters; `false` when this prover
    /// emulates serially.
    pub fn replays_with_aot(&self) -> bool {
        matches!(
            self.emulation,
            EmulationPath::Pipeline {
                replay_workers: ReplayWorkers::Aot,
                ..
            }
        )
    }

    /// Emulates later runs with `library`'s program on the snapshot thread, and on the replay
    /// workers too when `replay_workers` is set: [`ProverBuilder::aot_library`] (with
    /// [`ProverBuilder::aot_workers`]) for a prover already built, so a host can load the library
    /// after keygen without keygenning again. The records, and so the proofs, are the ones the
    /// interpreters make.
    ///
    /// Refused, leaving the prover as it was: a library generated from another ELF
    /// ([`ProveError::AotElfMismatch`]), a prover that emulates serially, and a library the
    /// process cannot take ([`ProveError::AotRegistration`]), such as after a linked program.
    #[cfg(feature = "aot")]
    pub fn use_aot_library(
        &mut self,
        library: &'static AotLibrary,
        replay_workers: bool,
    ) -> Result<(), ProveError> {
        if library.elf_sha256() != self.elf_sha256 {
            return Err(ProveError::AotElfMismatch {
                generated_from: library.elf_sha256(),
                elf: self.elf_sha256,
            });
        }
        let EmulationPath::Pipeline { workers, .. } = self.emulation else {
            return Err(ProveError::InconsistentOptions(
                "an AOT library was given to a prover built with serial_emulation(); only the \
                 snapshot pipeline runs AOT code"
                    .into(),
            ));
        };
        let snapshot_main = SnapshotMainMode::Aot;
        check_pipeline_ahead(
            workers,
            &EmulatorOpts {
                snapshot_main,
                ..self.opts
            },
        )
        .map_err(|e| ProveError::InconsistentOptions(e.to_string()))?;
        let registration = AotRegistration::PerRun(Some(library.program()));
        registration.check()?;
        self.emulation = EmulationPath::Pipeline {
            workers,
            snapshot_main,
            replay_workers: if replay_workers {
                ReplayWorkers::Aot
            } else {
                ReplayWorkers::Interpreter
            },
        };
        self.aot_registration = registration;
        Ok(())
    }

    /// [`ProverBuilder::execute`] with this prover's program and pure-execution options.
    pub fn execute(&self, stdin: Stdin) -> Result<PureExecution, ProveError> {
        check_stdin(&stdin)?;
        self.pure.execute(
            self.program.clone(),
            self.elf_sha256,
            stdin,
            self.opts.max_cycles,
        )
    }

    /// What [`Self::execute`] runs on.
    pub fn execute_engine(&self) -> ExecuteEngine {
        self.pure.engine()
    }

    /// Emulate without proving. [`ProverBuilder::execute_chunked`] does the same without keygen.
    pub fn execute_chunked(&self, stdin: Stdin) -> Result<Execution, ProveError> {
        let _lease = self.aot_registration.lease()?;
        execute_program(self.program.clone(), self.opts, self.emulation, stdin)
    }

    /// [`ProverBuilder::estimate_cost`] with this prover's options.
    pub fn estimate_cost(&self, stdin: Stdin) -> Result<CostEstimate, ProveError> {
        self.emulate(stdin).map(CostEstimate::from_emulation)
    }

    /// [`ProverBuilder::execute_with_cost`] with this prover's options.
    pub fn execute_with_cost(&self, stdin: Stdin) -> Result<(Execution, CostEstimate), ProveError> {
        let _lease = self.aot_registration.lease()?;
        execute_program_with_cost(self.program.clone(), self.opts, self.emulation, stdin)
    }

    /// Prove to [`Phase::Combine`]: a single complete root proof over the whole execution, which a
    /// deferred-proof node verifies (`docs/deferred.md`), so it is what another program's run
    /// takes as a sub-proof ([`Self::prove_to_with_sub_proofs`]). [`Self::prove_to`] goes on along
    /// the chain (compress, embed, wrap).
    pub fn prove(&mut self, stdin: Stdin) -> Result<Proof, ProveError> {
        self.prove_to(stdin, Phase::Combine)
    }

    /// Tests only: [`Self::prove_to`], which also returns the RISC-V proof and the combine root of
    /// the run when `phase` is past them, each as `prove_to` at that phase returns it for this
    /// input. In order: RISC-V, Combine, then `phase`'s own proof, last. A run to a later phase
    /// proves every earlier one and a proof carries its own phase alone, so a test that needs the
    /// chain's proofs at several phases takes them from one run.
    ///
    /// A `cuda` build's whitelist-mode run to Combine or past it goes through the GPU pipeline,
    /// which hands back no RISC-V proof: the result is then the combine root and `phase`'s own
    /// proof, or that proof alone at Combine.
    #[cfg(test)]
    pub(crate) fn prove_to_keeping_earlier(
        &mut self,
        stdin: Stdin,
        phase: Phase,
    ) -> Result<Vec<Proof>, ProveError> {
        self.prove_to_with_sub_proofs_keeping_earlier(stdin, phase, NO_SUB_PROOFS)
    }

    /// Tests only: [`Self::prove_to_keeping_earlier`] for a run with sub-proofs
    /// ([`Self::prove_to_with_sub_proofs`]).
    #[cfg(test)]
    pub(crate) fn prove_to_with_sub_proofs_keeping_earlier<'a>(
        &mut self,
        stdin: Stdin,
        phase: Phase,
        sub_proofs: impl IntoIterator<Item = &'a Proof>,
    ) -> Result<Vec<Proof>, ProveError> {
        self.earlier = Some(Vec::new());
        let proved = self.prove_to_with_sub_proofs(stdin, phase, sub_proofs);
        let earlier = self.earlier.take().expect("set above");
        let last = proved?;
        // `prove_to` puts the run's count on the proof it returns.
        let misaligned_accesses = last.misaligned_accesses;
        Ok(earlier
            .into_iter()
            .map(|proof| Proof {
                misaligned_accesses,
                ..proof
            })
            .chain([last])
            .collect())
    }

    /// Tests only. Under [`Self::prove_to_keeping_earlier`], makes with `make` the proof of a run
    /// that stops at the phase the caller is at, and keeps it. Otherwise does nothing, and `make`
    /// is not called.
    #[cfg(test)]
    fn keep_earlier(
        &mut self,
        make: impl FnOnce(&Self) -> Result<Proof, ProveError>,
    ) -> Result<(), ProveError> {
        let Some(mut earlier) = self.earlier.take() else {
            return Ok(());
        };
        let kept = make(self).map(|proof| earlier.push(proof));
        self.earlier = Some(earlier);
        kept
    }

    /// Prove up to `phase`, verify the result, and bind the guest's output to it.
    ///
    /// The returned [`Proof`] has been verified; there is no separate `verify` step and no way to
    /// obtain an unverified one.
    ///
    /// A `cuda` build proves a whitelist-mode run to [`Phase::Combine`] or past it through the GPU
    /// pipeline: the root on every visible card, then the compress layer on card 0. Embed proves
    /// on the CPU in every build. Outside whitelist mode, or to a phase before Combine, the RISC-V
    /// chunks and the compress layer prove on card 0, and convert and combine on the CPU. Build
    /// without `cuda` to prove everything on the CPU.
    ///
    /// Such a run needs the memory of **every visible card**, also of one it would hardly use. With
    /// a card that another process holds it fails, as a rule while the cards are set up: with
    /// [`ProveError::Gpu`], which does not name the card, and the process then has to be restarted
    /// ([`ProveError::GpuPoisoned`]). On a machine whose cards are shared, set
    /// `CUDA_VISIBLE_DEVICES` to the free ones before the process starts.
    ///
    /// A [`Phase::Wrap`] proof made with `verify_keys(false)` is not accepted by the on-chain
    /// verifier: the wrap circuit bakes in the whitelist root only when there is one, so without it
    /// the circuit, and therefore its Groth16 key, is a different one.
    ///
    /// A guest that claims sub-proofs (`verify_pico_proof`) is proved with
    /// [`Self::prove_to_with_sub_proofs`]. Here, to [`Phase::Combine`] or past it, it is refused
    /// with [`ProveError::SubProofsMissing`] once it has been emulated, before anything is
    /// proved; below [`Phase::Combine`] nothing checks a claim, and the run proves as any other.
    ///
    /// In whitelist mode a `cuda` build's GPU pipeline emulates while it proves. So a guest whose
    /// program holds `pico-sdk`'s `verify_pico_proof` call is emulated once before the pipeline
    /// starts, and refused with the same [`ProveError::SubProofsMissing`]. The call is recognised by
    /// the instruction that loads its syscall number, so the cost is one more emulation for a run
    /// of any guest whose program has that instruction, and none for a program without it. That
    /// emulation is the host path's, as [`Self::execute_chunked`]'s is: on a host of less than 500
    /// GB, when it is the first of the process, the emulator's memory pool is built for its worker
    /// count and not at the smaller size such a host otherwise starts with, and keeps that size. A
    /// guest that makes the ecall with code of its own is not recognised, and is refused with the
    /// same error once the pipeline meets the chunk that commits its claims.
    pub fn prove_to(&mut self, stdin: Stdin, phase: Phase) -> Result<Proof, ProveError> {
        self.prove_to_with_sub_proofs(stdin, phase, NO_SUB_PROOFS)
    }

    /// [`Self::prove_to`] for a guest that claims sub-proofs: with
    /// `verify_pico_proof(vk_digest, pv_digest)` it says that the program `vk_digest` committed
    /// bytes whose SHA-256 is `pv_digest`, and `sub_proofs` are the proofs that back its claims,
    /// one per call, in the order of the calls (`docs/deferred.md`): a `&Vec<Proof>` or a slice,
    /// or an array of references where one proof backs several claims. The tree then holds one
    /// deferred node per sub-proof, which verifies it, and the returned proof is the one
    /// [`Self::prove_to`] returns for a guest that claims nothing: the same kind of root, under the
    /// same keys, for the same verifiers.
    ///
    /// `phase` is [`Phase::Combine`] or a later one: the nodes are children of the combine tree,
    /// so a proof that stops before it would check no claim.
    ///
    /// With no sub-proof the call is [`Self::prove_to`], which is this call with an empty list:
    /// any phase, a guest that claims refused with [`ProveError::SubProofsMissing`] (not with
    /// [`ClaimMismatch::MissingSubProof`], which is for a run given some), and in a `cuda` build
    /// the GPU pipeline where `prove_to` takes it.
    ///
    /// **A sub-proof** is a complete combine root, a [`Phase::Combine`] proof: what
    /// [`Self::prove`] returns, on the prover of the sub-program, or what
    /// [`Self::verify_sub_proof`] returns for one kept in a file. It must have been proved in this
    /// prover's mode and, in whitelist mode, under this prover's whitelist root, and its deferred
    /// digest must be zero: deferring goes one level only. Anything else is refused with
    /// [`ProveError::SubProofRefused`] before the guest is emulated. A zero digest is what a
    /// sub-program without claims carries, and also one that claims and never commits them, so
    /// the sub-program, too, must end through `pico-sdk`'s halt for its own claims to count as
    /// made: the check cannot tell the two apart.
    ///
    /// **The claims are checked before anything is proved.** After emulation the digest the guest
    /// committed over its claims is held against the chain over `sub_proofs`. A run whose claims
    /// are not the sub-proofs is refused with [`ProveError::ClaimsMismatch`], whose
    /// [`ClaimMismatch`] names what differs: a sub-proof missing, one too many, another order, a
    /// claim of another program, or of another output. For a guest whose claims cannot be read off
    /// its run, or whose run is longer than 2^26 cycles on the GPU pipeline, it gives the two
    /// digests alone ([`ClaimMismatch::Unnamed`]). In whitelist mode the whitelist is then held to
    /// have the deferred node's leaf, still before anything is proved: an artifact without it is
    /// stale, and the run is refused with [`ProveError::DeferredKeyNotWhitelisted`].
    ///
    /// **The guest must end through `pico-sdk`'s halt**, which its `entrypoint!` runs: the halt
    /// commits the digest of the claims, and a claim binds only through that digest. A guest
    /// that halts on its own and never commits it has a proof that checks none of its claims,
    /// and with sub-proofs it is refused with [`ProveError::DeferredDigestNotCommitted`].
    ///
    /// **What binds a claim is what the guest commits.** `vk_digest` is the sub-program's
    /// [`ProgramId`] in this prover's mode ([`ProgramId::as_words`]). The proof shows that every
    /// claim the guest made is backed; which claims it made, a verifier knows only from the
    /// guest's code and from the bytes it committed. So the guest must fix the id in its own
    /// code, or commit it so that whoever verifies the outer proof can hold it against the id
    /// they expect. A guest that reads it from its input and does neither attests to a proof of
    /// whichever program the prover chose. `verify_pico_proof` checks nothing when it runs, so
    /// an execution, or a proof below [`Phase::Combine`], says nothing about the claims.
    ///
    /// In whitelist mode a `cuda` build proves such a run on the GPU pipeline as it proves one
    /// without sub-proofs ([`Self::prove_to`]), its deferred nodes first, on every card, or on as
    /// many as there are nodes if those are fewer; the guest is emulated once before that, to hold
    /// its claims against the sub-proofs. Such a run proves on one machine: `MLE_TWO_MACHINE` is
    /// refused. It needs the memory of every visible card: set `CUDA_VISIBLE_DEVICES` to the free
    /// ones where cards are shared ([`Self::prove_to`]). Any other run proves its deferred nodes on
    /// the host, one after another.
    ///
    /// With `verify_keys(false)` the call works the same on sub-proofs made in this process,
    /// for testing: nothing authenticates a key outside whitelist mode.
    pub fn prove_to_with_sub_proofs<'a>(
        &mut self,
        stdin: Stdin,
        phase: Phase,
        sub_proofs: impl IntoIterator<Item = &'a Proof>,
    ) -> Result<Proof, ProveError> {
        phase.ensure_available()?;
        // A whitelist run to Combine or past it goes to every visible card; the rest prove on card
        // 0 (see `cuda`).
        #[cfg(feature = "cuda")]
        let on_every_card = phase >= Phase::Combine && self.vk_map.is_some();
        #[cfg(feature = "cuda")]
        if on_every_card {
            refuse_poisoned()?;
        }
        let sub_proofs = self.admit_sub_proofs(sub_proofs, phase)?;
        #[cfg(feature = "cuda")]
        if on_every_card {
            self.precheck_claims(&stdin, &sub_proofs, false)?;
            return self.prove_gpu(stdin, phase, &sub_proofs);
        }

        let mut emulated = self.emulate(stdin)?;
        let misaligned = emulated.execution.misaligned_accesses;
        let checked = check_deferred_claims(&emulated.records, &sub_proofs, phase)
            .and_then(|()| self.check_deferred_key(&sub_proofs));
        let proved = match checked {
            Ok(()) => {
                let committed = emulated.execution.committed_bytes;
                self.prove_records(
                    std::mem::take(&mut emulated.records),
                    committed,
                    phase,
                    &sub_proofs,
                )
            }
            Err(refused) => Err(refused),
        };
        // Empty when the prove took the records, and dropped each with its prove job; still full
        // when the claims were refused. Either way this drops what is left and ends the ledger
        // run.
        pico_vm::mle::ledger::drop_records(emulated.records);
        proved.map(|proof| proof.counting(misaligned))
    }

    /// Prove to [`Phase::Wrap`] for the on-chain verifier, and return the gnark inputs with the
    /// wrap circuit's two public inputs.
    ///
    /// Needs `verify_keys(true)`, and without it refuses before anything is emulated, with
    /// [`ProveError::EvmRequiresWhitelist`]: the one on-chain verifier is set up for the circuit
    /// that bakes in the whitelist root. A guest that never commits is refused after emulation,
    /// before proving, with [`ProveError::EvmNoCommittedDigest`], and one that claims sub-proofs
    /// with [`ProveError::SubProofsMissing`]: [`Self::prove_evm_with_sub_proofs`] proves it.
    ///
    /// A `cuda` build proves through the GPU pipeline, as [`Self::prove_to`] does, and the pipeline
    /// emulates while it proves: there a guest that never commits is refused once its compress
    /// proof is made, before the embed proof, unless its program can claim sub-proofs through
    /// `pico-sdk`, when it is emulated and refused first.
    ///
    /// It needs the memory of every visible card, as every run on that pipeline does: set
    /// `CUDA_VISIBLE_DEVICES` to the free ones where cards are shared ([`Self::prove_to`]).
    ///
    /// The history slots that pipeline pinned (`ProverBuilder::gpu_event_pool_size`, by default a
    /// count that follows the host's memory) stay held while the embed proof is made on the host.
    #[cfg(feature = "multi-field-transcript")]
    pub fn prove_evm(&mut self, stdin: Stdin) -> Result<crate::EvmBundle, ProveError> {
        self.prove_evm_with_sub_proofs(stdin, NO_SUB_PROOFS)
    }

    /// [`Self::prove_evm`] for a guest that claims sub-proofs, as
    /// [`Self::prove_to_with_sub_proofs`] is to [`Self::prove_to`]: the same sub-proofs, refused
    /// for the same reasons at the same points. The bundle is the one [`Self::prove_evm`]
    /// returns, on the same wrap circuit, so the Groth16 or PLONK keys of one setup prove it:
    /// its constraints file is the one every run writes, and its two public inputs are this
    /// program's id and its committed digest, with nothing of the sub-proofs.
    #[cfg(feature = "multi-field-transcript")]
    pub fn prove_evm_with_sub_proofs<'a>(
        &mut self,
        stdin: Stdin,
        sub_proofs: impl IntoIterator<Item = &'a Proof>,
    ) -> Result<crate::EvmBundle, ProveError> {
        // The root `prove_outer` bakes into the wrap circuit comes from this map.
        let Some(vk_root) = self.vk_map.as_ref().map(|map| digest_words(&map.root())) else {
            return Err(ProveError::EvmRequiresWhitelist);
        };
        let phase = Phase::Wrap;
        #[cfg(feature = "cuda")]
        refuse_poisoned()?;
        let sub_proofs = self.admit_sub_proofs(sub_proofs, phase)?;

        let proof = self.prove_wrap(stdin, &sub_proofs)?;
        crate::EvmBundle::from_wrap_proof(proof, vk_root)
    }

    /// The [`Phase::Wrap`] proof of [`Self::prove_evm_with_sub_proofs`], for a guest that commits.
    #[cfg(all(feature = "multi-field-transcript", feature = "cuda"))]
    fn prove_wrap(&mut self, stdin: Stdin, sub_proofs: &SubProofs) -> Result<Proof, ProveError> {
        self.precheck_claims(&stdin, sub_proofs, true)?;
        let (run, _) = self.prove_compress_gpu(stdin, sub_proofs)?;
        // The pipeline emulates while it proves, so whether a guest not emulated before it ever
        // committed is read off the compress proof, and before the output is bound to it: bytes the
        // guest wrote and never committed bind to nothing.
        let pvs = &run.proof.0.public_values;
        if binding::recursion_committed_digest(pvs, Phase::Compress)? == [0u8; 32] {
            return Err(ProveError::EvmNoCommittedDigest);
        }
        let proof = self.prove_outer(*run.proof, run.committed, Some(run.chunks), Phase::Wrap)?;
        Ok(proof.counting(run.misaligned_accesses))
    }

    /// The [`Phase::Wrap`] proof of [`Self::prove_evm_with_sub_proofs`], for a guest that commits.
    #[cfg(all(feature = "multi-field-transcript", not(feature = "cuda")))]
    fn prove_wrap(&mut self, stdin: Stdin, sub_proofs: &SubProofs) -> Result<Proof, ProveError> {
        let phase = Phase::Wrap;
        let mut emulated = self.emulate(stdin)?;
        let misaligned = emulated.execution.misaligned_accesses;
        let refused = if binding::commits(&emulated.records) {
            check_deferred_claims(&emulated.records, sub_proofs, phase)
                .and_then(|()| self.check_deferred_key(sub_proofs))
                .err()
        } else {
            Some(ProveError::EvmNoCommittedDigest)
        };
        let proved = match refused {
            None => {
                let committed = emulated.execution.committed_bytes;
                self.prove_records(
                    std::mem::take(&mut emulated.records),
                    committed,
                    phase,
                    sub_proofs,
                )
                .map(|proof| proof.counting(misaligned))
            }
            Some(refused) => Err(refused),
        };
        // Empty when the prove took them; still full when the run was refused before proving.
        // Either way this drops what is left and ends the ledger run.
        pico_vm::mle::ledger::drop_records(emulated.records);
        proved
    }

    /// Refuse, before the GPU pipeline starts on it, a run with an input element that would not
    /// serialize, or whose claims are not its sub-proofs. The claims are refused for the reasons
    /// and by the names the host path has ([`check_deferred_claims`]), and also for two that the
    /// host path meets only in proving ([`ProveError::UnprovableCommits`]): the digest of the
    /// claims committed in two chunks, and a digest of zeros committed after another.
    ///
    /// The pipeline emulates while it proves, so its deferred nodes have to be proved before the
    /// guest's claims are known. So a run given sub-proofs is emulated once here first, and so is a
    /// run given none of a guest whose program can make a claim through `pico-sdk`
    /// ([`binding::has_claim_site`]): that is one more emulation for a run of such a program, and
    /// nothing for a program without a claim site. A guest that makes the ecall with code of its
    /// own is not seen here, and is stopped in the pipeline, at the chunk that commits its claims.
    ///
    /// The records are dropped as they are read, except under
    /// [`ProverBuilder::serial_emulation`], which hands them on once the run is over. Where the
    /// digests differ, a run of at most [`MOST_CYCLES_TO_NAME`] is emulated again and kept whole,
    /// to name what differs; past that the refusal is [`ClaimMismatch::Unnamed`].
    ///
    /// `on_chain` is set for a run that [`Self::prove_evm`] proves: where the guest is emulated
    /// here, one that never commits its output is refused here, and first, as on the host path.
    ///
    /// The emulation is the host path's, with its replay workers, not the pipeline's. Where it
    /// is the first emulation of the process, the emulator's memory pool is built for that
    /// count, one memory a worker and the batch being cut, which on a low-memory host
    /// (`PICO_HOST_MEM`) is more than the four it otherwise starts with; the pool keeps its
    /// size. [`Self::execute_chunked`] does the same in a `cuda` build.
    #[cfg(any(feature = "cuda", test))]
    pub(crate) fn precheck_claims(
        &self,
        stdin: &Stdin,
        sub_proofs: &SubProofs,
        on_chain: bool,
    ) -> Result<(), ProveError> {
        check_stdin(stdin)?;
        if sub_proofs.is_empty() && !self.claim_site {
            return Ok(());
        }
        let mut commits = binding::Commits::default();
        let cycles = {
            let _lease = self.aot_registration.lease()?;
            stream_program(
                self.program.clone(),
                self.opts,
                self.emulation,
                stdin.clone(),
                |record| commits.see(&record),
            )?
            .cycles
        };
        #[cfg(feature = "multi-field-transcript")]
        if on_chain && !commits.output {
            return Err(ProveError::EvmNoCommittedDigest);
        }
        #[cfg(not(feature = "multi-field-transcript"))]
        let _ = on_chain;
        if sub_proofs.is_empty() {
            if let Some(committed) = commits.claims() {
                return Err(ProveError::SubProofsMissing { committed });
            }
        } else {
            if !commits.deferred {
                return Err(ProveError::DeferredDigestNotCommitted {
                    sub_proofs: sub_proofs.roots.len(),
                });
            }
            let expected = digest_words(&sub_proofs.digest);
            if commits.written != expected {
                // What differs is read off the whole run.
                let named = if cycles <= self.most_cycles_to_name {
                    let emulated = self.emulate(stdin.clone())?;
                    let named =
                        check_deferred_claims(&emulated.records, sub_proofs, Phase::Combine);
                    pico_vm::mle::ledger::drop_records(emulated.records);
                    named
                } else {
                    Ok(())
                };
                return Err(refused_for_claims(
                    named,
                    commits.written,
                    expected,
                    sub_proofs.roots.len(),
                ));
            }
        }
        if commits.mismatched {
            return Err(ProveError::UnprovableCommits(
                "a chunk commits a digest that is not the one the run's public values hold for \
                 it: zeros after another, or one of two"
                    .into(),
            ));
        }
        if commits.claiming_chunks > 1 {
            return Err(ProveError::UnprovableCommits(format!(
                "{} chunks of the run each commit the deferred digest, and a proof takes it from \
                 one",
                commits.claiming_chunks
            )));
        }
        Ok(())
    }

    /// Hold the sub-proofs of a run to what a deferred node requires of the proof it verifies,
    /// before anything is emulated, and fold them into the digest their chain ends on. What the
    /// circuit would refuse anyway is refused here, naming the sub-proof and the reason.
    ///
    /// A sub-proof is a [`Proof`], verified when it was made, and is not verified again: this
    /// reads its public values, its key and its mode, and nothing of the proof behind them. The
    /// claim check after the emulation ([`check_deferred_claims`]) reads no more.
    pub(crate) fn admit_sub_proofs<'a>(
        &self,
        sub_proofs: impl IntoIterator<Item = &'a Proof>,
        phase: Phase,
    ) -> Result<SubProofs, ProveError> {
        let sub_proofs: Vec<&Proof> = sub_proofs.into_iter().collect();
        if sub_proofs.is_empty() {
            return Ok(SubProofs::none());
        }
        if phase < Phase::Combine {
            return Err(ProveError::InconsistentOptions(format!(
                "{} sub-proof(s) were given to a run that stops at {phase}: the deferred nodes \
                 that verify them are children of the combine tree, so a proof below \
                 Phase::Combine checks none of the guest's claims",
                sub_proofs.len()
            )));
        }
        let whitelist_root = self.vk_map.as_ref().map(|map| digest_words(&map.root()));
        let mut roots = Vec::with_capacity(sub_proofs.len());
        let mut backed = Vec::with_capacity(sub_proofs.len());
        for (index, sub_proof) in sub_proofs.into_iter().enumerate() {
            let refused = |reason| ProveError::SubProofRefused { index, reason };
            let Payload::Combine(root) = &sub_proof.payload else {
                return Err(refused(SubProofRefusal::NotACombineRoot {
                    phase: sub_proof.phase,
                }));
            };
            if sub_proof.verify_keys != self.verify_keys {
                return Err(refused(SubProofRefusal::OtherMode {
                    sub_proof_verify_keys: sub_proof.verify_keys,
                }));
            }
            let facts = binding::root_facts(&root.0.public_values)
                .filter(|facts| facts.complete)
                .ok_or_else(|| refused(SubProofRefusal::Incomplete))?;
            if let (Some(map), Some(prover)) = (&self.vk_map, whitelist_root) {
                if facts.vk_root != prover {
                    return Err(refused(SubProofRefusal::OtherWhitelistRoot {
                        sub_proof: facts.vk_root,
                        prover,
                    }));
                }
                if map.find(&vk_identity(&root.1)).is_none() {
                    return Err(refused(SubProofRefusal::KeyNotWhitelisted));
                }
            }
            if facts.deferred_proofs_digest != [0; 8] {
                return Err(refused(SubProofRefusal::Defers {
                    digest: facts.deferred_proofs_digest,
                }));
            }
            backed.push(binding::Claim {
                program: facts.program,
                output_digest: binding::recursion_committed_digest(
                    &root.0.public_values,
                    Phase::Combine,
                )?,
            });
            roots.push((**root).clone());
        }
        let digest = chain_digest(&roots)
            .map_err(|e| ProveError::verification(Phase::Combine, format!("{e:#}")))?;
        Ok(SubProofs {
            roots,
            backed,
            digest,
        })
    }

    /// In whitelist mode, hold the deferred node's key to the whitelist: the last check of a run
    /// with sub-proofs before it proves, made once its claims are known to be the sub-proofs.
    ///
    /// The node has one key for every guest and every sub-proof, the whitelist's deferred leaf,
    /// so a whitelist without it is a stale artifact
    /// ([`ProveError::DeferredKeyNotWhitelisted`]) and nothing of this run's. It is found here,
    /// before anything is proved. The node is keygen'd over each sub-proof's layout, which is the
    /// first thing read of a sub-proof beyond its public values; the key stays in the machine for
    /// the run.
    fn check_deferred_key(&mut self, sub_proofs: &SubProofs) -> Result<(), ProveError> {
        let Some(map) = self.vk_map.clone() else {
            return Ok(());
        };
        if sub_proofs.is_empty() {
            return Ok(());
        }
        let deferred = self.deferred_machine();
        let mut node_vks: Vec<Arc<VerifyingKey>> = Vec::new();
        for (proof, vk) in &sub_proofs.roots {
            let layout = extract_recursion_vk_layout(vk, Some(proof));
            let node_vk = deferred.preregister(&layout)?;
            if !node_vks.iter().any(|seen| Arc::ptr_eq(seen, &node_vk)) {
                node_vks.push(node_vk);
            }
        }
        if not_whitelisted(&map, node_vks.iter().map(|vk| &**vk)) > 0 {
            return Err(ProveError::DeferredKeyNotWhitelisted);
        }
        Ok(())
    }

    /// The prover of the deferred nodes, built on first use, with the whitelist when there is
    /// one.
    fn deferred_machine(&mut self) -> &mut DeferredMachine {
        let (riscv_vm_vk, verify_keys) = (&self.riscv_vm_vk, self.verify_keys);
        let deferred = self.deferred.get_or_insert_with(|| {
            DeferredMachine::new(
                recursion_params_with_128_bits_security(),
                riscv_vm_vk.clone(),
                verify_keys,
            )
        });
        if let Some(map) = &self.vk_map {
            deferred.set_vk_map(Arc::clone(map));
        }
        deferred
    }

    /// One deferred node per sub-proof, in the order given, each verified: the children of the
    /// tree that go between the global LogUp's nodes and the chunks' leaves. The node's key was
    /// held against the whitelist before the run proved anything ([`Self::check_deferred_key`]).
    fn prove_deferred_nodes(
        &mut self,
        sub_proofs: &SubProofs,
    ) -> Result<Vec<ProofWithVk>, ProveError> {
        let phase = Phase::Combine;
        let deferred = self.deferred_machine();
        let (nodes, digest) = deferred
            .prove_chain(&sub_proofs.roots)
            .map_err(|e| ProveError::proving(phase, format!("{e:#}")))?;
        for node in &nodes {
            deferred
                .verify(node)
                .map_err(|e| ProveError::verification(phase, format!("{e:#}")))?;
        }
        // The leaves were proved carrying the digest the sub-proofs fold to; the nodes must end
        // their chain on it.
        if digest != sub_proofs.digest {
            return Err(ProveError::verification(
                phase,
                "the deferred nodes' chain does not end on the digest the sub-proofs fold to",
            ));
        }
        Ok(nodes)
    }

    pub(crate) fn emulate(&self, stdin: Stdin) -> Result<Emulation, ProveError> {
        // The records are all made by the time it returns.
        let _lease = self.aot_registration.lease()?;
        emulate_program(self.program.clone(), self.opts, self.emulation, stdin)
    }

    /// Bound each machine's recursion keys (see [`MAX_RETAINED_KEYS`]) before this run adds its
    /// own. Convert keys are kept in order of last use, so trimming the front drops the least
    /// recently used.
    fn bound_key_caches(&mut self) {
        let convert_bound = if self.verify_keys {
            MAX_RETAINED_WHITELIST_CONVERT_KEYS
        } else {
            MAX_RETAINED_KEYS
        };
        if let Some(convert) = &mut self.convert {
            let excess = convert.pks.len().saturating_sub(convert_bound);
            convert.pks.drain(..excess);
        }
        if !self.verify_keys && self.combine.num_distinct_shapes() > MAX_RETAINED_KEYS {
            self.combine =
                combine_machine(self.riscv_vm_vk.clone(), self.verify_keys, self.concurrency);
        }
        if self
            .compress
            .as_ref()
            .is_some_and(|compress| compress.num_distinct_shapes() > MAX_RETAINED_KEYS)
        {
            self.compress = None;
            #[cfg(feature = "cuda")]
            {
                self.gpu_compress = None;
            }
        }
        #[cfg(feature = "multi-field-transcript")]
        if self
            .embed
            .as_ref()
            .is_some_and(|embed| embed.num_distinct_shapes() > MAX_RETAINED_KEYS)
        {
            self.embed = None;
        }
        // One key per sub-proof layout: one in whitelist mode, where every sub-proof is a
        // combine-tier root, and outside it as many as the sub-proofs' roots have shapes.
        if self
            .deferred
            .as_ref()
            .is_some_and(|deferred| deferred.num_distinct_shapes() > MAX_RETAINED_KEYS)
        {
            self.deferred = None;
        }
    }

    /// Takes the records: the riscv prove uses each without a copy and drops it when that chunk's
    /// prove job is done with it, so no record is held into the recursion phases.
    ///
    /// `sub_proofs` are the run's admitted sub-proofs ([`Self::admit_sub_proofs`]), whose claims
    /// the caller has held against the records ([`check_deferred_claims`]); [`SubProofs::none`]
    /// for a run that defers nothing.
    pub(crate) fn prove_records(
        &mut self,
        records: Vec<EmulationRecord>,
        committed: Vec<u8>,
        phase: Phase,
        sub_proofs: &SubProofs,
    ) -> Result<Proof, ProveError> {
        #[cfg(test)]
        {
            self.runs_proved += 1;
        }
        check_chips_provable(&records)?;
        self.riscv.check_chunk_shapes(&records)?;
        let bundle = self
            .riscv
            .prove_owned(records)
            .map_err(|e| ProveError::proving(Phase::Riscv, e.to_string()))?;
        self.riscv
            .verify(&bundle)
            .map_err(|e| ProveError::verification(Phase::Riscv, e.to_string()))?;
        binding::ensure_exit_code_zero(binding::public_values(&bundle.chunk_proofs))?;

        if phase == Phase::Riscv {
            return self.stopped_at_riscv(bundle, committed);
        }
        #[cfg(test)]
        self.keep_earlier(|this| this.stopped_at_riscv(bundle.clone(), committed.clone()))?;
        let chunk_count = Some(bundle.chunk_proofs.len());

        let RiscvProof {
            vk: riscv_vk,
            chunk_proofs: riscv_proofs,
            global: riscv_global,
        } = bundle;
        self.bound_key_caches();
        let vk_map = self.vk_map.clone();
        // `new` keygens one circuit per distinct RISC-V proof layout and `register_layouts` only
        // the layouts not yet keyed. The RISC-V key cannot have moved — it is this prover's own,
        // keygen'd once in `build`.
        let kept = self.convert.as_ref().map_or(0, |convert| convert.pks.len());
        let convert = match &mut self.convert {
            Some(convert) => {
                convert
                    .register_layouts(&riscv_proofs)
                    .map_err(|e| ProveError::proving(Phase::Convert, e.to_string()))?;
                convert
            }
            none => none.insert(
                ConvertMachine::new(
                    riscv_vk,
                    self.riscv_vm_vk.clone(),
                    &riscv_proofs,
                    recursion_params_with_128_bits_security(),
                    self.verify_keys,
                )
                .map_err(|e| ProveError::proving(Phase::Convert, e.to_string()))?,
            ),
        };

        // The leaves are proved as many at once as the chunks were.
        convert.set_concurrency(self.concurrency);
        // Every leaf carries the value the deferred nodes' chain ends on: zero without
        // sub-proofs. The machine is kept across runs and keeps what it was last given, so each
        // run states its own, the zero included.
        convert.set_final_deferred_digest(sub_proofs.digest);

        if let Some(map) = &vk_map {
            // Checked before anything is proved under the new keys. They are dropped again, so a
            // later run that does not need the missing shape is not refused for it.
            let missing = not_whitelisted(map, convert.pks[kept..].iter().map(|entry| &*entry.3));
            if missing > 0 {
                convert.pks.truncate(kept);
                return Err(ProveError::KeyNotWhitelisted {
                    phase: Phase::Convert,
                    missing,
                });
            }
            // Every recursion proof witnesses the whitelist root, so it must be set before any of
            // them is proved.
            convert
                .set_vk_root(map.root())
                .map_err(|e| ProveError::proving(Phase::Convert, e.to_string()))?;
        }

        let convert_proofs = convert
            .prove_with_vks(&riscv_proofs)
            .map_err(|e| ProveError::proving(Phase::Convert, format!("{e:#}")))?;
        // The keys this prove used move to the end, so `pks` runs from least to most recently used.
        let (older, used): (Vec<_>, Vec<_>) = std::mem::take(&mut convert.pks)
            .into_iter()
            .partition(|entry| {
                !convert_proofs
                    .iter()
                    .any(|(_, vk)| Arc::ptr_eq(vk, &entry.3))
            });
        convert.pks = older;
        convert.pks.extend(used);
        for (proof, vk) in &convert_proofs {
            convert
                .engine
                .verify(&**vk, proof)
                .map_err(|e| ProveError::verification(Phase::Convert, format!("{e:?}")))?;
        }

        if phase == Phase::Convert {
            let digest = binding::recursion_committed_digest_over(
                convert_proofs
                    .iter()
                    .map(|(p, _)| p.public_values.as_slice()),
                Phase::Convert,
            )?;
            let bound = binding::rebind(committed, digest)?;
            let shapes = Some(convert.pks.len());
            return Ok(self.finish(
                phase,
                bound,
                chunk_count,
                shapes,
                Payload::Convert(convert_proofs),
            ));
        }

        if let Some(map) = vk_map {
            // One node key stands for the whitelist's combine leaves before any node is proved:
            // every node key comes from the same circuit and tier, so an artifact that does not
            // match this binary's combine machinery is refused here, with an error, rather than in
            // a node's witness. The tree keygens each other node key the first time it needs it.
            let bootstrap = self.combine.bootstrap_node_vk(&convert.pks[0].3)?;
            let missing = not_whitelisted(&map, std::iter::once(&*bootstrap));
            if missing > 0 {
                return Err(ProveError::KeyNotWhitelisted {
                    phase: Phase::Combine,
                    missing,
                });
            }
            self.combine.set_vk_map(map);
        }

        // The global LogUp's nodes lead the tree: the image node, then the group nodes. They
        // wrap the second phase of the RISC-V proof, verified above with the chunk proofs.
        let vk_root = self.vk_map.as_ref().map(|map| map.root());
        let global_logup_nodes = self.global_logup_nodes.get_or_insert_with(|| {
            GlobalLogUpNodeMachine::new(
                recursion_params_with_128_bits_security(),
                &self.riscv.vk().inner.params,
                self.verify_keys,
            )
        });
        if let Some(root) = vk_root {
            global_logup_nodes.set_vk_root(root);
        }
        let mut leaves = global_logup_nodes
            .prove(
                &self.riscv_vm_vk,
                &riscv_proofs,
                &riscv_global,
                // The deferred chain's start: these nodes come before any deferred node.
                Default::default(),
            )
            .map_err(|e| ProveError::proving(Phase::Combine, format!("{e:#}")))?;
        if let Some(map) = &self.vk_map {
            let missing = not_whitelisted(map, leaves.iter().map(|(_, vk)| &**vk));
            if missing > 0 {
                return Err(ProveError::KeyNotWhitelisted {
                    phase: Phase::Combine,
                    missing,
                });
            }
        }
        // The deferred nodes follow, in the order of the guest's claims, and advance the chain
        // from zero to the value the leaves carry.
        if !sub_proofs.is_empty() {
            leaves.extend(self.prove_deferred_nodes(sub_proofs)?);
        }
        leaves.extend(convert_proofs);
        let root = self
            .combine
            .prove_tree(leaves)
            .map_err(|e| ProveError::proving(Phase::Combine, format!("{e:#}")))?;
        self.combine
            .verify(&root)
            .map_err(|e| ProveError::verification(Phase::Combine, format!("{e:#}")))?;

        if phase == Phase::Combine {
            return self.stopped_at_combine(root, committed, chunk_count);
        }
        #[cfg(test)]
        self.keep_earlier(|this| {
            this.stopped_at_combine(root.clone(), committed.clone(), chunk_count)
        })?;
        // The chain goes on through compress: its proof is the one handed out, and embed's child.
        let (compress, shapes) = self.compress_root(root)?;
        if phase == Phase::Compress {
            return self.compress_proof(Box::new(compress), committed, chunk_count, Some(shapes));
        }

        self.prove_outer(compress, committed, chunk_count, phase)
    }

    /// The complete root re-proved under the inner config at the compress preset, and verified: the
    /// final compression layer, the proof that is handed out, and embed's child.
    ///
    /// In whitelist mode the compress key is looked up in the whitelist before anything is proved
    /// (its leaf is the last): the key is keygen'd once (`keygen_for` keeps it; a
    /// `cuda` build also keygens it on the device to prove) and a stale artifact is refused as
    /// [`ProveError::KeyNotWhitelisted`] rather than answered with a proof no apex accepts. The
    /// circuit re-runs the root's membership check in-circuit.
    ///
    /// Returns the verified proof and the number of compress shapes keygen'd so far.
    fn compress_root(&mut self, root: ProofWithVk) -> Result<(ProofWithVk, usize), ProveError> {
        let (riscv_vm_vk, verify_keys) = (&self.riscv_vm_vk, self.verify_keys);
        let compress = self.compress.get_or_insert_with(|| {
            CompressMachine::new(
                compress_params_with_128_bits_security(),
                riscv_vm_vk.clone(),
                verify_keys,
            )
        });
        if let Some(map) = &self.vk_map {
            compress.set_vk_map(Arc::clone(map));
            let layout = extract_recursion_vk_layout(&root.1, Some(&root.0));
            let vk = compress.preregister(&layout)?;
            let missing = not_whitelisted(map, std::iter::once(&*vk));
            if missing > 0 {
                return Err(ProveError::KeyNotWhitelisted {
                    phase: Phase::Compress,
                    missing,
                });
            }
        }
        #[cfg(not(feature = "cuda"))]
        let proof = compress
            .prove(root)
            .map_err(|e| ProveError::proving(Phase::Compress, format!("{e:#}")))?;
        // A `cuda` build proves on the GPU machine, as the GPU pipeline does: the CPU machine would
        // hand the GPU engine a merged-preprocessed key, which it cannot take. The CPU machine
        // keygens the same layout's key and accepts the proof.
        #[cfg(feature = "cuda")]
        let proof = {
            // Card 0, where `build` set up the pool: a GPU pipeline run that panicked while setting
            // up another card can leave this thread bound to it.
            pico_vm::mle::cuda_mle::runtime::context::set_device(0)
                .map_err(|e| ProveError::Gpu(format!("cannot bind card 0: {e:?}")))?;
            let gpu = self.gpu_compress.get_or_insert_with(|| {
                pico_vm::mle::machine::compress::GpuCompressMachine::new(
                    compress_params_with_128_bits_security(),
                    verify_keys,
                )
            });
            if let Some(map) = &self.vk_map {
                gpu.set_vk_map(Arc::clone(map));
            }
            let proved = gpu
                .prove(&root)
                .map_err(|e| ProveError::proving(Phase::Compress, format!("{e:#}")))?;
            // Verified below under the key the CPU machine keygens, and handed on with that key.
            let vk = compress.preregister(&proved.root_layout)?;
            (proved.proof.0, vk)
        };
        compress
            .verify(&proof)
            .map_err(|e| ProveError::verification(Phase::Compress, format!("{e:#}")))?;
        Ok((proof, compress.num_distinct_shapes()))
    }

    #[cfg(not(feature = "multi-field-transcript"))]
    fn prove_outer(
        &mut self,
        _compress: ProofWithVk,
        _committed: Vec<u8>,
        _chunk_count: Option<usize>,
        phase: Phase,
    ) -> Result<Proof, ProveError> {
        Err(ProveError::FeatureMissing {
            phase,
            feature: "multi-field-transcript",
        })
    }

    /// Embed over the verified compress proof, verified, then for [`Phase::Wrap`] the wrap circuit
    /// and witness built from the embed proof.
    #[cfg(feature = "multi-field-transcript")]
    fn prove_outer(
        &mut self,
        compress: ProofWithVk,
        committed: Vec<u8>,
        chunk_count: Option<usize>,
        phase: Phase,
    ) -> Result<Proof, ProveError> {
        use pico_vm::mle::machine::{
            embed::EmbedMachine,
            wrap::{build_wrap_artifacts, VkRootPin},
        };

        let (riscv_vm_vk, verify_keys) = (&self.riscv_vm_vk, self.verify_keys);
        let embed = self.embed.get_or_insert_with(|| {
            EmbedMachine::new(
                pico_mle_core::config::embed_params_with_128_bits_security(),
                riscv_vm_vk.clone(),
                verify_keys,
            )
        });
        if let Some(map) = &self.vk_map {
            embed.set_vk_map(Arc::clone(map));
        }
        let embed_proof = embed
            .prove(compress)
            .map_err(|e| ProveError::proving(Phase::Embed, format!("{e:#}")))?;
        embed
            .verify(&embed_proof)
            .map_err(|e| ProveError::verification(Phase::Embed, format!("{e:#}")))?;

        let digest =
            binding::recursion_committed_digest(&embed_proof.0.public_values, Phase::Embed)?;
        let bound = binding::rebind(committed, digest)?;
        let shapes = Some(embed.num_distinct_shapes());

        if phase == Phase::Embed {
            return Ok(self.finish(
                phase,
                bound,
                chunk_count,
                shapes,
                Payload::Embed(embed_proof),
            ));
        }

        // Whitelist mode pins its root into the circuit. Outside it the wrap pins no root and is
        // for testing only: `prove_evm` refuses it.
        let vk_root = match &self.vk_map {
            Some(map) => VkRootPin::Trusted(map.root()),
            None => VkRootPin::DevUnpinned,
        };
        let artifacts = build_wrap_artifacts(&embed_proof, vk_root)
            .map_err(|e| ProveError::proving(Phase::Wrap, format!("{e:#}")))?;
        Ok(self.finish(
            phase,
            bound,
            chunk_count,
            shapes,
            Payload::Wrap {
                embed: embed_proof,
                artifacts: Box::new(artifacts),
            },
        ))
    }

    /// The proof of a run that stops at RISC-V.
    fn stopped_at_riscv(
        &self,
        bundle: RiscvProof,
        committed: Vec<u8>,
    ) -> Result<Proof, ProveError> {
        self.riscv_proof(bundle, committed, Some(1))
    }

    /// The proof of a run that stops at Combine, around its verified `root`.
    fn stopped_at_combine(
        &self,
        root: ProofWithVk,
        committed: Vec<u8>,
        chunk_count: Option<usize>,
    ) -> Result<Proof, ProveError> {
        let shapes = Some(self.combine.num_distinct_shapes());
        self.combine_proof(Box::new(root), committed, chunk_count, shapes)
    }

    /// A verified RISC-V bundle as a [`Proof`], once `committed` is bound to it.
    fn riscv_proof(
        &self,
        bundle: RiscvProof,
        committed: Vec<u8>,
        distinct_shapes: Option<usize>,
    ) -> Result<Proof, ProveError> {
        let digest = binding::riscv_committed_digest(&bundle.chunk_proofs)?;
        let bound = binding::rebind(committed, digest)?;
        let chunk_count = Some(bundle.chunk_proofs.len());
        Ok(self.finish(
            Phase::Riscv,
            bound,
            chunk_count,
            distinct_shapes,
            Payload::Riscv(Box::new(bundle)),
        ))
    }

    /// A verified compress proof as a [`Proof`], once `committed` is bound to it. The compress
    /// proof carries the root's public values unchanged, so the digest is read the same way.
    fn compress_proof(
        &self,
        compress: Box<ProofWithVk>,
        committed: Vec<u8>,
        chunk_count: Option<usize>,
        distinct_shapes: Option<usize>,
    ) -> Result<Proof, ProveError> {
        let digest =
            binding::recursion_committed_digest(&compress.0.public_values, Phase::Compress)?;
        let bound = binding::rebind(committed, digest)?;
        Ok(self.finish(
            Phase::Compress,
            bound,
            chunk_count,
            distinct_shapes,
            Payload::Compress(compress),
        ))
    }

    /// A run in whitelist mode to [`Phase::Combine`] or past it: the root on every visible GPU,
    /// then the later layers over it, as the CPU path proves them.
    #[cfg(feature = "cuda")]
    fn prove_gpu(
        &mut self,
        stdin: Stdin,
        phase: Phase,
        sub_proofs: &SubProofs,
    ) -> Result<Proof, ProveError> {
        if phase == Phase::Combine {
            let run = self.prove_root_gpu(stdin, sub_proofs)?;
            let proof = self.combine_proof(run.proof, run.committed, Some(run.chunks), None)?;
            return Ok(proof.counting(run.misaligned_accesses));
        }
        let (run, shapes) = self.prove_compress_gpu(stdin, sub_proofs)?;
        let chunk_count = Some(run.chunks);
        let proof = if phase == Phase::Compress {
            self.compress_proof(run.proof, run.committed, chunk_count, Some(shapes))?
        } else {
            self.prove_outer(*run.proof, run.committed, chunk_count, phase)?
        };
        Ok(proof.counting(run.misaligned_accesses))
    }

    /// The compress proof over the root of [`Self::prove_root_gpu`], and the number of compress
    /// shapes keygen'd so far.
    #[cfg(feature = "cuda")]
    fn prove_compress_gpu(
        &mut self,
        stdin: Stdin,
        sub_proofs: &SubProofs,
    ) -> Result<(GpuRun, usize), ProveError> {
        let run = self.prove_root_gpu(stdin, sub_proofs)?;
        #[cfg(test)]
        self.keep_earlier(|this| {
            this.combine_proof(
                run.proof.clone(),
                run.committed.clone(),
                Some(run.chunks),
                None,
            )
        })?;
        let (compress, shapes) = self.compress_root(*run.proof)?;
        self.bound_key_caches();
        let run = GpuRun {
            proof: Box::new(compress),
            ..run
        };
        Ok((run, shapes))
    }

    /// The complete root on every visible GPU, in whitelist mode, and what its run reports. The
    /// root is verified by the GPU pipeline and again here, by the checks
    /// [`Self::verify_artifact`] runs on a loaded root.
    ///
    /// The caller has held the guest's claims against `sub_proofs` ([`Self::precheck_claims`]).
    #[cfg(feature = "cuda")]
    fn prove_root_gpu(
        &mut self,
        stdin: Stdin,
        sub_proofs: &SubProofs,
    ) -> Result<GpuRun, ProveError> {
        use pico_mle_core::codec::Decode;

        let deferred = if sub_proofs.is_empty() {
            None
        } else {
            self.check_deferred_key(sub_proofs)?;
            Some(distributed_vm::mle::DeferredSubProofs {
                roots: sub_proofs.roots.clone(),
                digest: sub_proofs.digest,
            })
        };
        #[cfg(test)]
        {
            self.pipeline_runs += 1;
        }
        let Some(vk_map) = &self.vk_map else {
            return Err(ProveError::WhitelistModeRequired {
                what: "GPU proving",
            });
        };
        let program = distributed_vm::mle::embed::EmbeddedProgram {
            elf: Arc::clone(&self.elf),
            whitelist: Arc::clone(vk_map),
            trusted_root: vk_map.root(),
            // The chunk size, and so the program id, stay this prover's.
            emulator_opts: match self.emulation {
                EmulationPath::Pipeline {
                    snapshot_main,
                    replay_workers,
                    ..
                } => EmulatorOpts {
                    snapshot_main,
                    replay_workers,
                    ..self.opts
                },
                EmulationPath::Serial => self.opts,
            },
            event_pool_size: self.gpu_event_pool_size,
            emulation_workers: self.gpu_emulation_workers,
            // The embedded run proves at the whitelist height, which `build` holds a whitelist
            // prover to, so these keys are the run's.
            riscv: {
                assert_eq!(self.log_stacked_height, WHITELIST_LOG_STACKED_HEIGHT);
                Some(Arc::clone(&self.riscv))
            },
        };
        // Emulation runs alongside the cards, for the whole call.
        let _lease = self.aot_registration.lease()?;
        let out = distributed_vm::mle::embed::prove(program, stdin.into_emulator_stdin(), deferred)
            .map_err(|e| ProveError::from_embed(e, sub_proofs.roots.len()))?;

        let root_vk = out
            .root
            .root_vk
            .ok_or_else(|| ProveError::Gpu("whitelist root exported without its vk".into()))?;
        let proof = crate::types::InnerProof::decode_from_bytes(&out.root.proof)
            .map_err(|e| ProveError::Gpu(format!("cannot decode the root proof: {e}")))?;
        let vk: VerifyingKey = bincode::deserialize(&root_vk)
            .map_err(|e| ProveError::Gpu(format!("cannot decode the root vk: {e}")))?;
        let root: Box<ProofWithVk> = Box::new((proof, Arc::new(vk)));

        self.verify_root(&root)?;
        Ok(GpuRun {
            proof: root,
            committed: out.committed,
            chunks: out.chunks,
            misaligned_accesses: out.misaligned_accesses,
        })
    }

    /// A root this prover did not just prove on the CPU: it must be complete, then pass the apex
    /// or, without a whitelist, the combine machine that keygen'd its shape.
    fn verify_root(&self, root: &ProofWithVk) -> Result<(), ProveError> {
        let phase = Phase::Combine;
        if !binding::is_complete_root(&root.0.public_values) {
            return Err(ProveError::Incomplete);
        }
        match &self.apex {
            // The whitelist authenticates the supplied key by membership, which is what lets a
            // machine that keygen'd nothing accept this proof.
            Some(apex) => apex
                .verify(root)
                .map_err(|e| ProveError::verification(phase, format!("{e:#}"))),
            // Otherwise only the machine that keygen'd the shape can select an honest key for it.
            // Deriving one from the file would be letting the file choose the circuit it is
            // checked against.
            None => {
                if self.combine.honest_root_vk(&root.1).is_none() {
                    return Err(ProveError::WhitelistRequired { phase });
                }
                self.combine
                    .verify(root)
                    .map_err(|e| ProveError::verification(phase, format!("{e:#}")))
            }
        }
    }

    /// A verified combine root as a [`Proof`], once `committed` is bound to it.
    fn combine_proof(
        &self,
        root: Box<ProofWithVk>,
        committed: Vec<u8>,
        chunk_count: Option<usize>,
        distinct_shapes: Option<usize>,
    ) -> Result<Proof, ProveError> {
        let digest = binding::recursion_committed_digest(&root.0.public_values, Phase::Combine)?;
        let bound = binding::rebind(committed, digest)?;
        Ok(self.finish(
            Phase::Combine,
            bound,
            chunk_count,
            distinct_shapes,
            Payload::Combine(root),
        ))
    }

    /// Takes the output as [`binding::Bound`], so no path reaches a [`Proof`] without rebinding.
    fn finish(
        &self,
        phase: Phase,
        bound: binding::Bound,
        chunk_count: Option<usize>,
        distinct_shapes: Option<usize>,
        payload: Payload,
    ) -> Proof {
        let (committed, committed_value_digest) = bound.into_parts();
        Proof {
            phase,
            program_id: self.program_id,
            log_stacked_height: self.log_stacked_height,
            verify_keys: self.verify_keys,
            committed,
            committed_value_digest,
            chunk_count,
            distinct_shapes,
            misaligned_accesses: None,
            payload,
        }
    }

    /// The entry point for a proof of this prover's own program loaded from a file. A root of
    /// another program, kept to be claimed, goes through [`Self::verify_sub_proof`].
    ///
    /// Checks, in order: the operating point, the program identity, then a phase-specific
    /// verification, then the SHA-256 rebinding of the stored output bytes. Only then does a
    /// [`Proof`] exist, so the bytes cannot be read before the proof that covers them is verified.
    /// The operating point goes first because the program identity moves with it: a file proved at
    /// another height would otherwise be reported as another program.
    ///
    /// | phase | what this does | what the committed bytes are then bound to |
    /// |---|---|---|
    /// | [`Phase::Riscv`] | verifies against keys derived from **this prover's** ELF — sound in a fresh process — then refuses any chunk whose public values carry an exit code other than 0, with [`ProveError::NonZeroExitCode`] | a set of chunks, each proved and each carrying exit code 0 in its public values, whose cross-chunk events balance against the program's memory image. Whether they form one run that reached its halt is what [`Proof::binds_complete_execution`] reports, and it is false here |
    /// | [`Phase::Combine`] | verifies against the pinned whitelist, or against the shapes this prover keygen'd while proving and still retains; with neither, [`ProveError::WhitelistRequired`] | one complete execution: the root carries `flag_complete`, so the in-circuit continuity and halting asserts ran |
    /// | [`Phase::Compress`] | verifies against the pinned whitelist (the compress key is a whitelist leaf, checked by the apex under the compress preset), or against the compress shape this prover keygen'd while proving and still retains; with neither, [`ProveError::WhitelistRequired`] | the same complete execution as the root it re-proves: the public values are the root's, unchanged |
    ///
    /// The artifact's own verifying key is never compiled into a verifier circuit, and its child
    /// layouts are not stored at all. A file that cannot be answered for is refused by name rather
    /// than answered with something that resembles verification.
    pub fn verify_artifact(&self, artifact: ProofArtifact) -> Result<Proof, ProveError> {
        if artifact.log_stacked_height != self.log_stacked_height
            || artifact.verify_keys != self.verify_keys
        {
            return Err(ProveError::OperatingPointMismatch {
                expected_log_stacked_height: self.log_stacked_height,
                found_log_stacked_height: artifact.log_stacked_height,
                expected_verify_keys: self.verify_keys,
                found_verify_keys: artifact.verify_keys,
            });
        }
        if artifact.program_id != self.program_id {
            return Err(ProveError::ProgramMismatch {
                expected: self.program_id,
                found: artifact.program_id,
            });
        }

        let phase = artifact.phase();
        let ProofArtifact {
            committed, payload, ..
        } = artifact;

        match payload {
            LoadedPayload::Riscv(bundle) => {
                riscv::verify_riscv(
                    &bundle,
                    self.expected_vk_pre_hash,
                    &self.expected_app_commits,
                    &self.program_identity,
                )
                .map_err(|e| ProveError::verification(phase, e.to_string()))?;
                binding::ensure_exit_code_zero(binding::public_values(&bundle.chunk_proofs))?;
                self.riscv_proof(*bundle, committed, None)
            }
            LoadedPayload::Combine(root) => {
                self.verify_root(&root)?;
                self.combine_proof(root, committed, None, None)
            }
            LoadedPayload::Compress(compress) => {
                if !binding::is_complete_root(&compress.0.public_values) {
                    return Err(ProveError::Incomplete);
                }
                match &self.apex {
                    // The compress key is a whitelist leaf, so membership authenticates it as it
                    // does a root's: a machine that keygen'd nothing accepts the proof.
                    Some(apex) => apex
                        .verify_compress(&compress)
                        .map_err(|e| ProveError::verification(phase, format!("{e:#}")))?,
                    // Otherwise only the machine that keygen'd the compress shape can select an
                    // honest key for it.
                    None => {
                        let Some(machine) = self
                            .compress
                            .as_ref()
                            .filter(|machine| machine.honest_compress_vk(&compress.1).is_some())
                        else {
                            return Err(ProveError::WhitelistRequired { phase });
                        };
                        machine
                            .verify(&compress)
                            .map_err(|e| ProveError::verification(phase, format!("{e:#}")))?
                    }
                }
                self.compress_proof(compress, committed, None, None)
            }
        }
    }

    /// A complete combine root of **another program**, loaded from a file, as a [`Proof`]: what
    /// [`Self::prove_to_with_sub_proofs`] takes as a sub-proof, for a caller that keeps the roots
    /// of its sub-programs in files ([`Proof::write`]) from one run to the next. Whitelist mode
    /// only, and nothing of the sub-program is needed, neither its ELF nor a prover for it.
    ///
    /// Nothing in the file is trusted. The root is verified against this prover's pinned
    /// whitelist as [`Self::verify_artifact`] verifies one of its own program: its key must be a
    /// member, the proof must verify under it, be complete and carry this whitelist's root. The
    /// program it attests to is then read off the verified proof, and the file is refused unless
    /// it names that program; the stored bytes are refused unless they hash to the digest the
    /// proof commits to. So [`Proof::program_id`] and [`Proof::committed`] of the result are the
    /// proof's, and a caller compares them with the sub-program and the output it expects.
    ///
    /// Refused by name: a prover outside whitelist mode ([`ProveError::WhitelistRequired`]), a
    /// file made at another operating point ([`ProveError::OperatingPointMismatch`]), and a file
    /// that holds anything but a combine root ([`ProveError::SubProofRefused`]). Whether the
    /// result can back a claim is decided where it is used, by the rules of
    /// [`Self::prove_to_with_sub_proofs`]. [`Self::verify_sub_proof_v3`] takes a root kept as a v3
    /// envelope instead.
    pub fn verify_sub_proof(&self, artifact: ProofArtifact) -> Result<Proof, ProveError> {
        let phase = Phase::Combine;
        let Some(apex) = &self.apex else {
            return Err(ProveError::WhitelistRequired { phase });
        };
        if artifact.log_stacked_height != self.log_stacked_height
            || artifact.verify_keys != self.verify_keys
        {
            return Err(ProveError::OperatingPointMismatch {
                expected_log_stacked_height: self.log_stacked_height,
                found_log_stacked_height: artifact.log_stacked_height,
                expected_verify_keys: self.verify_keys,
                found_verify_keys: artifact.verify_keys,
            });
        }
        let found = artifact.phase();
        let ProofArtifact {
            program_id: named,
            committed,
            payload,
            ..
        } = artifact;
        let LoadedPayload::Combine(root) = payload else {
            return Err(ProveError::SubProofRefused {
                index: 0,
                reason: SubProofRefusal::NotACombineRoot { phase: found },
            });
        };
        let proof = self.verified_root_of_any_program(apex, root, committed)?;
        if proof.program_id != named {
            return Err(ProveError::verification(
                phase,
                format!(
                    "the file names the program {named}, and the root in it attests to {}",
                    proof.program_id
                ),
            ));
        }
        Ok(proof)
    }

    /// [`Self::verify_sub_proof`] for a root kept as [`Proof::export_v3`] gives it: the v3
    /// envelope and the committed bytes. The envelope names no program, so there is no claim of
    /// the file's to hold the root to: [`Proof::program_id`] of the result is the program the
    /// verified root attests to, for the caller to compare with the one it expects.
    ///
    /// An envelope is of whitelist mode by construction, and carries only a combine root; one
    /// that does not decode is refused with [`ProveError::Format`].
    pub fn verify_sub_proof_v3(
        &self,
        envelope: &[u8],
        committed: Vec<u8>,
    ) -> Result<Proof, ProveError> {
        let Some(apex) = &self.apex else {
            return Err(ProveError::WhitelistRequired {
                phase: Phase::Combine,
            });
        };
        let root = pico_verifier::envelope::decode_root_proof_v3(envelope)
            .map_err(|e| ProveError::Format(format!("cannot decode the v3 envelope: {e}")))?;
        self.verified_root_of_any_program(apex, Box::new(root), committed)
    }

    /// A combine root of any program, read from outside, as a [`Proof`]: complete, verified by
    /// `apex` in every respect but the program it pins, with `committed` bound to it by hash.
    /// The program is the one the verified root attests to.
    fn verified_root_of_any_program(
        &self,
        apex: &MleApexVerifier,
        root: Box<ProofWithVk>,
        committed: Vec<u8>,
    ) -> Result<Proof, ProveError> {
        let phase = Phase::Combine;
        if !binding::is_complete_root(&root.0.public_values) {
            return Err(ProveError::Incomplete);
        }
        // Every check of the apex but the one that pins this prover's own program: the program
        // is whichever the verified root attests to.
        let program_id = apex
            .verify_any_program(&root)
            .map(|digest| ProgramId(digest_words(&digest)))
            .map_err(|e| ProveError::verification(phase, format!("{e:#}")))?;
        let digest = binding::recursion_committed_digest(&root.0.public_values, phase)?;
        let (committed, committed_value_digest) = binding::rebind(committed, digest)?.into_parts();
        Ok(Proof {
            phase,
            program_id,
            log_stacked_height: self.log_stacked_height,
            verify_keys: self.verify_keys,
            committed,
            committed_value_digest,
            chunk_count: None,
            distinct_shapes: None,
            misaligned_accesses: None,
            payload: Payload::Combine(root),
        })
    }
}

/// The sub-proofs of a run that claims none.
const NO_SUB_PROOFS: [&Proof; 0] = [];

/// The sub-proofs of one run, admitted ([`Prover::admit_sub_proofs`]): the roots, each of which a
/// deferred node verifies, in the order of the guest's claims, and the digest their chain ends
/// on. Empty, with the zero digest, for a run that defers nothing.
pub(crate) struct SubProofs {
    roots: Vec<ProofWithVk>,
    /// The claim each root backs: the program it attests to and the digest of its output.
    backed: Vec<binding::Claim>,
    digest: [Kb; 8],
}

impl SubProofs {
    /// Of a run that defers nothing: no node, and the chain stays at zero.
    pub(crate) fn none() -> Self {
        Self {
            roots: Vec::new(),
            backed: Vec::new(),
            digest: Default::default(),
        }
    }

    fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
}

/// Hold the deferred digest the guest committed against the sub-proofs the run was given, once the
/// run is emulated and before anything is proved.
///
/// The root closes only if the two agree: it requires the chain the deferred nodes build, from
/// zero, to end on the guest's digest. So the comparison made here is the root's own, and a run it
/// refuses could only have failed there, after every chunk was proved. It is made for a run that
/// reaches the root; below [`Phase::Combine`] no proof reads the deferred digest.
///
/// A run given sub-proofs whose guest committed no digest is refused by name: its proof would
/// carry the zero digest and check no claim, whatever the guest called.
fn check_deferred_claims(
    records: &[EmulationRecord],
    sub_proofs: &SubProofs,
    phase: Phase,
) -> Result<(), ProveError> {
    if phase < Phase::Combine {
        return Ok(());
    }
    let written = binding::deferred_digest_written(records);
    let given = sub_proofs.roots.len();
    if given == 0 {
        // A guest that claims nothing wrote zero, which is every run but a deferring one; the
        // events are read only for a guest that wrote a digest. Words no chunk committed in
        // full bind nothing, and such a run is left to the proof: a guest that never commits
        // them proves, with its claims unchecked, and one that commits some of the eight cannot
        // be proved (`docs/deferred.md`).
        return if written != [0; 8] && binding::deferred_digest_committed(records) {
            Err(ProveError::SubProofsMissing { committed: written })
        } else {
            Ok(())
        };
    }
    if !binding::deferred_digest_committed(records) {
        return Err(ProveError::DeferredDigestNotCommitted { sub_proofs: given });
    }
    let expected = digest_words(&sub_proofs.digest);
    if written != expected {
        return Err(ProveError::ClaimsMismatch {
            reason: name_mismatch(records, &sub_proofs.backed, written, expected),
        });
    }
    Ok(())
}

/// The refusal of a run whose guest was seen to commit `committed` where its sub-proofs end on
/// `expected`: what [`check_deferred_claims`] says of the whole run, and the two digests if it finds
/// nothing to say. Never a pass: the GPU pipeline would stop such a run only at the chunk that
/// commits the digest, after the deferred nodes and the chunks before it were proved.
#[cfg(any(feature = "cuda", test))]
pub(crate) fn refused_for_claims(
    named: Result<(), ProveError>,
    committed: [u32; 8],
    expected: [u32; 8],
    sub_proofs: usize,
) -> ProveError {
    named.err().unwrap_or(ProveError::ClaimsMismatch {
        reason: ClaimMismatch::Unnamed {
            committed,
            expected,
            sub_proofs,
        },
    })
}

/// What differs between the guest's claims and the claims the sub-proofs back, for a run whose
/// committed digest `written` is not the sub-proofs' `expected`.
///
/// The claims are read off the records, and the reading is used only if it folds to `written`:
/// then it is what the guest claimed, whatever way it was read. Otherwise the two digests are all
/// that is known.
pub(crate) fn name_mismatch(
    records: &[EmulationRecord],
    backed: &[binding::Claim],
    written: [u32; 8],
    expected: [u32; 8],
) -> ClaimMismatch {
    binding::guest_claims(records)
        .filter(|claims| binding::fold_claims(claims) == written)
        .and_then(|claims| compare_claims(&claims, backed))
        .unwrap_or(ClaimMismatch::Unnamed {
            committed: written,
            expected,
            sub_proofs: backed.len(),
        })
}

/// How `claims`, the guest's, differ from `backed`, the claims the sub-proofs given back, one
/// for one and in order; `None` if they do not.
///
/// The lists are first held against each other without their order, each sub-proof standing for
/// one claim, so that what is named is a claim that no sub-proof backs or a sub-proof that backs
/// no claim, wherever it stands:
///
/// - more claims than sub-proofs: the first claim left without one;
/// - fewer: the first sub-proof left without a claim;
/// - as many, and something left over on both sides: the first claim left, against a left-over
///   sub-proof of the program it claims (another output) or, with none, the first left-over
///   sub-proof (another program);
/// - nothing left over: the same proofs in another order.
pub(crate) fn compare_claims(
    claims: &[binding::Claim],
    backed: &[binding::Claim],
) -> Option<ClaimMismatch> {
    if claims == backed {
        return None;
    }
    let (made, given) = (claims.len(), backed.len());
    let unbacked = left_over(claims, backed);
    let unclaimed = left_over(backed, claims);
    Some(match (unbacked.first(), unclaimed.first()) {
        // More claims than sub-proofs leave a claim over, and fewer a sub-proof.
        (Some(&index), _) if made > given => ClaimMismatch::MissingSubProof {
            claims: made,
            sub_proofs: given,
            index,
            program: ProgramId(claims[index].program),
        },
        (_, Some(&index)) if made < given => ClaimMismatch::ExtraSubProof {
            claims: made,
            sub_proofs: given,
            index,
        },
        (Some(&claim), Some(&first)) => {
            let claimed = &claims[claim];
            match unclaimed
                .iter()
                .find(|&&at| backed[at].program == claimed.program)
            {
                Some(&sub_proof) => ClaimMismatch::AnotherOutput {
                    claim,
                    sub_proof,
                    claimed: claimed.output_digest,
                    committed: backed[sub_proof].output_digest,
                },
                None => ClaimMismatch::AnotherProgram {
                    claim,
                    sub_proof: first,
                    claimed: ProgramId(claimed.program),
                    proved: ProgramId(backed[first].program),
                },
            }
        }
        // The same proofs: the lists differ, so their order does.
        _ => ClaimMismatch::WrongOrder {
            index: claims
                .iter()
                .zip(backed)
                .position(|(claim, sub_proof)| claim != sub_proof)?,
        },
    })
}

/// The places in `of` whose claim none in `by` is left to match, each claim of `by` matching one
/// of `of` at most.
fn left_over(of: &[binding::Claim], by: &[binding::Claim]) -> Vec<usize> {
    let mut available = BTreeMap::<&binding::Claim, usize>::new();
    for claim in by {
        *available.entry(claim).or_default() += 1;
    }
    of.iter()
        .enumerate()
        .filter(|(_, claim)| match available.get_mut(claim) {
            Some(count) if *count > 0 => {
                *count -= 1;
                false
            }
            _ => true,
        })
        .map(|(index, _)| index)
        .collect()
}

/// How many of `vks` the whitelist does not contain.
fn not_whitelisted<'a>(map: &MleVkMap, vks: impl Iterator<Item = &'a VerifyingKey>) -> usize {
    vks.filter(|vk| map.find(&vk_identity(vk)).is_none())
        .count()
}

pub(crate) fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|message| message.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic with a non-string payload".into())
}
