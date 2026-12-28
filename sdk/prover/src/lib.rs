//! Take an ELF and an input; get back a verified proof.
//!
//! ```no_run
//! use pico_prover::{Prover, Stdin};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let elf = std::fs::read("app/elf/riscv64im-pico-zkvm-elf")?;
//! let mut prover = Prover::new(&elf)?;
//! let proof = prover.prove(Stdin::from(&10u32))?;
//!
//! // One host read per guest write. `as_bytes` mirrors `io::commit_bytes`: a guest that commits an
//! // ABI-encoded struct that way, such as `PublicValuesStruct` in `examples/fibonacci/lib`, is
//! // decoded from these bytes with the same type, `PublicValuesStruct::abi_decode(bytes, true)`.
//! let committed = proof.committed();
//! let bytes: &[u8] = committed.as_bytes();
//!
//! // `read::<T>()` mirrors `io::commit(&T)` instead. On ABI-encoded bytes it decodes the words'
//! // leading zero padding, and reports no error.
//! # let _ = bytes;
//! # Ok(())
//! # }
//! ```
//!
//! The example is compiled, not run: proving takes minutes, and compiling it is what keeps it in
//! step with the API.
//!
//! [`Prover::prove`] emulates, proves every phase to [`Phase::Combine`], **verifies the result**,
//! and binds the guest's committed bytes to it by SHA-256 before returning. There is no separate
//! verify step and no way to hold an unverified [`Proof`]: bytes sitting beside a proof are not
//! proof-authenticated output, and this API does not let them look like it.
//!
//! [`Prover::prove_to`] stops at any [`Phase`] of the chain riscv → convert → combine → compress →
//! embed → wrap. [`Phase::Compress`] is the final compression layer: the root re-proved at the
//! compress preset into the ≤ 300 KiB proof that is handed out; embed and wrap go on from it.
//! `prove` stops at [`Phase::Combine`]: the complete root, which a deferred-proof node verifies
//! (`docs/deferred.md`). `Prover::prove_evm` proves to [`Phase::Wrap`] in whitelist mode only, and
//! returns an `EvmBundle`: the gnark inputs and the wrap circuit's two public inputs.
//! [`Prover::execute`] runs the guest without proving, on its pure-mode AOT code when it has some,
//! and returns a [`PureExecution`]: the committed bytes, explicitly *not* authenticated, and the
//! cycle count. [`Prover::execute_chunked`] emulates as proving does, chunk by chunk, and returns an
//! [`Execution`] that also counts chunks and precompile calls. Both are on [`ProverBuilder`] too,
//! without keygen. [`ProverBuilder::estimate_cost`] emulates and reports the trace rows proving
//! would fill, per RISC-V AIR, and [`ProverBuilder::execute_with_cost`] reports that and
//! `execute_chunked`'s [`Execution`] from one emulation.
//!
//! # Sub-proofs
//!
//! A guest can claim what another program proved: `pico_sdk::verify::verify_pico_proof(vk_digest,
//! pv_digest)` says that the program `vk_digest` committed bytes whose SHA-256 is `pv_digest`. The
//! call checks nothing when it runs. The proof of the run checks it, with one deferred node per
//! claim that verifies a complete proof of the claimed program (`docs/deferred.md`), and
//! [`Prover::prove_to_with_sub_proofs`] is how a run is handed those proofs:
//!
//! ```no_run
//! use pico_prover::{Phase, Prover, Stdin};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let (leaf_elf, elf): (Vec<u8>, Vec<u8>) = Default::default();
//! // The sub-program, proved to its complete root, the `Phase::Combine` proof.
//! let mut leaf_prover = Prover::builder(&leaf_elf).shipped_whitelist().build()?;
//! let leaf = leaf_prover.prove(Stdin::from(&10u32))?;
//!
//! // The program whose guest claims it. The guest holds the sub-program's id as a constant of
//! // its own code, `leaf.program_id().as_words()`, and reads only the bytes it committed.
//! let mut stdin = Stdin::new();
//! stdin.write_bytes(leaf.committed().as_bytes());
//! let mut prover = Prover::builder(&elf).shipped_whitelist().build()?;
//! // One sub-proof per `verify_pico_proof` call, in the order of the calls.
//! let proof = prover.prove_to_with_sub_proofs(stdin, Phase::Compress, [&leaf])?;
//! # let _ = proof;
//! # Ok(())
//! # }
//! ```
//!
//! The proof returned is the one [`Prover::prove_to`] returns for a guest that claims nothing, for
//! the same verifiers: `pico_verifier::verify_compress` takes it as any other compress proof.
//! `Prover::prove_evm_with_sub_proofs` is the same for the wrap path: its `EvmBundle` writes the
//! two files the gnark prover takes, for Groth16 or PLONK, and the circuit among them is the one
//! every program's run writes, so the keys of one setup serve a run with sub-proofs too.
//!
//! A sub-proof is a [`Phase::Combine`] proof of this prover's mode and, in whitelist mode, of its
//! whitelist root, whose own deferred digest is zero; [`SubProofRefusal`] lists what is refused,
//! before the guest is emulated. Once it is emulated, and before anything is proved, its claims
//! are held against the sub-proofs: a run whose claims are not the sub-proofs is refused
//! ([`ProveError::ClaimsMismatch`]) with a [`ClaimMismatch`] that names what differs (a sub-proof
//! missing, one too many, another order, a claim of another program or of another output; for a
//! guest whose claims cannot be read off its run, or whose run is longer than 2^26 cycles on the
//! GPU pipeline, [`ClaimMismatch::Unnamed`] with the two digests), as is one given sub-proofs whose
//! guest committed no deferred digest ([`ProveError::DeferredDigestNotCommitted`]) and one whose
//! guest claims sub-proofs and was given none ([`ProveError::SubProofsMissing`]). In whitelist mode
//! an artifact without the deferred node's leaf is refused at the same point
//! ([`ProveError::DeferredKeyNotWhitelisted`]).
//!
//! Three things stay with the guest's author.
//!
//! - **What binds a claim is what the guest commits.** The proof shows that every claim the guest
//!   made is backed. Which claims it made, a verifier knows only from the guest's code and from
//!   the bytes it committed. So the guest fixes the sub-program's id in its own code, as in the
//!   example above, or commits the id, and whoever verifies the outer proof then holds the
//!   committed id against the one they expect (`examples/aggregator` does this). A guest that
//!   reads the id from its input and does neither attests to a proof of whichever program the
//!   prover chose.
//! - **The guest ends through `pico-sdk`'s entrypoint**, whose halt commits the claims: a guest
//!   that never commits them proves, without sub-proofs, to a proof that checks none.
//! - **A claimed program does not claim sub-proofs itself**, and ends through `pico-sdk`'s halt
//!   too. What a deferred node checks is that its sub-proof's deferred digest is zero, which
//!   holds for a program without claims and also for one that claims and never commits them:
//!   pinning such a sub-program takes on claims nobody checked.
//!
//! A root kept in a file comes back as a sub-proof through [`Prover::verify_sub_proof`], or
//! [`Prover::verify_sub_proof_v3`] for a v3 envelope, on the prover of the program that claims
//! it; see "Persisting a proof".
//!
//! # Verifying outside this crate
//!
//! In whitelist mode ([`ProverBuilder::shipped_whitelist`] needs no files), [`Prover::vk_bundle`]
//! and [`Proof::export_v3`] give the bytes `pico_verifier::verify(bundle, envelope, committed)`
//! takes, on stable Rust and without this crate. Under a whitelist other than the shipped one,
//! `pico_verifier::verify_with_root` takes its root. `pico_verifier::verify_compress` verifies a
//! compress proof, exported with [`Proof::export_compress_v5`].
//!
//! # Persisting a proof
//!
//! [`Proof::write`] and [`ProofArtifact::read`] move a proof between processes, and
//! [`Prover::verify_artifact`] is the entry point that can answer for one of this prover's own
//! program. What it can answer depends on the phase, and the asymmetry is real rather than a
//! limitation of the implementation: a RISC-V verifying key is a function of the program, so a
//! verifier holding the ELF can derive it, while a recursion circuit's shape is not, so a
//! verifier has nothing to derive an honest key from and needs an authenticated whitelist.
//! [`Prover::verify_artifact`] documents what each phase is bound to. A compress file is
//! answered for like a combine root: against the pinned whitelist (its key is a whitelist leaf)
//! or by the prover that produced it.
//!
//! [`Prover::verify_artifact`] answers for its own program only. A combine root of **another**
//! program, kept in a file to be claimed later, is verified by [`Prover::verify_sub_proof`], in
//! whitelist mode: against the same pinned whitelist, with the program it attests to read off the
//! verified proof, and without the other program's ELF or a prover for it.
//! [`Prover::verify_sub_proof_v3`] takes the same root as the envelope and bytes of
//! [`Proof::export_v3`].
//!
//! # What the options decide, and what they do not
//!
//! Every [`ProverBuilder`] setter outranks the environment: the emulator options are constructed
//! field by field rather than from `EmulatorOpts::default`, which reads two variables, and the
//! proving concurrency is passed as an argument rather than left to `PROVE_CONCURRENCY`.
//!
//! What remains environment-controlled is stated here rather than implied, variable by variable:
//!
//! | variable | read by | reaches this crate? |
//! |---|---|---|
//! | `CHUNK_SIZE` | `EmulatorOpts::default` | **no** — superseded by [`ProverBuilder::chunk_size`] |
//! | `CHUNK_BATCH_SIZE` | `EmulatorOpts::default` | **no** — stated as 1, the VM's own pin |
//! | `PROVE_CONCURRENCY` | `RiscvMachine::prove` | **no** — superseded by [`ProverBuilder::concurrency`] |
//! | `MLE_VK_ROOT` | `MleVkMap::try_load` | **no** — the whitelist is loaded without it, and [`ProverBuilder::trusted_vk_root`] pins the root |
//! | `CHUNK_EVENT_LIMITS_OFF`, `CHUNK_EVENT_LIMIT_SCALE` | chunk splitting | **yes, and refused by [`ProverBuilder::build`]**: switched off, or scaled above 1, the event limits let a chunk's memory events outgrow `2^log_stacked_height`, which depends on the guest's data and so cannot be checked before proving. [`ProverBuilder::execute_chunked`] refuses them too, so it chunks as a built prover would. A scale the VM does not parse, or outside 1 to 16, it reads as 1, and so does the check |
//! | `CHUNK_COMMIT_TAIL_HOLD_OFF` | chunk splitting | **yes, and it breaks proving**: `1` lets a chunk end inside the guest's commit tail, which the recursion rejects; it exists for tests that need such a cut |
//! | `DEFERRED_TAIL_MERGE` | the deferred memory split | **yes, and it changes the proof**: `0` gives every deferred bucket its own record |
//! | `MLE_FORCE_CATCH_ALL` | whitelist-mode shape selection | **yes, and it changes the proof**: every chunk takes the catch-all shape, which only the CPU proves; a `cuda` build refuses it |
//! | `RECURSION_EARLY_EXIT_TS` | recursion emulation | **yes, and it breaks proving**: it truncates the recursion run, and a value that does not parse aborts |
//! | `MLE_WITNESS_HASH`, `MLE_TRANSCRIPT_PROF`, `MLE_WALKER_XCHECK` | recursion witness generation | **yes**, and deliberately |
//! | `MLE_REC_PARALLEL_CHILDREN`, `MLE_REC_WAVEFRONT` | recursion node interpretation | **yes**, and deliberately |
//! | `MLE_INJECT_FAILURE` | the GPU pipeline | **yes, and it breaks proving**: a negative-test hook; it fails one prove's stage, or refuses one of its chunks, once per process, or finalizes every run's emulation late, or lowers every run's limit on cross-chunk rows (`global-row-limit`) |
//! | `MLE_TWO_MACHINE` | the GPU pipeline | **yes, with the `cuda` feature**: `1` splits a run the pipeline proves between this machine and a peer. A run with sub-proofs is refused under it, once its guest has been emulated |
//! | `N11_TAMPER_PACKED_LANE` | recursion witness generation | **yes, and it breaks proving**: a negative-test hook; `1` corrupts the padding lane of the packed opened-row blocks, so the first recursion proof fails in its prover |
//! | `MEMORY_POOL_SIZE` | the snapshot pipeline's memory pool | **yes**: the pool holds this many emulator memories. With `ProverBuilder::aot`, or the `cuda` feature's interpreted AOT runtime, a replay worker holds one while it replays: unset, the pool is 16 (4 in a `cuda` build on a low-memory host, see `PICO_HOST_MEM`), raised where that is fewer to one per worker plus one per segment of the batch being cut, so every worker replays at once, and a smaller value caps the replay workers running at once. `0`, or fewer than the segments of one batch, is refused by `build` and `execute`, unless they emulate with `ProverBuilder::serial_emulation` |
//! | `PICO_HOST_MEM` | the GPU prove's memory defaults | **yes, with the `cuda` feature**: `low` or `high` picks the host-memory tier instead of the detected one (below 500 GB of host or container memory is `low`: 2 replay workers, 4 history slots, 4 emulator memories, 8 waiting deferred records). Only a container limit at the cgroup mount's root is detected; under systemd's `MemoryMax=`, Slurm's `--mem` or `numactl --membind`, set it. A variable that sets one of those itself wins; any other value is refused by the GPU prove, up front, and logged and ignored elsewhere |
//! | `MEMORY_POOL_EAGER`, `MEMORY_POOL_LOW_WATER`, `MEMORY_RECYCLER_THREADS` | the snapshot pipeline's memory pool | **yes**: how the pool is filled and recycled. A setting that leaves the pool empty, or `MEMORY_RECYCLER_THREADS=0`, which never returns a memory to it, is refused by `build` and `execute`, unless they emulate with `ProverBuilder::serial_emulation` |
//! | `MLE_SPLIT_REPLAY`, `MLE_SPLIT_CHUNKS`, `NUM_THREADS`, `PROVER_COUNT` | the AOT snapshot thread | **yes, with the `aot` or `cuda` feature**: whether the replay of the leading chunks is cut into segments, which the workers fold back into one record per chunk. `NUM_THREADS` and `PROVER_COUNT` cut only together, and neither sets the worker count. A cut into more segments than the pool holds is refused by `build` and `execute`, and one into more than the GPU prove's history slots hold by the prove, up front |
//! | `MLE_RECORD_DIGEST` | the snapshot pipeline's workers and sequencer | as a diagnostic only: `1` logs a digest of every record the pipeline hands on, its public values as stamped |
//! | `MLE_LEDGER`, `MLE_LEDGER_DIGESTS`, `MLE_SPANS` | the snapshot pipeline and the RISC-V prover | with the `stage-ledger` feature, as instruments only: a JSON line per stage of every chunk, the per-chip trace digests in it, and a CSV of what each pipeline thread was doing when; a process records one run at a time, and none changes a record or a proof |
//! | `MLE_SHAPE_MARGIN`, `CHUNK_SPLIT_DEBUG`, `DEBUG_MEMORY_EVENTS`, `DEBUG_LOCAL_MEMORY` | logging | yes, as diagnostics only |
//!
//! The seven proof-changing variables are experiment or test knobs; leave them unset. A caller
//! that sets one of the five not refused gets proofs another process with the same options would
//! not produce.
//! `CHUNK_EVENT_LIMITS_OFF`, `CHUNK_EVENT_LIMIT_SCALE` and `DEFERRED_TAIL_MERGE` are read once per
//! process, the other three on every use. The snapshot pipeline's variables take effect once per
//! process, on its first run.
//!
//! The witness and interpretation rows are six process-global diagnostics and controls, each
//! resolved once per process on first use — the VM lists them as one table, `witness_flags`. Three
//! are measurement knobs, default off; `MLE_REC_PARALLEL_CHILDREN` interprets a combine node's two
//! children concurrently and `MLE_REC_WAVEFRONT` batches a recursion emulation's Poseidon2
//! permutations by a per-program plan, both default **on**; `N11_TAMPER_PACKED_LANE` is a negative-test hook,
//! default off. None of these is a builder option, and none can be:
//! by the time a `Prover` exists they may already be resolved, so a setter would be a promise this
//! crate could not keep.
//!
//! `MLE_WITNESS_WALKER`, `MLE_WITNESS_PARALLEL` and `MLE_WITNESS_XCHECK` are no longer read: the
//! recursion witness always takes the transcript-only derive, one child after another.
//! [`ENV_NO_LONGER_READ`] lists them, so a caller can warn that setting one does nothing.
//!
//! # Emulation
//!
//! A [`Prover`] makes its records with the snapshot pipeline: one snapshot thread runs the guest
//! ahead, and replay workers turn its snapshots into the records. The workers default to one per
//! core, at most 16, and [`ProverBuilder::emulation_workers`] sets the count.
//! [`ProverBuilder::serial_emulation`] emulates on one interpreter instead, and makes the same
//! records.
//!
//! The pipeline's memory pool belongs to the process, not to a prover: provers emulating at once
//! share its `MEMORY_POOL_SIZE` memories and wait on one another for them, and with `MLE_LEDGER` or
//! `MLE_SPANS` set, a run that overlaps another stops both instruments for the rest of the process.
//!
//! # AOT emulation
//!
//! With the `aot` feature, `ProverBuilder::aot` emulates with the guest's AOT-compiled code, which
//! `cargo pico aot` generates: the AOT code takes the snapshot thread's place in that pipeline, and
//! interpreters still replay its snapshots into the records. It changes how the records are made,
//! not what is proved.
//!
//! A `cuda` build runs the AOT runtime without compiled code by default: its snapshot thread
//! interprets every block with the runtime's own interpreter and precompile backends, for any ELF.
//! `ProverBuilder::interpreted_aot_runtime(false)` uses the VM's interpreter instead.
//!
//! # Build features for speed
//!
//! `bigint-rug`, `tcmalloc` and `mmap-memory` forward `pico-vm`'s features of those names: GMP for
//! the curve precompiles' big-integer arithmetic, tcmalloc as the global allocator, and an emulator
//! memory reset in place. None changes a proof. Emulation bounds a GPU prove, and the precompiles'
//! arithmetic bounds emulating a block heavy in them: on four RTX 5090s, a p99 reth block's
//! `execute` went from 21-39 s to 9-13 s with the three, and its `prove` from 27-44 s to 14-17 s.
//!
//! A binary that turns on `tcmalloc` must also link with `-Wl,--wrap=pthread_create` on Linux, or
//! a long-running prover leaks a tcmalloc thread cache for every short-lived thread.
//! Emit it from the binary's `build.rs`, under the feature that turns `tcmalloc` on:
//! `println!("cargo:rustc-link-arg=-Wl,--wrap=pthread_create");`.
//!
//! # Not here
//!
//! The Groth16 proving key, the Groth16 proof and the on-chain verifier are made outside this
//! crate: its EVM path stops at the two files the gnark prover is given.
//! `cargo pico prove --evm` takes them the rest of the way with gnark, and `contracts/` holds the
//! verifier.

#[cfg(feature = "aot")]
mod aot_library;
mod artifact;
mod binding;
mod committed;
mod cost;
mod error;
#[cfg(feature = "multi-field-transcript")]
mod evm;
#[cfg(any(feature = "pure-build", feature = "aot-build"))]
mod library_build;
mod phase;
mod proof;
mod prover;
mod pure;
mod stdin;
mod types;

#[cfg(feature = "aot")]
pub use aot_library::AotLibrary;
#[cfg(feature = "aot-build")]
pub use aot_library::{build_aot_library, AotBuildOptions};
pub use artifact::{ProofArtifact, FORMAT_VERSION};
pub use committed::CommittedValues;
pub use cost::{ChipCost, CostComponent, CostEstimate};
pub use error::{ClaimMismatch, ProveError, ReadError, SubProofRefusal};
#[cfg(feature = "multi-field-transcript")]
pub use evm::EvmBundle;
pub use phase::Phase;
/// The pure-mode program type a guest's generated dispatch crate exports, for
/// [`ProverBuilder::pure_aot`].
pub use pico_aot_pure::PureProgram;
pub use proof::Proof;
#[cfg(feature = "multi-field-transcript")]
pub use proof::{WRAP_CONSTRAINTS_FILE, WRAP_WITNESS_FILE};
pub use prover::{Execution, ProgramId, Prover, ProverBuilder};
#[cfg(feature = "pure-build")]
pub use pure::{build_pure_library, PureBuildOptions};
pub use pure::{ExecuteEngine, PureExecution, PureLibrary};
pub use stdin::Stdin;

/// The proof wire-format version this build reads and writes. A container recording a different
/// one is rejected by name before any verification runs.
pub use pico_mle_core::proof::CODEC_VERSION;

/// The variables the crate documentation's table marks, in bold, as reaching it, each with what
/// setting one does; the logging diagnostics are left out, the AOT snapshot thread's are listed
/// only with the `aot` or `cuda` feature, and `PICO_HOST_MEM` only with `cuda`. No [`ProverBuilder`] option overrides them, so a
/// caller that reads its options from the environment warns about these.
pub const ENV_READ_BY_PROVER: &[(&str, &str)] = &[
    (
        "CHUNK_EVENT_LIMITS_OFF",
        "is refused by `ProverBuilder::build` when it is 1",
    ),
    (
        "CHUNK_EVENT_LIMIT_SCALE",
        "is refused by `ProverBuilder::build` above 1; outside 1 to 16 the VM reads it as 1",
    ),
    (
        "CHUNK_COMMIT_TAIL_HOLD_OFF",
        "lets a chunk end inside the commit tail and breaks proving",
    ),
    ("DEFERRED_TAIL_MERGE", "can change the proof"),
    ("MLE_FORCE_CATCH_ALL", "can change the proof"),
    ("MLE_INJECT_FAILURE", "fails a GPU prove on purpose"),
    (
        "RECURSION_EARLY_EXIT_TS",
        "can truncate the recursion run and break proving",
    ),
    ("MLE_WITNESS_HASH", "is a recursion witness diagnostic"),
    ("MLE_TRANSCRIPT_PROF", "is a recursion witness diagnostic"),
    ("MLE_WALKER_XCHECK", "is a recursion witness diagnostic"),
    (
        "MLE_REC_PARALLEL_CHILDREN",
        "selects how recursion nodes are interpreted",
    ),
    (
        "MLE_REC_WAVEFRONT",
        "selects how recursion nodes are interpreted",
    ),
    (
        "N11_TAMPER_PACKED_LANE",
        "corrupts the recursion witness and breaks proving: a negative-test hook",
    ),
    #[cfg(feature = "cuda")]
    (
        "PICO_HOST_MEM",
        "picks the host-memory tier, low or high, which sets the GPU prove's memory defaults",
    ),
    (
        "MEMORY_POOL_SIZE",
        "sizes the snapshot pipeline's memory pool, which caps the AOT replay workers running at \
         once; the pipeline refuses 0",
    ),
    (
        "MEMORY_POOL_EAGER",
        "sizes how the snapshot pipeline's memory pool is filled",
    ),
    (
        "MEMORY_POOL_LOW_WATER",
        "sizes how the snapshot pipeline's memory pool is filled",
    ),
    (
        "MEMORY_RECYCLER_THREADS",
        "sizes how the snapshot pipeline's memory pool is recycled; the pipeline refuses 0",
    ),
    #[cfg(any(feature = "aot", feature = "cuda"))]
    (
        "MLE_SPLIT_REPLAY",
        "decides whether AOT chunk replays are cut into segments",
    ),
    #[cfg(any(feature = "aot", feature = "cuda"))]
    (
        "MLE_SPLIT_CHUNKS",
        "decides how many AOT chunk replays are cut into segments",
    ),
    #[cfg(any(feature = "aot", feature = "cuda"))]
    (
        "NUM_THREADS",
        "with PROVER_COUNT, decides whether AOT chunk replays are cut into segments",
    ),
    #[cfg(any(feature = "aot", feature = "cuda"))]
    (
        "PROVER_COUNT",
        "with NUM_THREADS, decides whether AOT chunk replays are cut into segments",
    ),
];

/// Variables the prover read once and reads no longer, each with what stands in its place. A run
/// that sets one gets none of what it asked for, so a caller that warns about
/// [`ENV_READ_BY_PROVER`] warns about these too.
pub const ENV_NO_LONGER_READ: &[(&str, &str)] = &[
    (
        "MLE_WITNESS_WALKER",
        "the recursion witness always takes the transcript-only derive",
    ),
    (
        "MLE_WITNESS_PARALLEL",
        "the recursion witness derives a combine node's children one after another",
    ),
    (
        "MLE_WITNESS_XCHECK",
        "the recursion witness has no concurrent derive; MLE_WALKER_XCHECK checks the derive",
    ),
];

#[cfg(test)]
mod tests;
