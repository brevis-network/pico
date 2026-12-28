//! The one error type the crate returns, and the reader error beside it.

use pico_mle_core::config::soundness::UnderBudgetError;
use pico_vm::{
    emulator::riscv::{emulator::error::EmulationError, syscalls::SyscallCode},
    mle::machine::{riscv::EmulateError, vk_map::VkMapError},
};

use crate::phase::Phase;

/// Why a prove, a load or a verification did not produce a proof.
///
/// Composes the typed errors the VM already defines rather than restating them: [`EmulateError`]
/// and [`VkMapError`] arrive by `#[from]`, and the emulator's own `UnsupportedSyscall` is lifted
/// into [`ProveError::UnsupportedSyscall`] so the caller is told which precompile its guest needs
/// instead of being handed an opcode number.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProveError {
    /// The ELF handed to the builder is not a program this VM can run. Reported by
    /// [`crate::ProverBuilder::build`] and [`crate::ProverBuilder::execute_chunked`].
    #[error("invalid ELF: {0}")]
    InvalidElf(String),

    /// The emulation did not reach a halt.
    #[error(transparent)]
    Emulate(#[from] EmulateError),

    /// The emulator aborted on this guest or input instead of returning an error. Every input to
    /// emulation is the caller's or the guest's, so the abort is reported rather than let through
    /// to the embedding process.
    ///
    /// Caught by unwinding, so only a binary that unwinds on panic sees this; built with
    /// `panic = "abort"`, the process exits instead.
    #[error("the emulator aborted: {0}")]
    EmulationAborted(String),

    /// The guest called a syscall this VM does not implement. Every syscall the machine serves is
    /// in the chip list and the syscall map; a guest that needs one outside it cannot be proved
    /// here, whatever the host does.
    #[error("guest called syscall {code:#x} ({name}), which this VM does not implement")]
    UnsupportedSyscall { code: u32, name: String },

    /// The guest ran on chips the emulator serves but the RISC-V machine has no AIR for, so the
    /// run cannot be proved. Reported before anything is proved, naming each such chip.
    #[error("the run used chip(s) {chips:?}, which this machine emulates but cannot prove")]
    UnsupportedChip { chips: Vec<String> },

    /// The options do not describe a provable shape.
    #[error("{0}")]
    InconsistentOptions(String),

    /// A chunk of the run fits no whitelist shape but the catch-all, which is too large to prove.
    /// Reported instead of running out of memory; on the CPU path, before anything is proved.
    #[error(transparent)]
    CatchAllShape(#[from] pico_vm::mle::machine::riscv::CatchAllShape),

    /// The run's chunks hold more cross-chunk events (memory carried between chunks, syscalls
    /// handed to precompile chunks) than one proof's global LogUp may count, in its units. No
    /// prover can prove such a run; the GPU pipeline reports it as the chunk that crosses the
    /// limit is prepared.
    #[error(
        "the run's chunks hold too many cross-chunk events for one proof: their real-row count \
         for the global LogUp reached {count}, and a run may reach {max}"
    )]
    TooManyGlobalRows { count: u64, max: u64 },

    /// [`crate::ProverBuilder::aot`] was given the bootstrap stub, which has no compiled code.
    #[cfg(feature = "aot")]
    #[error(
        "the AOT program is the bootstrap stub, which has no compiled code: run `cargo pico aot` \
         on the guest's ELF, then rebuild"
    )]
    AotNotGenerated,

    /// [`crate::ProverBuilder::aot`] was given code generated from another ELF than the builder's:
    /// a stale generated crate, whose snapshots would not be this program's.
    #[cfg(feature = "aot")]
    #[error(
        "the AOT program was generated from the ELF with SHA-256 {}, and the prover's ELF has \
         SHA-256 {}: run `cargo pico aot` on this ELF, then rebuild",
        hex(.generated_from),
        hex(.elf)
    )]
    AotElfMismatch {
        generated_from: [u8; 32],
        elf: [u8; 32],
    },

    /// The process cannot take this AOT program: it holds a different one, or AOT code installed
    /// without `pico_aot_runtime::register`.
    #[cfg(any(feature = "aot", feature = "cuda"))]
    #[error("cannot register the AOT program: {0}")]
    AotRegistration(#[source] pico_aot_runtime::AotError),

    /// `execute` was told to require a pure-mode AOT program
    /// ([`crate::ProverBuilder::require_pure_aot`]), and none is set.
    #[error("execute requires a pure-mode AOT program for this guest, and none is set")]
    PureAotRequired,

    /// The pure-mode AOT program was generated from another ELF than the prover's.
    #[error(
        "the pure-mode AOT program was generated from the ELF with SHA-256 {}, and the prover's \
         ELF has SHA-256 {}",
        hex(.generated_from),
        hex(.elf)
    )]
    PureAotElfMismatch {
        generated_from: [u8; 32],
        elf: [u8; 32],
    },

    /// A pure-mode AOT library would not load, or speaks another interface.
    #[error("pure-mode AOT library: {0}")]
    PureAotLoad(String),

    /// A pure-mode AOT library would not build.
    #[error("pure-mode AOT build: {0}")]
    PureAotBuild(String),

    /// A prove-time AOT library would not load, or was built for another host
    /// (`AotLibrary::load`).
    #[error("AOT library: {0}")]
    AotLibraryLoad(String),

    /// A prove-time AOT library would not build (`build_aot_library`).
    #[error("AOT library build: {0}")]
    AotLibraryBuild(String),

    /// An element of [`crate::Stdin`] could not be serialized, so the guest would not read what
    /// the caller wrote. Recorded where it happened and reported here, because the setter that
    /// produced it chains and has no error to return.
    #[error("stdin element {index} could not be serialized: {message}")]
    InvalidInput { index: usize, message: String },

    /// A phase whose implementation is compiled out was requested.
    #[error("`Phase::{phase:?}` needs the `{feature}` feature; rebuild with it enabled")]
    FeatureMissing { phase: Phase, feature: &'static str },

    /// A machine failed to produce a proof.
    #[error("{phase:?}: proving failed: {message}")]
    Proving { phase: Phase, message: String },

    /// A proof did not verify, or its public values fail a check this crate makes on them: a
    /// readable output digest, copies of it that agree, an exit code on every chunk, a wrap
    /// witness that matches the proof. Whether it was produced by this run or
    /// loaded by [`crate::Prover::verify_artifact`].
    #[error("{phase:?}: the proof does not verify: {message}")]
    Verification { phase: Phase, message: String },

    /// Under `verify_keys(true)`, a verifying key this run needs is not a member of the loaded
    /// whitelist, so nothing proved under it could verify against that whitelist. At
    /// [`Phase::Compress`] the key is the compress leaf, which is the same for every guest: the
    /// artifact is stale, not the guest's shapes uncovered.
    #[error(
        "{phase:?}: {missing} of this run's verifying key(s) are not in the whitelist, {}",
        not_whitelisted_cause(.phase)
    )]
    KeyNotWhitelisted { phase: Phase, missing: usize },

    /// Under `verify_keys(true)`, a run was given sub-proofs and the deferred node's verifying key
    /// is not a member of the loaded whitelist. The node has one key for every guest and every
    /// sub-proof, the whitelist's deferred leaf, so its absence points at the artifact and not at
    /// the guest. Reported after emulation, once the guest's claims are known to be the
    /// sub-proofs, and before anything is proved.
    #[error(
        "the deferred node's verifying key is not in the whitelist, which has no deferred leaf \
         for this binary: the artifact is stale, or the deferred program or the combine tier \
         moved since it was built; rebuild it (`mle_build_vk_map`)"
    )]
    DeferredKeyNotWhitelisted,

    /// The whitelist artifact could not be loaded or rebuilt.
    #[error(transparent)]
    VkMap(#[from] VkMapError),

    /// Keygen produced a verifying key that scores below the production soundness budget, so it
    /// is refused rather than proved under.
    #[error(transparent)]
    UnderBudget(#[from] UnderBudgetError),

    /// The loaded whitelist rebuilds a root other than the one pinned out of band. Self-consistency
    /// is all the artifact can prove about itself; this is the check that makes it authentic.
    #[error(
        "whitelist root mismatch: artifact rebuilds {loaded:?}, the pinned root is {pinned:?}"
    )]
    VkRootMismatch { loaded: [u32; 8], pinned: [u32; 8] },

    /// The container is not one this build can read: no header, a body or a stored proof that does
    /// not decode, a stored program id that is not canonical. Also a container body that cannot be
    /// encoded.
    #[error("not a readable proof artifact: {0}")]
    Format(String),

    /// The guest commits its digests in a way that cannot be proved: one in part, a digest of zeros
    /// after another, or the digest of its claims in two chunks (`docs/deferred.md`). The guest's
    /// own fault; one that ends through `pico-sdk`'s halt commits both digests once, whole. Found
    /// where a `cuda` build proves on its GPU pipeline; elsewhere such a run fails in proving.
    #[error("the guest's commits cannot be proved: {0}")]
    UnprovableCommits(String),

    /// The GPU pipeline failed or produced no root. A card without the memory to be set up, because
    /// another process holds it, ends here too: leave it out of `CUDA_VISIBLE_DEVICES`.
    #[cfg(feature = "cuda")]
    #[error("GPU proving failed: {0}")]
    Gpu(String),

    /// A previous GPU prove failed in this process by a failed pipeline stage or a device error;
    /// restart the process to prove on the GPU again. What is refused is every run the pipeline
    /// would prove: in whitelist mode, to [`Phase::Combine`] or past it.
    ///
    /// These failures of a run leave the process able to prove: its guest's emulation, a chunk
    /// refused for its shape or for the run's cross-chunk rows, claims that are not its sub-proofs
    /// ([`Self::SubProofsMissing`], [`Self::ClaimsMismatch`]), commits that cannot be proved
    /// ([`Self::UnprovableCommits`]), and a card that ran out of memory once the cards were set up
    /// ([`Self::GpuOutOfMemory`]). A guest whose run cannot be proved for another reason does
    /// poison it.
    #[cfg(feature = "cuda")]
    #[error("a previous GPU prove failed in this process; restart the process to prove again")]
    GpuPoisoned,

    /// A card ran out of memory proving this run. The run was drained, and the process can prove
    /// again: a smaller guest, or a larger card, proves.
    #[cfg(feature = "cuda")]
    #[error("a card ran out of memory: {0}")]
    GpuOutOfMemory(String),

    /// The container was written by a different container format.
    #[error("proof artifact format version mismatch: expected {expected}, file claims {found}")]
    FormatVersion { expected: u32, found: u32 },

    /// The container holds proofs in a wire format this build does not speak. Reported before any
    /// verification runs, because "re-prove with a matching build" is a different instruction from
    /// "this proof is invalid".
    #[error("proof codec version mismatch: expected {expected}, file claims {found}")]
    CodecVersion { expected: u32, found: u32 },

    /// The verifying key the container's body decodes to does not hash to the pre-hash its header
    /// names, or does not carry that pre-hash itself. Both come from the same file, so this is
    /// internal consistency rather than authenticity: what it catches is a container whose stored
    /// types this build serializes differently, or a key whose body was altered under its original
    /// identity.
    #[error(
        "the container's verifying key does not match its header: the header names {header:?}, \
         the body's key hashes to {decoded:?} — re-prove with a matching build"
    )]
    VkIdentityMismatch { header: [u32; 8], decoded: [u32; 8] },

    /// The file attests to a different program than the one this prover holds.
    #[error("program mismatch: the artifact attests to {found}, this prover holds {expected}")]
    ProgramMismatch {
        expected: crate::prover::ProgramId,
        found: crate::prover::ProgramId,
    },

    /// The file was produced at a different operating point. The caller's expectation decides; a
    /// verifier that silently re-keygen'd to match the file would be taking the file's word for the
    /// shape it is verified under.
    #[error(
        "operating point mismatch: the artifact was proved at log_stacked_height \
         {found_log_stacked_height} with verify_keys = {found_verify_keys}, this prover is at \
         {expected_log_stacked_height} with verify_keys = {expected_verify_keys}"
    )]
    OperatingPointMismatch {
        expected_log_stacked_height: usize,
        found_log_stacked_height: usize,
        expected_verify_keys: bool,
        found_verify_keys: bool,
    },

    /// The committed bytes in the container do not hash to the `committed_value_digest` the proof
    /// commits to. They are not this proof's output.
    #[error(
        "committed bytes are not bound to this proof: SHA-256 of the stored bytes does not equal \
         the verified proof's committed_value_digest"
    )]
    CommittedValuesUnbound,

    /// A verified RISC-V bundle's public values carry a non-zero exit code in chunk `chunk`.
    #[error("chunk {chunk}'s public values carry exit code {exit_code}, not 0")]
    NonZeroExitCode { chunk: usize, exit_code: u32 },

    /// A recursion proof was offered for verification with no authenticated key set. The recursion
    /// shape is not a function of the ELF, so there is nothing to derive an honest key from, and
    /// keygen'ing from the file's own layouts would let it choose the circuit it is checked
    /// against.
    #[error(
        "verifying a {phase:?} proof needs an authenticated whitelist (build the prover with \
         `verify_keys(true)`, `vk_map(path)` and `trusted_vk_root(root)`) or the prover that \
         produced it"
    )]
    WhitelistRequired { phase: Phase },

    /// `Prover::prove_evm` on a prover built without the whitelist. Outside whitelist mode the wrap
    /// circuit bakes in no whitelist root, so it is a different circuit from the one the on-chain
    /// verifier is set up for, and no deployed verifier accepts a proof of it.
    #[error(
        "an on-chain proof needs whitelist mode: build the prover with `verify_keys(true)`, \
         `vk_map(path)` and `trusted_vk_root(root)`. `prove_to(stdin, Phase::Wrap)` proves without \
         it, for testing"
    )]
    EvmRequiresWhitelist,

    /// `Prover::prove_evm` on a guest that never ran the COMMIT ecall. Its proof commits to an
    /// all-zero digest, which is not the SHA-256 of any public values a caller could present, so
    /// no on-chain verifier would accept it. A guest built on `pico-sdk`'s entrypoint always
    /// commits, even with no output.
    #[error(
        "an on-chain proof needs a committed digest, and this guest never ran the COMMIT ecall: \
         end it through pico-sdk's entrypoint"
    )]
    EvmNoCommittedDigest,

    /// `what` exists only for a whitelist-mode proof or prover: the VK bundle and the v3 envelope
    /// name the whitelist a verifier pins, and outside whitelist mode there is none.
    #[error(
        "{what} needs whitelist mode: build the prover with `shipped_whitelist()`, or \
         `verify_keys(true)` with `vk_map(path)` and `trusted_vk_root(root)`"
    )]
    WhitelistModeRequired { what: &'static str },

    /// [`crate::Proof::export_v3`] on a proof that does not stop at [`Phase::Combine`].
    #[error("only a Combine root exports as a v3 envelope; this proof stops at {phase:?}")]
    NotARootProof { phase: Phase },

    /// [`crate::Proof::export_compress_v5`] on a proof that does not stop at [`Phase::Compress`].
    #[error("only a Compress proof exports as a compress envelope; this proof stops at {phase:?}")]
    NotACompressProof { phase: Phase },

    /// The phase has no verification path that works from a container alone, in any configuration.
    #[error("a {phase:?} proof cannot be verified from a file in a fresh process")]
    UnverifiableInFreshProcess { phase: Phase },

    /// A root proof that does not claim to be complete. None of the in-circuit completeness
    /// assertions ran, so it attests to a fragment of an execution rather than to one.
    #[error("the proof is not a complete root (flag_complete != 1)")]
    Incomplete,

    /// A sub-proof handed to [`crate::Prover::prove_to_with_sub_proofs`] or
    /// `Prover::prove_evm_with_sub_proofs` is not one a deferred node of this prover's tree can
    /// verify. Reported before anything is emulated. `index` counts the sub-proofs from 0 in the
    /// order given; [`crate::Prover::verify_sub_proof`], which takes one file, reports 0.
    #[error("sub-proof {index} cannot be deferred to: {reason}")]
    SubProofRefused {
        index: usize,
        reason: SubProofRefusal,
    },

    /// The guest claimed sub-proofs with `verify_pico_proof`, and the run was given none, so
    /// nothing would back its claims and its root could not close. Reported after emulation and
    /// before anything is proved, by a run that goes to [`Phase::Combine`] or past it. A `cuda`
    /// build's GPU pipeline emulates while it proves, so a guest whose program holds `pico-sdk`'s
    /// `verify_pico_proof` call is emulated once before the pipeline starts, and refused there; one
    /// that makes the ecall with code of its own is refused at the chunk that commits its claims.
    #[error(
        "the guest claims sub-proofs with verify_pico_proof (it committed the deferred digest \
         {committed:?}) and the run was given none: prove it with `prove_to_with_sub_proofs` or \
         `prove_evm_with_sub_proofs`, handing over the proofs it claims in the order of its calls"
    )]
    SubProofsMissing { committed: [u32; 8] },

    /// Sub-proofs were given, and no chunk of the run committed a deferred digest: the guest
    /// never ran the eight `COMMIT_DEFERRED_PROOFS` ecalls, which `pico-sdk`'s halt makes. A proof
    /// of such a run checks none of the guest's `verify_pico_proof` claims, so it is refused
    /// rather than proved as if the sub-proofs counted for something. Reported after emulation,
    /// before anything is proved.
    #[error(
        "{sub_proofs} sub-proof(s) were given, and the guest committed no deferred digest: no \
         chunk ran the eight COMMIT_DEFERRED_PROOFS ecalls, so its proof would check none of its \
         verify_pico_proof claims. End the guest through pico-sdk's entrypoint, whose halt \
         commits the digest"
    )]
    DeferredDigestNotCommitted { sub_proofs: usize },

    /// The guest's `verify_pico_proof` claims are not the sub-proofs given, one claim for one
    /// sub-proof in the order given: the deferred digest the guest committed is not the chain
    /// over them, so the root could not close. `reason` names what differs. Reported after
    /// emulation, before anything is proved.
    #[error("the guest's verify_pico_proof claims are not the sub-proofs given: {reason}")]
    ClaimsMismatch { reason: ClaimMismatch },

    /// Reading or writing a file failed.
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
}

impl ProveError {
    pub(crate) fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    pub(crate) fn proving(phase: Phase, message: impl Into<String>) -> Self {
        Self::Proving {
            phase,
            message: message.into(),
        }
    }

    /// Also a proof whose public values fail a check made on them: a property of the proof, not of
    /// any file it came from.
    pub(crate) fn verification(phase: Phase, message: impl Into<String>) -> Self {
        Self::Verification {
            phase,
            message: message.into(),
        }
    }

    /// Lift an emulation failure, naming the syscall when that is what went wrong.
    pub(crate) fn from_emulate(error: EmulateError) -> Self {
        if let EmulateError::Emulation(EmulationError::UnsupportedSyscall(code)) = &error {
            return Self::UnsupportedSyscall {
                code: *code,
                name: SyscallCode::try_from_u32(*code)
                    .map_or_else(|| "unrecognised".to_string(), |c| format!("{c:?}")),
            };
        }
        Self::Emulate(error)
    }

    /// The guest's exit code when the run ended abnormally (`EmulationError::AbnormalTermination`):
    /// a non-zero exit, a panic, or a fault the emulator found. `None` for every other error.
    pub fn exit_code(&self) -> Option<u32> {
        match self {
            Self::Emulate(EmulateError::Emulation(e)) => e.exit_code(),
            _ => None,
        }
    }

    /// Whether the guest itself failed: it terminated abnormally ([`Self::exit_code`]), made a
    /// syscall or a hint read it may not, or committed its digests in a way that cannot be proved.
    /// A limit, missing input or a host failure is not one.
    pub fn is_guest_fault(&self) -> bool {
        match self {
            Self::UnsupportedSyscall { .. } | Self::UnprovableCommits(_) => true,
            Self::Emulate(EmulateError::Emulation(e)) => matches!(
                e,
                EmulationError::AbnormalTermination(_)
                    | EmulationError::InvalidHintRead(_)
                    | EmulationError::InvalidSyscallUsage(_)
                    | EmulationError::UnconstrainedEnd
            ),
            _ => false,
        }
    }

    /// Lift a GPU pipeline failure of a run given `sub_proofs` sub-proofs, keeping a poisoned
    /// process distinguishable.
    #[cfg(feature = "cuda")]
    pub(crate) fn from_embed(
        error: distributed_vm::mle::embed::EmbedError,
        sub_proofs: usize,
    ) -> Self {
        use distributed_vm::mle::{embed::EmbedError, GuestFailure};
        match error {
            EmbedError::Poisoned => Self::GpuPoisoned,
            EmbedError::OutOfMemory(message) => Self::GpuOutOfMemory(message),
            // The guest's own failure, reported as the CPU path reports it.
            EmbedError::Guest(GuestFailure::Emulation(e)) => {
                Self::from_emulate(pico_vm::mle::machine::riscv::EmulateError::Emulation(e))
            }
            EmbedError::Guest(GuestFailure::Panicked(message)) => Self::EmulationAborted(message),
            EmbedError::Guest(GuestFailure::CatchAllShape(e)) => Self::CatchAllShape(e),
            EmbedError::Guest(GuestFailure::TooManyGlobalRows(e)) => Self::TooManyGlobalRows {
                count: e.count,
                max: e.max,
            },
            EmbedError::Guest(GuestFailure::Commit(e)) => Self::from_commit(e, sub_proofs),
            other => Self::Gpu(other.to_string()),
        }
    }

    /// A guest whose commits the GPU pipeline refused, as the checks ahead of the pipeline name it
    /// where they have a name for it.
    #[cfg(feature = "cuda")]
    fn from_commit(refused: distributed_vm::mle::UnprovableCommit, sub_proofs: usize) -> Self {
        use distributed_vm::mle::UnprovableCommit;
        match refused {
            UnprovableCommit::OtherDigest { committed, .. } if sub_proofs == 0 => {
                Self::SubProofsMissing { committed }
            }
            UnprovableCommit::OtherDigest {
                committed,
                expected,
                ..
            } => Self::ClaimsMismatch {
                reason: ClaimMismatch::Unnamed {
                    committed,
                    expected,
                    sub_proofs,
                },
            },
            UnprovableCommit::Partial { .. }
            | UnprovableCommit::ZeroAfterAnother { .. }
            | UnprovableCommit::Twice { .. } => Self::UnprovableCommits(refused.to_string()),
        }
    }
}

/// Why a proof cannot be used as a sub-proof ([`ProveError::SubProofRefused`]): what a deferred
/// node requires of the proof it verifies (`docs/deferred.md`), checked on the host before
/// anything is proved, so that the refusal is a sentence and not a node that does not prove.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SubProofRefusal {
    /// It stops at another phase. A deferred node verifies the complete combine root, which
    /// [`crate::Prover::prove`] returns; a compress proof attests to the same run under a key and
    /// a layout the node does not take.
    #[error(
        "it is a {phase:?} proof, and a deferred node verifies a complete combine root only: \
         prove the sub-program with `Prover::prove`"
    )]
    NotACombineRoot { phase: Phase },

    /// It was proved in the other mode: outside whitelist mode for a whitelist-mode prover, where
    /// nothing would authenticate its key, or in it for a prover that is not.
    #[error("{}", other_mode(.sub_proof_verify_keys))]
    OtherMode { sub_proof_verify_keys: bool },

    /// It was proved under another whitelist. Each rebuild of the whitelist changes its root, so
    /// a sub-proof made before one has to be proved again.
    #[error(
        "it was proved under the whitelist root {sub_proof:?}, and this prover's is {prover:?}: \
         a sub-proof must be proved under the whitelist of the tree that consumes it"
    )]
    OtherWhitelistRoot {
        sub_proof: [u32; 8],
        prover: [u32; 8],
    },

    /// Its verifying key is not a member of this prover's whitelist.
    #[error("its verifying key is not in this prover's whitelist")]
    KeyNotWhitelisted,

    /// It does not carry `flag_complete`, so it attests to a fragment of an execution.
    #[error("it is not a complete root (flag_complete != 1)")]
    Incomplete,

    /// Its own guest claimed sub-proofs, and committed them. A deferred node requires its
    /// sub-proof's deferred digest to be zero, so deferring goes one level only. The digest is
    /// what is checked: a sub-program that claims and never commits its claims carries zero and
    /// is not refused.
    #[error(
        "it claims sub-proofs itself (its deferred digest is {digest:?}), and a sub-proof may \
         not defer: deferring goes one level only"
    )]
    Defers { digest: [u32; 8] },
}

/// How a guest's claims differ from the sub-proofs a run was given
/// ([`ProveError::ClaimsMismatch`]). Claims and sub-proofs are counted from 0, the claims in the
/// order of the guest's `verify_pico_proof` calls and the sub-proofs in the order given.
///
/// A sub-proof backs a claim of the program it proves and of the output it committed. To say
/// which claim has no sub-proof, or which sub-proof no claim, the two lists are first held
/// against each other without their order, each sub-proof standing for one claim; the order is
/// named only when nothing else differs.
///
/// The guest commits one digest over all its claims, and the comparison that refuses a run is
/// made on that digest. To name what differs, the claims themselves are read off the emulated
/// run, and a reading is used only if it folds to the digest the guest committed, so a named
/// reason is a fact about the run. Where the claims cannot be read so, or the run is longer than
/// 2^26 cycles on the GPU pipeline, the reason is [`Self::Unnamed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ClaimMismatch {
    /// The guest made more claims than there are sub-proofs. Claim `index` is the first that
    /// none of them backs, and `program` is the program it claims.
    #[error(
        "a sub-proof is missing: the guest made {claims} claim(s) and {sub_proofs} sub-proof(s) \
         were given, and claim {index}, of the program {program}, is the first that none of \
         them backs"
    )]
    MissingSubProof {
        claims: usize,
        sub_proofs: usize,
        index: usize,
        program: crate::prover::ProgramId,
    },

    /// There are more sub-proofs than the guest made claims. Sub-proof `index` is the first that
    /// backs none of them.
    #[error(
        "a sub-proof is not claimed: the guest made {claims} claim(s) and {sub_proofs} \
         sub-proof(s) were given, and sub-proof {index} is the first that backs none of the \
         claims"
    )]
    ExtraSubProof {
        claims: usize,
        sub_proofs: usize,
        index: usize,
    },

    /// The sub-proofs are the ones the guest claims, in another order. `index` is the first
    /// place where the two orders differ.
    #[error(
        "the sub-proofs are in another order than the guest's claims: they are the proofs it \
         claims, and sub-proof {index} is the first out of place"
    )]
    WrongOrder { index: usize },

    /// As many sub-proofs as claims, and not the same ones. Claim `claim` is the first that no
    /// sub-proof backs, and none of the sub-proofs left without a claim is of the program it
    /// claims; sub-proof `sub_proof` is the first of those.
    #[error(
        "claim {claim} is of the program {claimed}, which no sub-proof left for it proves: \
         sub-proof {sub_proof}, which backs no claim, is a proof of the program {proved}"
    )]
    AnotherProgram {
        claim: usize,
        sub_proof: usize,
        claimed: crate::prover::ProgramId,
        proved: crate::prover::ProgramId,
    },

    /// As many sub-proofs as claims, and not the same ones. Claim `claim` is the first that no
    /// sub-proof backs, and sub-proof `sub_proof`, which backs no claim, is a proof of the
    /// program it claims with another output: the SHA-256 claimed is not the one of the bytes
    /// the sub-proof committed.
    #[error(
        "claim {claim} is of an output with SHA-256 {}, and sub-proof {sub_proof}, a proof of \
         the program it claims, committed bytes with SHA-256 {}",
        hex(.claimed),
        hex(.committed)
    )]
    AnotherOutput {
        claim: usize,
        sub_proof: usize,
        claimed: [u8; 32],
        committed: [u8; 32],
    },

    /// The claims were not read off the run: the guest does not make them through `pico-sdk`, or a
    /// `cuda` build's GPU pipeline was to prove a run of more than 2^26 cycles, which is not kept
    /// whole to read them. So only the two digests are known: what the guest committed, and what
    /// the chain over the `sub_proofs` sub-proofs given ends on.
    #[error(
        "it committed the deferred digest {committed:?}, and the chain over the {sub_proofs} \
         sub-proof(s) given ends on {expected:?}"
    )]
    Unnamed {
        committed: [u32; 8],
        expected: [u32; 8],
        sub_proofs: usize,
    },
}

/// [`SubProofRefusal::OtherMode`]'s message, by the mode the sub-proof was proved in.
fn other_mode(sub_proof_verify_keys: &bool) -> &'static str {
    if *sub_proof_verify_keys {
        "it was proved in whitelist mode, and this prover is not in it (verify_keys = false): \
         prove the two in one mode"
    } else {
        "it was proved outside whitelist mode (verify_keys = false), and this prover is in it: \
         nothing would authenticate the sub-proof's key. Prove the sub-program under the same \
         whitelist"
    }
}

/// The second half of [`ProveError::KeyNotWhitelisted`]'s message. The compress leaf is the same
/// for every guest, so its absence points at the artifact, not at the guest.
fn not_whitelisted_cause(phase: &Phase) -> &'static str {
    match phase {
        Phase::Compress => {
            "which has no compress leaf for this binary: the artifact is stale, or the compress \
             preset or tier row moved since it was built; rebuild it (`mle_build_vk_map`)"
        }
        _ => "which does not cover this guest's shapes",
    }
}

pub(crate) fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Why a value could not be read out of [`crate::CommittedValues`].
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// The bytes at the cursor are not a `T` in the encoding the guest's `io::commit` writes.
    #[error("cannot decode the committed bytes at offset {offset}: {source}")]
    Decode {
        offset: usize,
        #[source]
        source: bincode::Error,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unsupported_syscall_arrives_named() {
        let lifted = ProveError::from_emulate(EmulateError::Emulation(
            EmulationError::UnsupportedSyscall(SyscallCode::SHA_EXTEND as u32),
        ));
        match lifted {
            ProveError::UnsupportedSyscall { code, name } => {
                assert_eq!(code, SyscallCode::SHA_EXTEND as u32);
                assert_eq!(name, "SHA_EXTEND");
            }
            other => panic!("expected UnsupportedSyscall, got {other}"),
        }
    }

    #[test]
    fn a_code_outside_the_map_is_still_a_syscall_failure() {
        let lifted = ProveError::from_emulate(EmulateError::Emulation(
            EmulationError::UnsupportedSyscall(0xDEAD_BEEF),
        ));
        match lifted {
            ProveError::UnsupportedSyscall { code, name } => {
                assert_eq!(code, 0xDEAD_BEEF);
                assert_eq!(name, "unrecognised");
            }
            other => panic!("expected UnsupportedSyscall, got {other}"),
        }
    }

    #[test]
    fn any_other_emulation_failure_keeps_its_variant() {
        let lifted = ProveError::from_emulate(EmulateError::Emulation(
            pico_vm::emulator::riscv::emulator::AbnormalTermination::halt(1, 0).into(),
        ));
        assert!(matches!(lifted, ProveError::Emulate(_)), "got {lifted}");
    }

    /// A guest that fails is told apart from a run that could not be executed.
    #[test]
    fn a_guest_fault_is_told_from_a_host_failure() {
        let emulation = |e| ProveError::Emulate(EmulateError::Emulation(e));
        for (error, fault) in [
            (
                ProveError::UnsupportedSyscall {
                    code: 0x7ff,
                    name: "unrecognised".into(),
                },
                true,
            ),
            (
                emulation(EmulationError::InvalidHintRead("ptr".into())),
                true,
            ),
            (emulation(EmulationError::UnconstrainedEnd), true),
            (ProveError::UnprovableCommits("in part".into()), true),
            (
                emulation(EmulationError::InsufficientInput {
                    stream_ptr: 0,
                    stream_len: 0,
                }),
                false,
            ),
            (emulation(EmulationError::ExceededCycleLimit(1)), false),
            (ProveError::InvalidElf("not one".into()), false),
        ] {
            assert_eq!(error.is_guest_fault(), fault, "{error}");
            assert_eq!(error.exit_code(), None, "{error}");
        }
    }

    /// Every refusal of a guest's commits by the GPU pipeline has the name the checks ahead of it
    /// give, where they give one.
    #[cfg(feature = "cuda")]
    #[test]
    fn the_pipelines_refusals_of_commits_are_named_as_the_checks_ahead_of_it_name_them() {
        use distributed_vm::mle::{embed::EmbedError, GuestFailure, UnprovableCommit};
        let lifted = |commit, sub_proofs| {
            ProveError::from_embed(EmbedError::Guest(GuestFailure::Commit(commit)), sub_proofs)
        };
        let other = UnprovableCommit::OtherDigest {
            chunk: 3,
            committed: [1; 8],
            expected: [2; 8],
        };
        assert!(matches!(
            lifted(other, 0),
            ProveError::SubProofsMissing { committed } if committed == [1; 8]
        ));
        assert!(matches!(
            lifted(other, 4),
            ProveError::ClaimsMismatch {
                reason: ClaimMismatch::Unnamed { committed, expected, sub_proofs: 4 }
            } if committed == [1; 8] && expected == [2; 8]
        ));
        for commit in [
            UnprovableCommit::Partial { chunk: 3 },
            UnprovableCommit::ZeroAfterAnother { chunk: 3 },
            UnprovableCommit::Twice { chunks: [3, 5] },
        ] {
            let said = commit.to_string();
            assert!(matches!(
                lifted(commit, 1),
                ProveError::UnprovableCommits(reason) if reason == said
            ));
        }
    }
}
