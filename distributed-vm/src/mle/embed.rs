//! Embeddable single-node GPU proving: one ELF and stdin in, one verified whitelist-mode root out.
//!
//! Library callers (`pico-prover`'s `cuda` feature) use this instead of the CLI and its
//! environment: the program, the whitelist and the emulator options come in as arguments, and the
//! cards are the visible ones.

use std::{fmt, num::NonZeroUsize, sync::Arc};

#[cfg(feature = "cuda")]
use std::sync::atomic::Ordering;

use p3_koala_bear::KoalaBear;
use pico_vm::{
    emulator::{
        opts::EmulatorOpts,
        riscv::record::{GpuMemoryTier, TierAlreadySet},
    },
    machine::host_memory,
    mle::machine::vk_map::MleVkMap,
};

#[cfg(feature = "cuda")]
use pico_vm::emulator::stdin::EmulatorStdin;

#[cfg(feature = "cuda")]
use super::{
    config::Step, run_step, BlockJob, DeferredSubProofs, MleSingleNodeConfig, RootProofExport,
};

/// The program and whitelist a [`prove`] call proves under, carried on the single-node config.
#[derive(Clone)]
pub struct EmbeddedProgram {
    pub elf: Arc<[u8]>,
    pub whitelist: Arc<MleVkMap>,
    /// The root the apex accepts; the whitelist must carry it.
    pub trusted_root: [KoalaBear; 8],
    pub emulator_opts: EmulatorOpts,
    /// Records held at once, each in a pinned host history slot of one chunk: they bound how far
    /// emulation runs ahead of proving. All of them are pinned on the first prove and stay pinned,
    /// at that count, for the life of the process. See [`default_event_pool_size`] and
    /// [`pinned_event_bytes`].
    pub event_pool_size: NonZeroUsize,
    /// Interpreters replaying the snapshot thread's snapshots into records. See
    /// [`default_pipeline_workers`](pico_vm::proverchain::riscv::default_pipeline_workers).
    pub emulation_workers: NonZeroUsize,
    /// The caller's riscv machine for this program, already keygen'd on card 0 at this run's
    /// height, so the run adopts it instead of keygenning the program again. `None` keygens.
    pub riscv: Option<Arc<pico_vm::mle::machine::riscv::RiscvMachine>>,
}

/// The most [`default_event_pool_size`] picks; a larger count is the caller's to ask for.
pub const MAX_DEFAULT_EVENT_POOL_SIZE: NonZeroUsize = NonZeroUsize::new(32).unwrap();

/// The fewest [`default_event_pool_size`] picks, however small the host.
pub const MIN_DEFAULT_EVENT_POOL_SIZE: NonZeroUsize = NonZeroUsize::new(4).unwrap();

/// The share of the host's memory [`default_event_pool_size`] lets the slots pin.
pub const DEFAULT_PINNED_EVENT_FRACTION: f64 = 0.25;

/// The most of the host's memory the slots may pin; the rest is the emulation's and the provers'
/// working set. A count past it is refused up front instead of failing mid-run.
pub const MAX_PINNED_EVENT_FRACTION: f64 = 0.5;

/// [`EmbeddedProgram::event_pool_size`]'s default: [`host_memory::LOW_MEMORY_EVENT_POOL`] on a
/// low-memory host, else as many slots as fit in [`DEFAULT_PINNED_EVENT_FRACTION`] of this host's
/// memory, between [`MIN_DEFAULT_EVENT_POOL_SIZE`] and [`MAX_DEFAULT_EVENT_POOL_SIZE`].
pub fn default_event_pool_size() -> NonZeroUsize {
    if host_memory::low_memory_host() {
        return NonZeroUsize::new(host_memory::LOW_MEMORY_EVENT_POOL).expect("not 0");
    }
    let slot = pico_vm::emulator::riscv::record_slots::slot_bytes() as f64;
    let fit = (host_memory::host_bytes() as f64 * DEFAULT_PINNED_EVENT_FRACTION / slot) as usize;
    NonZeroUsize::new(fit.clamp(
        MIN_DEFAULT_EVENT_POOL_SIZE.get(),
        MAX_DEFAULT_EVENT_POOL_SIZE.get(),
    ))
    .expect("the minimum is not 0")
}

/// Host memory `pool_size` history slots pin.
pub fn pinned_event_bytes(pool_size: NonZeroUsize) -> u64 {
    (pool_size.get() as u64)
        .saturating_mul(pico_vm::emulator::riscv::record_slots::slot_bytes() as u64)
}

impl fmt::Debug for EmbeddedProgram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbeddedProgram")
            .field("elf_len", &self.elf.len())
            .field("trusted_root", &self.trusted_root)
            .field("emulator_opts", &self.emulator_opts)
            .field("event_pool_size", &self.event_pool_size)
            .field("emulation_workers", &self.emulation_workers)
            .finish_non_exhaustive()
    }
}

/// Smallest card the 24 GB tier fits on. A nominal 24 GB card reports a little under 24 GiB.
pub const MIN_CARD_BYTES: usize = 22 << 30;
/// Smallest card that gets the 32 GB tier.
pub const TIER_32GB_CARD_BYTES: usize = 30 << 30;

#[derive(Debug)]
pub enum EmbedError {
    NoDevice(String),
    CardTooSmall {
        card: usize,
        bytes: usize,
    },
    WhitelistRootMismatch,
    /// An earlier emulation latched another memory tier than the cards need.
    TierLatched(TierAlreadySet),
    /// The history slots cannot hold one chunk's replay segments, so the run could not finish.
    EventPoolTooSmall(String),
    /// The history slots would pin more of the host's memory than [`MAX_PINNED_EVENT_FRACTION`].
    EventPoolTooLarge {
        pool_size: usize,
        pinned_bytes: u64,
        host_bytes: u64,
    },
    /// The history slots could not be pinned, or this process pinned another count already.
    EventPoolPin(String),
    /// A pipeline setting in the environment does not parse, or the run cannot be made as it is
    /// asked for: sub-proofs on two machines, or an empty list of them. Nothing was started.
    BadSetting(String),
    NoRoot,
    /// The guest's emulation failed, the emulator panicked (a host-side emulator bug included), or
    /// a chunk was refused before it was proved: for its shape, for the run's cross-chunk rows, or
    /// for the digests it commits. The run was drained, and the process can prove again.
    Guest(super::GuestFailure),
    /// A card ran out of memory. The run was drained and the process can prove again; a smaller
    /// guest, or a larger card, proves.
    OutOfMemory(String),
    Panicked(String),
    /// An earlier call failed and may have left the pipeline's threads and scheduler mid-run.
    Poisoned,
}

impl fmt::Display for EmbedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDevice(e) => write!(f, "no usable CUDA device: {e}"),
            Self::CardTooSmall { card, bytes } => write!(
                f,
                "card {card} has {:.1} GiB; GPU proving needs at least {} GiB",
                *bytes as f64 / (1u64 << 30) as f64,
                MIN_CARD_BYTES >> 30
            ),
            Self::WhitelistRootMismatch => {
                write!(f, "the whitelist does not carry the trusted root")
            }
            Self::TierLatched(e) => write!(f, "{e}"),
            Self::EventPoolTooSmall(why) => write!(f, "{why}; raise the event pool size"),
            Self::EventPoolPin(why) => write!(f, "{why}"),
            Self::BadSetting(why) => write!(f, "{why}"),
            Self::EventPoolTooLarge {
                pool_size,
                pinned_bytes,
                host_bytes,
            } => write!(
                f,
                "{pool_size} history slots would pin {:.0} GiB of this host's {:.0} GiB; \
                 lower the pool size",
                *pinned_bytes as f64 / (1u64 << 30) as f64,
                *host_bytes as f64 / (1u64 << 30) as f64,
            ),
            Self::NoRoot => write!(f, "the pipeline produced no root proof"),
            Self::Guest(failure) => write!(f, "the guest failed: {failure}"),
            Self::OutOfMemory(msg) => write!(f, "a card ran out of memory: {msg}"),
            Self::Panicked(msg) => write!(f, "GPU proving failed: {msg}"),
            Self::Poisoned => write!(
                f,
                "a previous GPU prove failed in this process; restart the process to prove again"
            ),
        }
    }
}

impl std::error::Error for EmbedError {}

/// The visible cards and the memory tier they get.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuResources {
    pub cards: usize,
    /// Total memory of the smallest card, in bytes.
    pub min_card_bytes: usize,
}

impl GpuResources {
    /// The memory tier matching the smallest card.
    pub fn memory_tier(&self) -> GpuMemoryTier {
        if self.min_card_bytes >= TIER_32GB_CARD_BYTES {
            GpuMemoryTier::Tier32GB
        } else {
            GpuMemoryTier::Tier24GB
        }
    }
}

/// The riscv machine card 0 proves on between runs: the caller's, when the last run adopted it.
/// For tests.
#[cfg(feature = "cuda")]
#[doc(hidden)]
pub fn card0_riscv() -> Option<Arc<pico_vm::mle::machine::riscv::RiscvMachine>> {
    super::resident_card0_riscv()
}

/// Latches the precompile-split memory tier for the visible cards (`PICO_GPU_MEM` overrides)
/// before any emulation reads it. Fails if an earlier emulation latched another tier.
#[cfg(feature = "cuda")]
pub fn init_memory_tier() -> Result<GpuResources, EmbedError> {
    use pico_vm::emulator::riscv::record::{gpu_memory_tier_from_env, init_prover_hardware_config};

    let gpus = gpu_resources()?;
    let tier = gpu_memory_tier_from_env().unwrap_or(gpus.memory_tier());
    init_prover_hardware_config(tier).map_err(EmbedError::TierLatched)?;
    Ok(gpus)
}

/// Counts the visible cards and checks each is big enough.
#[cfg(feature = "cuda")]
pub fn gpu_resources() -> Result<GpuResources, EmbedError> {
    use pico_vm::mle::cuda_mle::runtime::{context::set_device, memory_manager::device_mem_info};

    let cards = cudart::device::get_device_count()
        .map_err(|e| EmbedError::NoDevice(format!("{e:?}")))? as usize;
    if cards == 0 {
        return Err(EmbedError::NoDevice("device count is 0".into()));
    }
    let mut min_card_bytes = usize::MAX;
    for card in 0..cards {
        set_device(card as i32).map_err(|e| EmbedError::NoDevice(format!("{e:?}")))?;
        let (_, total) = device_mem_info();
        if total < MIN_CARD_BYTES {
            return Err(EmbedError::CardTooSmall { card, bytes: total });
        }
        min_card_bytes = min_card_bytes.min(total);
    }
    set_device(0).map_err(|e| EmbedError::NoDevice(format!("{e:?}")))?;
    Ok(GpuResources {
        cards,
        min_card_bytes,
    })
}

/// A verified root and what the run committed.
#[cfg(feature = "cuda")]
pub struct EmbeddedProof {
    /// The root in `mle-core`'s wire format, with its vk (`root_vk` is always set here).
    pub root: RootProofExport,
    /// The bytes the guest committed; the root's `committed_value_digest` binds them.
    pub committed: Vec<u8>,
    pub cycles: u64,
    /// The chunk proofs under the root, one per emulation record.
    pub chunks: usize,
    /// The guest's misaligned loads and stores outside unconstrained blocks, as the emulation
    /// counted them; no proof binds it.
    pub misaligned_accesses: u64,
}

/// Set once a pipeline run fails other than by its guest or a card running out of memory (a device
/// error, a panicking stage, no root): the process proves nothing more.
#[cfg(feature = "cuda")]
static POISONED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether every later [`prove`] in this process returns [`EmbedError::Poisoned`]: for a caller
/// with work of its own to do before it calls.
#[cfg(feature = "cuda")]
pub fn poisoned() -> bool {
    POISONED.load(Ordering::Acquire)
}

/// Proves `program` on `stdin` to one complete whitelist-mode root on all visible cards, and
/// verifies it with the apex before returning. One call at a time per process. A guest whose
/// emulation fails, with a chunk refused as [`super::GuestFailure::CatchAllShape`], past the
/// global LogUp's real-row limit ([`super::GuestFailure::TooManyGlobalRows`]), or with a chunk
/// whose commits cannot be proved ([`super::GuestFailure::Commit`]), returns
/// [`EmbedError::Guest`] and leaves the process able to prove; so does a run a card ran out of
/// memory in, as [`EmbedError::OutOfMemory`], once the drain left every card healthy, no history
/// slot held and the cards' pools where the run found them ([`recoverable`]). After any
/// other failed run every later call returns [`EmbedError::Poisoned`].
///
/// `deferred` are the sub-proofs of a run whose guest claims any. The caller has held the guest's
/// claims against them, and the deferred node's key against the whitelist.
///
/// The memory tier is latched as [`init_memory_tier`] does; a caller that emulates before its
/// first call should run that first.
#[cfg(feature = "cuda")]
pub fn prove(
    program: EmbeddedProgram,
    stdin: EmulatorStdin,
    deferred: Option<DeferredSubProofs>,
) -> Result<EmbeddedProof, EmbedError> {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    if poisoned() {
        return Err(EmbedError::Poisoned);
    }

    if program.whitelist.root() != program.trusted_root {
        return Err(EmbedError::WhitelistRootMismatch);
    }
    check_pinned_memory(&program)?;
    super::deferred_records_bound().map_err(EmbedError::BadSetting)?;
    super::global_logup_group_len_setting().map_err(EmbedError::BadSetting)?;
    host_memory::host_mem_setting().map_err(EmbedError::BadSetting)?;
    pico_vm::mle::inject::validate().map_err(EmbedError::BadSetting)?;
    super::refuse_deferred_run(
        deferred.as_ref().map(|d| d.roots.len()),
        super::mle_two_machine_requested(),
    )
    .map_err(EmbedError::BadSetting)?;
    let gpus = init_memory_tier()?;
    pico_vm::emulator::riscv::record_slots::try_init_record_slots(program.event_pool_size)
        .map_err(EmbedError::EventPoolPin)?;

    let cfg = MleSingleNodeConfig {
        step: Step::Combine,
        elf: "embedded".into(),
        n: 0,
        prover_count: gpus.cards,
        // The height the whitelist's shapes are sized for.
        log_stacked_height: pico_vm::mle::machine::riscv::DEFAULT_LOG_STACKED_HEIGHT,
        embedded: Some(program),
    };
    *RUN_START.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_step(
            &cfg,
            None,
            Some(BlockJob {
                block: 0,
                stdin,
                deferred,
            }),
        )
    }));
    let mut outcome = match outcome {
        Ok(outcome) => outcome,
        Err(payload) => {
            POISONED.store(true, Ordering::Release);
            return Err(EmbedError::Panicked(super::watch::panic_message(&*payload)));
        }
    };
    // A stage failed and the run drained: the process proves again only after a card ran out of
    // memory and left nothing behind. This outranks a guest failure in the same run.
    if let Some(message) = outcome.stage_failure.take() {
        let failures = super::watch::all_failures();
        let guest_failed = outcome.guest_failure.is_some();
        let start = RUN_START.lock().unwrap_or_else(|e| e.into_inner()).take();
        let dropped = start
            .as_ref()
            .map_or(0, |(run, _)| super::drop_pk_keys_added_in(*run));
        let start = start.as_ref().map(|(_, pools)| pools.as_slice());
        match recoverable(&message, &failures, guest_failed, &gpus, start) {
            Ok(()) => {
                tracing::warn!(
                    "embedded run drained after a card ran out of memory; dropped the {dropped} \
                     recursion key(s) it added, and the process proves again"
                );
                if !guest_failed {
                    return Err(EmbedError::OutOfMemory(message));
                }
            }
            Err(why) => {
                POISONED.store(true, Ordering::Release);
                return Err(EmbedError::Panicked(format!(
                    "{message} (the process is poisoned: {why})"
                )));
            }
        }
    }
    // The guest failed and the run drained cleanly: the process can prove again.
    if let Some(failure) = outcome.guest_failure.take() {
        return Err(EmbedError::Guest(failure));
    }
    let Some(root) = outcome.root.take() else {
        POISONED.store(true, Ordering::Release);
        return Err(EmbedError::NoRoot);
    };
    Ok(EmbeddedProof {
        root,
        committed: outcome.committed,
        cycles: outcome.cycles,
        chunks: outcome.chunks,
        misaligned_accesses: outcome.misaligned_accesses,
    })
}

/// Bytes the application holds from each card's pools, after every queued free has run.
#[cfg(feature = "cuda")]
fn pool_bytes_used(cards: usize) -> Vec<u64> {
    pool_bytes_used_and_most(cards)
        .into_iter()
        .map(|(used, _)| used)
        .collect()
}

/// [`pool_bytes_used`], and starts each card's high-water mark anew
/// ([`pool_bytes_used_and_most`]).
#[cfg(feature = "cuda")]
pub(super) fn pool_bytes_used_resetting_peak(cards: usize) -> Vec<u64> {
    let used = pool_bytes_used(cards);
    (0..cards).for_each(pico_vm::mle::cuda_mle::runtime::memory_manager::reset_pool_high_water);
    used
}

/// [`pool_bytes_used`] of each card, with the most it has held since its high-water mark was last
/// reset. The calling thread stays on its card.
#[cfg(feature = "cuda")]
pub(super) fn pool_bytes_used_and_most(cards: usize) -> Vec<(u64, u64)> {
    use pico_vm::mle::cuda_mle::runtime::{
        context::{get_device, set_device},
        memory_manager::pool_bytes_for,
        stream::device_synchronize,
    };
    let bound = get_device().ok();
    let used = (0..cards)
        .map(|card| {
            if set_device(card as i32).is_ok() {
                let _ = device_synchronize();
            }
            let pools = pool_bytes_for(card);
            (pools.used_total(), pools.used_high_total())
        })
        .collect();
    if let Some(card) = bound {
        let _ = set_device(card);
    }
    used
}

/// The run's [`pico_vm::mle::machine::PK_CACHE_RUN`] and each card's pool bytes once its resident
/// machines exist: what a failed run's drain must return the pools to. Set by [`mark_run_start`].
#[cfg(feature = "cuda")]
static RUN_START: std::sync::Mutex<Option<(u64, Vec<u64>)>> = std::sync::Mutex::new(None);

/// Starts the run with its resident machines built (rebuilt, for a new program) and before
/// anything of the run itself: records the cards' pool use, and tags the recursion keys added from
/// here on as this run's. Setup's warmup keys stay with the run before, so a failed run never
/// drops them.
#[cfg(feature = "cuda")]
pub(crate) fn mark_run_start(cards: usize) {
    let pools = pool_bytes_used(cards);
    let run = pico_vm::mle::machine::PK_CACHE_RUN.fetch_add(1, Ordering::Relaxed) + 1;
    *RUN_START.lock().unwrap_or_else(|e| e.into_inner()) = Some((run, pools));
}

/// Pool growth past the run's start that is no leak: the allocator's rounding.
#[cfg(feature = "cuda")]
const POOL_MARGIN_BYTES: u64 = 256 << 20;

/// What the recovered runs together may leave behind on a card, each within
/// [`POOL_MARGIN_BYTES`]: past it, growth that keeps coming back is a leak.
#[cfg(feature = "cuda")]
const RECOVERED_GROWTH_BUDGET: u64 = 4 * POOL_MARGIN_BYTES;

/// Each card's growth summed over the runs that recovered.
#[cfg(feature = "cuda")]
static RECOVERED_GROWTH: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());

/// Whether a drained run whose stage failures were `failures` (the run's failure `message` first
/// among them) leaves the process able to prove:
/// - a card ran out of memory, and every other failure is that or a neighbour's symptom of it
///   (with the guest failed too, symptoms alone are its drain);
/// - every card synchronizes with no error pending, so no context is dead;
/// - no history slot is still held;
/// - with the keys the run added dropped, each card's pools are back within
///   [`POOL_MARGIN_BYTES`] of the run's `start`, and the growth recovered runs left behind stays
///   within [`RECOVERED_GROWTH_BUDGET`].
#[cfg(feature = "cuda")]
fn recoverable(
    message: &str,
    failures: &[String],
    guest_failed: bool,
    gpus: &GpuResources,
    start: Option<&[u64]>,
) -> Result<(), String> {
    use super::watch::{is_device_oom, is_symptom};
    let oom = is_device_oom(message);
    if !(oom || guest_failed && is_symptom(message)) {
        return Err("the stage failed other than by running out of memory".into());
    }
    if let Some(other) = failures
        .iter()
        .find(|m| !is_device_oom(m) && !is_symptom(m))
    {
        return Err(format!("another stage failed too: {other}"));
    }
    device_health(gpus.cards)?;
    if let Some(held) =
        pico_vm::emulator::riscv::record_slots::slots_outstanding().filter(|&held| held > 0)
    {
        return Err(format!(
            "{held} history slot(s) are still held after the drain"
        ));
    }
    let start = start.ok_or("the run failed before its machines were built")?;
    let after = pool_bytes_used(gpus.cards);
    let mut recovered = RECOVERED_GROWTH.lock().unwrap_or_else(|e| e.into_inner());
    recovered.resize(gpus.cards, 0);
    for (card, (&after, &start)) in after.iter().zip(start).enumerate() {
        let growth = after.saturating_sub(start);
        if growth > POOL_MARGIN_BYTES {
            return Err(format!(
                "card {card}'s pools hold {after} bytes after the drain, {start} at the run's start"
            ));
        }
        if recovered[card] + growth > RECOVERED_GROWTH_BUDGET {
            return Err(format!(
                "card {card}'s recovered runs have left {} bytes behind",
                recovered[card] + growth
            ));
        }
    }
    for (card, (&after, &start)) in after.iter().zip(start).enumerate() {
        recovered[card] += after.saturating_sub(start);
    }
    Ok(())
}

/// Every card synchronizes, and has no error pending: a sticky error (a kernel's illegal access)
/// leaves the context dead.
#[cfg(feature = "cuda")]
fn device_health(cards: usize) -> Result<(), String> {
    use pico_vm::mle::cuda_mle::runtime::{
        context::{get_device, set_device},
        stream::{device_synchronize, take_last_error},
    };
    let bound = get_device().ok();
    let health = (0..cards).try_for_each(|card| {
        set_device(card as i32).map_err(|e| format!("card {card} cannot be bound: {e:?}"))?;
        device_synchronize().map_err(|e| format!("card {card} fails to synchronize: {e}"))?;
        take_last_error().map_err(|e| format!("card {card} has an error pending: {e}"))
    });
    if let Some(card) = bound {
        let _ = set_device(card);
    }
    health
}

/// Refuses history slots too few for one chunk's replay segments, or that would pin more than
/// [`MAX_PINNED_EVENT_FRACTION`] of the host: up front, where a refusal poisons nothing.
#[cfg(feature = "cuda")]
fn check_pinned_memory(program: &EmbeddedProgram) -> Result<(), EmbedError> {
    use pico_vm::proverchain::riscv::{chunk_segments, history_slot_refusal};
    let slots = program.event_pool_size.get();
    let segments = chunk_segments(program.emulator_opts.snapshot_main);
    if let Some(why) = history_slot_refusal(Ok(Some(program.event_pool_size)), segments) {
        return Err(EmbedError::EventPoolTooSmall(why));
    }
    let host_bytes = host_memory::host_bytes();
    let pinned_bytes = pinned_event_bytes(program.event_pool_size);
    // `0`: the host's memory could not be read, so there is nothing to check against.
    if host_bytes > 0 && pinned_bytes as f64 > host_bytes as f64 * MAX_PINNED_EVENT_FRACTION {
        return Err(EmbedError::EventPoolTooLarge {
            pool_size: slots,
            pinned_bytes,
            host_bytes,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_tier_follows_the_smallest_card() {
        let tier = |gib: usize| {
            GpuResources {
                cards: 1,
                min_card_bytes: gib << 30,
            }
            .memory_tier()
        };
        assert_eq!(tier(23), GpuMemoryTier::Tier24GB);
        assert_eq!(tier(31), GpuMemoryTier::Tier32GB);
        assert_eq!(tier(80), GpuMemoryTier::Tier32GB);
    }
}
