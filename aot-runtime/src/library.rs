//! A guest's AOT program in a dynamic library built at run time, and what the host hands it.
//!
//! The library is a `cdylib` built from this crate's exact sources, toolchain and layout features,
//! with [`export_library!`] naming the generated `pico_aot_dispatch::AOT`. Generated code reads and
//! writes the emulator's fields directly, so host and library share every layout the code touches;
//! [`LibraryDescriptor`] carries a [`layout_fingerprint`] for the host to hold against its own
//! before it touches anything else in the library.
//!
//! The library holds its own copy of this crate, `pico-vm` and their dependencies, with their own
//! statics. [`HostLink`] points those the library's code reaches at the host's: the global
//! allocator, since memory crosses the boundary in both directions; the `log` and `tracing`
//! sinks; and the history-slot take of a chunk's first write, whose arena and turn are the host's.
//! The set is the one a symbol audit of a built library found; a static added on the library's
//! path is silent until a record-parity run catches it. The stage ledger's precompile timers stay
//! the library's own, so a ledger run misses those the library times. The sinks are the ones the
//! host has when it loads the library: set up logging first.

use std::{
    alloc::{GlobalAlloc, Layout},
    sync::atomic::{AtomicPtr, Ordering},
};

use pico_vm::{
    chips::chips::riscv_memory::event::MemoryRecord,
    emulator::riscv::{event_types::RvChunk, history::ExecutionHistory, record_slots},
};

use crate::{AotEmulatorCore, AotProgram};

/// What [`LibraryDescriptor`] and [`HostLink`] look like; raised whenever either changes.
pub const LIBRARY_ABI_VERSION: u32 = 3;

/// The symbol [`export_library!`] exports: `extern "C" fn() -> *const LibraryDescriptor`.
pub const LIBRARY_ENTRY: &str = "pico_aot_library";

// `SOURCE_FINGERPRINT`, a hash of the Pico sources a library builds (0 without them), and
// `RUSTC_VERSION` (`build.rs`).
include!(concat!(env!("OUT_DIR"), "/fingerprint.rs"));

/// What a library exports under [`LIBRARY_ENTRY`]. The first four fields are read before the
/// rest: the others are Rust types, sound to touch only once all four match the host's.
#[repr(C)]
pub struct LibraryDescriptor {
    pub abi_version: u32,
    pub layout: u64,
    /// The [`SOURCE_FINGERPRINT`] of the sources the library was built from.
    pub source: u64,
    /// [`rustc_fingerprint`] of the compiler that built the library.
    pub rustc: u64,
    /// Points the library's statics at the host's. Called once, before the program first runs.
    pub link: unsafe extern "C" fn(*const HostLink),
    /// [`behaviour_probe`], as the library computes it.
    pub probe: fn(&ProbeSample) -> u64,
    pub program: &'static AotProgram,
}

impl LibraryDescriptor {
    pub const fn new(program: &'static AotProgram) -> Self {
        Self {
            abi_version: LIBRARY_ABI_VERSION,
            layout: layout_fingerprint(),
            source: SOURCE_FINGERPRINT,
            rustc: rustc_fingerprint(),
            link,
            probe: behaviour_probe,
            program,
        }
    }
}

/// 64-bit FNV-1a offset basis: the hash's starting value.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// `hash` with `bytes` folded in by 64-bit FNV-1a.
const fn fnv(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut i = 0;
    while i < bytes.len() {
        hash = (hash ^ bytes[i] as u64).wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    hash
}

/// An FNV-1a hash of [`RUSTC_VERSION`].
pub const fn rustc_fingerprint() -> u64 {
    fnv(FNV_OFFSET_BASIS, RUSTC_VERSION.as_bytes())
}

/// The `pico-aot-runtime` features a library for this host is built with: the host's own
/// [`pico_vm::AOT_LIBRARY_FEATURES`], as this crate names them.
pub fn library_features() -> Vec<&'static str> {
    pico_vm::AOT_LIBRARY_FEATURES
        .iter()
        .map(|&feature| match feature {
            "test-utils" if crate::RECORDER_CHECK => "recorder-check",
            "test-utils" => "vm-test-utils",
            other => other,
        })
        .collect()
}

/// The host's side of the statics a library's code reaches; see the module docs.
pub struct HostLink {
    pub alloc: unsafe fn(Layout) -> *mut u8,
    pub alloc_zeroed: unsafe fn(Layout) -> *mut u8,
    pub dealloc: unsafe fn(*mut u8, Layout),
    pub realloc: unsafe fn(*mut u8, Layout, usize) -> *mut u8,
    pub logger: &'static dyn log::Log,
    pub max_level: log::LevelFilter,
    pub dispatch: tracing::Dispatch,
    pub take_history_slot: fn(RvChunk) -> Option<ExecutionHistory>,
}

impl HostLink {
    /// This process's own: what a host hands the libraries it loads. It takes the current default
    /// dispatcher, so a `load` inside `tracing::dispatcher::with_default` makes that scoped
    /// subscriber the library's global one for good.
    pub fn here() -> Self {
        Self {
            alloc: std::alloc::alloc,
            alloc_zeroed: std::alloc::alloc_zeroed,
            dealloc: std::alloc::dealloc,
            realloc: std::alloc::realloc,
            logger: log::logger(),
            max_level: log::max_level(),
            dispatch: tracing::dispatcher::get_default(Clone::clone),
            take_history_slot: record_slots::take_history_slot_here,
        }
    }
}

/// The host's allocator, once [`link`] has run; null before.
static HOST_ALLOCATOR: AtomicPtr<HostLink> = AtomicPtr::new(std::ptr::null_mut());

/// A library's global allocator: the host's, so memory either side allocates the other can free.
pub struct HostAllocator;

impl HostAllocator {
    #[inline(always)]
    fn host() -> &'static HostLink {
        let host = HOST_ALLOCATOR.load(Ordering::Acquire);
        if host.is_null() {
            // Nothing in the library runs before the host links it; an allocation here would be
            // freed by an allocator that never made it.
            std::process::abort();
        }
        // SAFETY: `link` stores a leaked, never-freed `HostLink`.
        unsafe { &*host }
    }
}

// SAFETY: every call goes to the host's global allocator, which upholds `GlobalAlloc`'s contract.
unsafe impl GlobalAlloc for HostAllocator {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { (Self::host().alloc)(layout) }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { (Self::host().alloc_zeroed)(layout) }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { (Self::host().dealloc)(ptr, layout) }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe { (Self::host().realloc)(ptr, layout, new_size) }
    }
}

/// [`LibraryDescriptor::link`]: runs in the library, on its copies of the statics.
///
/// # Safety
///
/// `host` points at a valid [`HostLink`] of a host whose [`layout_fingerprint`] and
/// [`LIBRARY_ABI_VERSION`] are the library's. Called once.
unsafe extern "C" fn link(host: *const HostLink) {
    // SAFETY: the caller's contract.
    let host = unsafe { &*host };
    // The allocator's own copy, made with the host's `alloc` directly: the library's global
    // allocator is this route, not set yet. Never freed.
    let layout = Layout::new::<HostLink>();
    // SAFETY: `HostLink` is not zero-sized.
    let kept = unsafe { (host.alloc)(layout) }.cast::<HostLink>();
    if kept.is_null() {
        std::alloc::handle_alloc_error(layout);
    }
    // SAFETY: freshly allocated for a `HostLink`.
    unsafe {
        kept.write(HostLink {
            dispatch: host.dispatch.clone(),
            ..*host
        })
    };
    HOST_ALLOCATOR.store(kept, Ordering::Release);
    // The library's `log` and `tracing` statics are fresh, so neither is set yet.
    let _ = log::set_logger(host.logger);
    log::set_max_level(host.max_level);
    let _ = tracing::dispatcher::set_global_default(host.dispatch.clone());
    // The library's tracing statics are fresh: rebuild its level and interest for the host's
    // subscriber, or every event in library code stays filtered out.
    tracing::callsite::rebuild_interest_cache();
    record_slots::route_history_slots(host.take_history_slot);
}

/// What [`behaviour_probe`] reads: a core, with the hooks every core registers, and a map of the
/// type a core's unconstrained-block state keeps its memory diff in, both built by the host.
pub struct ProbeSample {
    pub core: AotEmulatorCore,
    pub records: hashbrown::HashMap<u64, MemoryRecord>,
}

/// Reads a host-built sample's hash maps the way the runtime does, by lookups and walks, folded
/// into one number. Host and library compute it on the same sample: a library whose dependencies
/// hash or lay out a map otherwise than the host's (another `Cargo.lock`) reads it otherwise, which
/// the layout fingerprint cannot see.
pub fn behaviour_probe(sample: &ProbeSample) -> u64 {
    let ProbeSample { core, records } = sample;
    let mut hash = FNV_OFFSET_BASIS;
    let mut mix = |word: u64| hash = fnv(hash, &word.to_le_bytes());
    for code in 0..512u32 {
        mix(u64::from(core.hook_map.contains_key(&code)));
    }
    for code in core.hook_map.keys() {
        mix(u64::from(*code));
    }
    for addr in 0..512u64 {
        mix(records
            .get(&(addr * 8))
            .map_or(u64::MAX, |record| record.value));
    }
    for (addr, record) in records {
        mix(*addr);
        mix(record.value);
    }
    hash
}

/// The sample [`behaviour_probe`] reads: a fresh core and a few hundred memory records.
#[cfg(feature = "loader")]
fn probe_sample() -> ProbeSample {
    use pico_vm::compiler::riscv::program::Program;

    let core = AotEmulatorCore::new(std::sync::Arc::new(Program::default()), Vec::new());
    let mut records = hashbrown::HashMap::new();
    for addr in 0..384u64 {
        records.insert(
            addr * 8 + (addr % 3) * 8,
            MemoryRecord {
                chunk: 1,
                timestamp: addr as u32,
                value: addr.wrapping_mul(0x9e37_79b9_7f4a_7c15),
            },
        );
    }
    ProbeSample { core, records }
}

/// Sizes and alignments of the types generated code and the host share, folded with
/// [`LIBRARY_ABI_VERSION`]: equal on both sides of a boundary built from the same sources and
/// layout features, and the place of every field of the core. A tripwire, not a proof: a type
/// nested deeper may still differ within the same size.
pub const fn layout_fingerprint() -> u64 {
    use std::mem::{align_of, offset_of, size_of};

    use pico_vm::{
        compiler::riscv::{instruction::Instruction, program::Program},
        emulator::riscv::{
            memory::ContiguousRiscvMemory, record::EmulationRecord, riscv_emulator::EmulationError,
            state::RiscvEmulationState,
        },
    };

    use crate::emulator::AotEmulatorCore;

    let words = [
        LIBRARY_ABI_VERSION as usize,
        size_of::<AotEmulatorCore>(),
        align_of::<AotEmulatorCore>(),
        size_of::<AotProgram>(),
        size_of::<ContiguousRiscvMemory>(),
        align_of::<ContiguousRiscvMemory>(),
        size_of::<RiscvEmulationState>(),
        size_of::<EmulationRecord>(),
        align_of::<EmulationRecord>(),
        size_of::<ExecutionHistory>(),
        size_of::<EmulationError>(),
        size_of::<Program>(),
        size_of::<Instruction>(),
        size_of::<HostLink>(),
        size_of::<LibraryDescriptor>(),
        // Where each field sits: two builds whose fields differ in size or niche can reorder them
        // within the same total size.
        offset_of!(AotEmulatorCore, program),
        offset_of!(AotEmulatorCore, registers),
        offset_of!(AotEmulatorCore, pc),
        offset_of!(AotEmulatorCore, insn_count),
        offset_of!(AotEmulatorCore, misaligned_accesses),
        offset_of!(AotEmulatorCore, current_chunk),
        offset_of!(AotEmulatorCore, current_batch),
        offset_of!(AotEmulatorCore, clk),
        offset_of!(AotEmulatorCore, max_syscall_cycles),
        offset_of!(AotEmulatorCore, memory),
        offset_of!(AotEmulatorCore, input_stream),
        offset_of!(AotEmulatorCore, input_stream_ptr),
        offset_of!(AotEmulatorCore, uninitialized_memory),
        offset_of!(AotEmulatorCore, hook_map),
        offset_of!(AotEmulatorCore, stdout),
        offset_of!(AotEmulatorCore, stderr),
        offset_of!(AotEmulatorCore, batch_chunk_target),
        offset_of!(AotEmulatorCore, batch_chunks_emulated),
        offset_of!(AotEmulatorCore, batch_stop),
        offset_of!(AotEmulatorCore, chunk_split_config),
        offset_of!(AotEmulatorCore, batch_start_registers),
        offset_of!(AotEmulatorCore, touched_registers),
        offset_of!(AotEmulatorCore, memory_snapshot),
        offset_of!(AotEmulatorCore, memory_snapshot_clean),
        offset_of!(AotEmulatorCore, next_sub_yield),
        offset_of!(AotEmulatorCore, replay_target),
        offset_of!(AotEmulatorCore, final_segment),
        offset_of!(AotEmulatorCore, public_values_stream),
        offset_of!(AotEmulatorCore, committed_value_digest),
        offset_of!(AotEmulatorCore, deferred_proofs_digest),
        offset_of!(AotEmulatorCore, chunk_split_state),
        offset_of!(AotEmulatorCore, unconstrained_state),
        offset_of!(AotEmulatorCore, compiled_block_dispatches),
        offset_of!(AotEmulatorCore, fallback_insns),
        offset_of!(AotEmulatorCore, recorder_body_dispatches),
        offset_of!(AotEmulatorCore, recorder_body_insns),
        offset_of!(AotEmulatorCore, recorder_direct_insns),
        offset_of!(AotEmulatorCore, sink),
        offset_of!(AotEmulatorCore, snapshot_counts),
        offset_of!(AotEmulatorCore, role),
        offset_of!(AotEmulatorCore, fault),
        offset_of!(AotEmulatorCore, code),
    ];
    let mut hash = FNV_OFFSET_BASIS;
    let mut i = 0;
    while i < words.len() {
        hash = fnv(hash, &(words[i] as u64).to_le_bytes());
        i += 1;
    }
    hash
}

/// An entry point of a program; see [`AotProgram::run`].
type Entry = fn(&mut AotEmulatorCore) -> Result<(), String>;

/// `program` with `run` and `run_record`, the library's [`contain`]ed wrappers of its entry points,
/// in their place; a program without a recording entry point keeps none.
#[doc(hidden)]
pub const fn contained(program: &AotProgram, run: Entry, run_record: Entry) -> AotProgram {
    AotProgram {
        run,
        run_record: match program.run_record {
            Some(_) => Some(run_record),
            None => None,
        },
        ..*program
    }
}

/// Runs `entry` on `emu`, with a panic in it returned as an error. A panic unwinding out of the
/// library is foreign to the host's std, which aborts the process on it. After a panic `emu` is
/// left mid-run, so the error ends the run.
#[doc(hidden)]
pub fn contain(
    emu: &mut AotEmulatorCore,
    entry: impl FnOnce(&mut AotEmulatorCore) -> Result<(), String>,
) -> Result<(), String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| entry(emu))).unwrap_or_else(|panic| {
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or("a non-string payload");
        Err(format!("the AOT library panicked: {message}"))
    })
}

/// Exports `$program`, a `&'static AotProgram` path such as `pico_aot_dispatch::AOT`, as a
/// runtime-loadable library: the descriptor under [`LIBRARY_ENTRY`], with the program's entry
/// points [`contain`]ed so a panic in them reaches the host as an error, and the host's allocator
/// as the library's global allocator. For the root of a `cdylib` crate, once.
#[macro_export]
macro_rules! export_library {
    ($program:path) => {
        #[global_allocator]
        static __PICO_AOT_HOST_ALLOCATOR: $crate::library::HostAllocator =
            $crate::library::HostAllocator;

        fn __pico_aot_run(emu: &mut $crate::AotEmulatorCore) -> Result<(), String> {
            $crate::library::contain(emu, |emu| $program.run(emu))
        }

        fn __pico_aot_run_record(emu: &mut $crate::AotEmulatorCore) -> Result<(), String> {
            $crate::library::contain(emu, |emu| match $program.record_entry() {
                Some(entry) => entry(emu),
                None => Err("the program has no recording entry point".into()),
            })
        }

        static __PICO_AOT_PROGRAM: $crate::AotProgram =
            $crate::library::contained(&$program, __pico_aot_run, __pico_aot_run_record);

        static __PICO_AOT_DESCRIPTOR: $crate::library::LibraryDescriptor =
            $crate::library::LibraryDescriptor::new(&__PICO_AOT_PROGRAM);

        /// The library's descriptor, under `pico_aot_runtime::library::LIBRARY_ENTRY`.
        #[no_mangle]
        pub extern "C" fn pico_aot_library() -> *const $crate::library::LibraryDescriptor {
            &__PICO_AOT_DESCRIPTOR
        }
    };
}

#[cfg(feature = "loader")]
pub use loader::load;

#[cfg(feature = "loader")]
mod loader {
    use std::{path::Path, sync::Mutex};

    use super::{
        layout_fingerprint, rustc_fingerprint, HostLink, LibraryDescriptor, LIBRARY_ABI_VERSION,
        LIBRARY_ENTRY, SOURCE_FINGERPRINT,
    };
    use crate::{program::Sha256Hex, AotProgram};

    /// The program of every library this process loaded, one per ELF.
    static LOADED: Mutex<Vec<&'static AotProgram>> = Mutex::new(Vec::new());

    /// Loads the library at `path`, checks it was built for this host, and links it to the host's
    /// statics ([`HostLink::here`]); returns its program. The library stays loaded for the life of
    /// the process. A library for an ELF this process already loaded one for returns that one's
    /// program, and the file at `path` is closed unlinked.
    ///
    /// Refused, with why: a file that is not such a library; one built against another library
    /// ABI, from other sources ([`SOURCE_FINGERPRINT`]), or with other layouts; and a program
    /// without a recording entry point, which generated code always has.
    ///
    /// # Safety
    ///
    /// Loading runs the library's initialisers, and its code then runs in this process with the
    /// host's memory. `path` must be a library built by Pico's library build, from a trusted
    /// location.
    pub unsafe fn load(path: &Path) -> Result<&'static AotProgram, String> {
        // SAFETY: the caller vouches for the library.
        let library = unsafe { libloading::Library::new(path) }.map_err(|e| e.to_string())?;
        // SAFETY: the symbol's type is `LIBRARY_ENTRY`'s, as `export_library!` writes it.
        let descriptor = unsafe {
            let entry: libloading::Symbol<extern "C" fn() -> *const LibraryDescriptor> = library
                .get(LIBRARY_ENTRY.as_bytes())
                .map_err(|e| e.to_string())?;
            entry()
        };
        if descriptor.is_null() {
            return Err("it returned no descriptor".into());
        }
        // SAFETY: non-null and static in the library. Only the `repr(C)` header is read until it
        // matches; the rest are Rust types laid out as this host lays them out only then.
        let (abi, layout, source, rustc) = unsafe {
            (
                std::ptr::addr_of!((*descriptor).abi_version).read(),
                std::ptr::addr_of!((*descriptor).layout).read(),
                std::ptr::addr_of!((*descriptor).source).read(),
                std::ptr::addr_of!((*descriptor).rustc).read(),
            )
        };
        if abi != LIBRARY_ABI_VERSION {
            return Err(format!(
                "built against library ABI {abi}; this host has {LIBRARY_ABI_VERSION}"
            ));
        }
        // 0: built without Pico's sources beside it (`build.rs`), so nothing vouches for either.
        if source == 0 || SOURCE_FINGERPRINT == 0 {
            return Err(
                "built, or this host was, without Pico's sources (a vendored or registry \
                 `pico-aot-runtime`), so the two cannot be matched"
                    .into(),
            );
        }
        if source != SOURCE_FINGERPRINT {
            return Err(format!(
                "built from other Pico sources ({source:016x}) than this host's \
                 ({SOURCE_FINGERPRINT:016x})"
            ));
        }
        if rustc != rustc_fingerprint() {
            return Err(format!(
                "built by another compiler ({rustc:016x}) than this host's ({:016x}, {}): two \
                 releases may lay out the same type differently",
                rustc_fingerprint(),
                super::RUSTC_VERSION.lines().next().unwrap_or("")
            ));
        }
        let host_layout = layout_fingerprint();
        if layout != host_layout {
            return Err(format!(
                "built with other layouts ({layout:016x}) than this host's ({host_layout:016x}): \
                 its layout features differ"
            ));
        }
        // SAFETY: the header matched, so the descriptor is this host's type.
        let descriptor: &'static LibraryDescriptor = unsafe { &*descriptor };
        let sample = super::probe_sample();
        if (descriptor.probe)(&sample) != super::behaviour_probe(&sample) {
            return Err(
                "it reads this host's hash maps otherwise than the host does: it was built \
                 against other dependency versions; build it with this host's Cargo.lock"
                    .into(),
            );
        }
        let program = descriptor.program;
        if program.record_entry().is_none() {
            return Err(
                "its program has no recording entry point, which generated code always has".into(),
            );
        }

        let mut loaded = LOADED.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&known) = loaded
            .iter()
            .find(|known| known.elf_sha256() == program.elf_sha256())
        {
            // Never linked, so its allocator never ran and none of its memory is live: closing it is
            // safe.
            drop(library);
            return Ok(known);
        }
        let host = HostLink::here();
        // SAFETY: the header matched this host's, and this is the library's only link.
        unsafe { (descriptor.link)(&host) };
        // Linked to this host's statics for good: never unloaded.
        std::mem::forget(library);
        loaded.push(program);
        log::info!(
            "loaded the AOT library for ELF {} from `{}`",
            Sha256Hex(&program.elf_sha256()),
            path.display()
        );
        Ok(program)
    }
}
