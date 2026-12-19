//! Memory a loaded AOT library allocates is the host's: the library's global allocator forwards to
//! the host's, so the host frees what the library grew. This binary's own global allocator counts
//! what the calling thread allocates and frees, and fib's library runs on the calling thread.

#![cfg(all(feature = "aot-build", not(feature = "tcmalloc")))]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    path::PathBuf,
};

use pico_aot_runtime::AotEmulatorCore;
use pico_prover::{build_aot_library, AotBuildOptions, AotLibrary};
use pico_vm::compiler::riscv::compiler::{Compiler, SourceType};

thread_local! {
    static ALLOCATED: Cell<u64> = const { Cell::new(0) };
    static FREED: Cell<u64> = const { Cell::new(0) };
}

/// The system allocator, counting the calling thread's allocations and frees.
struct Counting;

// SAFETY: every call is the system allocator's.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.with(|n| n.set(n.get() + 1));
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        FREED.with(|n| n.set(n.get() + 1));
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATED.with(|n| n.set(n.get() + 1));
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

const FIB_ELF: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vm/src/compiler/test_elf/fib-elf"
));

#[test]
fn what_the_library_allocates_the_host_frees() {
    let cache =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/pico-aot-library-test-cache");
    let path = build_aot_library(FIB_ELF, &cache, &AotBuildOptions::default())
        .unwrap_or_else(|e| panic!("build the AOT library: {e}"));
    // SAFETY: built just now by `build_aot_library`, in this checkout's target directory.
    let library = unsafe { AotLibrary::load(&path) }.expect("load the AOT library");

    let program = Compiler::new(SourceType::RISCV, FIB_ELF)
        .expect("fib is an ELF")
        .compile();
    let input = bincode::serialize(&10u32).expect("serialize n");
    let mut core = AotEmulatorCore::new(program, vec![input]);

    // The whole run is the library's code, on this thread: fib's commits grow the public values.
    let allocated = ALLOCATED.with(Cell::get);
    library.program().run(&mut core).expect("fib runs");
    let by_library = ALLOCATED.with(Cell::get) - allocated;
    assert!(
        by_library > 0,
        "the library's allocations reach the host's allocator"
    );
    assert!(core.compiled_block_dispatches() > 0, "compiled blocks ran");
    assert!(
        !core.public_values_stream.is_empty(),
        "fib committed through the library"
    );

    // Freed here, by the host, through the same allocator.
    let freed = FREED.with(Cell::get);
    drop(core);
    assert!(
        FREED.with(Cell::get) > freed,
        "the host freed the core's memory"
    );
}
