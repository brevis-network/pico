//! A panic in a loaded AOT library reaches the host as an error, not an abort: the library's
//! own std catches it, since unwinding into the host's frames would be foreign to the host's.

#![cfg(feature = "aot-build")]

use std::path::PathBuf;

use pico_aot_runtime::AotEmulatorCore;
use pico_prover::{build_aot_library, AotBuildOptions, AotLibrary};
use pico_vm::compiler::riscv::compiler::{Compiler, SourceType};

const FIB_ELF: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vm/src/compiler/test_elf/fib-elf"
));

#[test]
fn a_panic_in_the_library_is_an_error() {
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
    // Not a replay worker, so the recording entry point panics in the library's code.
    let mut core = AotEmulatorCore::new(program, vec![input]);
    let record = library
        .program()
        .record_entry()
        .expect("generated code has a recording entry point");
    let error = record(&mut core).expect_err("the library's panic is returned");
    assert!(
        error.contains("the AOT library panicked")
            && error.contains("recording blocks run only on a replay worker"),
        "unexpected error: {error}"
    );
}
