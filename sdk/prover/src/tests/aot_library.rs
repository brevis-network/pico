//! Prove-time AOT code built and loaded at run time: [`crate::build_aot_library`],
//! [`crate::AotLibrary::load`] and [`crate::ProverBuilder::aot_library`], on fib's real generated
//! code rather than the stub the `aot` tests register.
//!
//! The libraries are built into one cache under the target directory, so only a test run's first
//! build compiles the runtime's dependencies.

use std::path::PathBuf;

use super::fixture::{
    assert_is_fib_output, builder, emulate_fib, run_child, COMMIT_OUT_OF_RANGE_ELF, FIB_ELF, N,
    OTHER_ELF, SMALL_CHUNK,
};
use crate::{
    build_aot_library, prover::emulator_opts, AotBuildOptions, AotLibrary, Phase, ProveError, Stdin,
};

const CHILD_VAR: &str = "PICO_PROVER_AOT_LIBRARY_PROBE";

fn is_child() -> bool {
    std::env::var(CHILD_VAR).is_ok()
}

fn cache_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/pico-aot-library-test-cache")
}

fn load(elf: &[u8]) -> &'static AotLibrary {
    let path = build_aot_library(elf, &cache_dir(), &AotBuildOptions::default())
        .unwrap_or_else(|e| panic!("build the AOT library: {e}"));
    // SAFETY: built just now by `build_aot_library`, in this checkout's target directory.
    unsafe { AotLibrary::load(&path) }.unwrap_or_else(|e| panic!("load the AOT library: {e}"))
}

/// The count in the AOT runtime's end-of-run line for `elf`, once per emulation, in order.
fn dispatches(stdout: &str, elf: &[u8]) -> Vec<u64> {
    let prefix = format!(
        "AOT program for ELF {} finished: ",
        crate::error::hex(&crate::pure::elf_sha256(elf))
    );
    stdout
        .lines()
        .filter_map(|line| line.split_once(&prefix))
        .map(|(_, rest)| {
            rest.split_once(' ')
                .and_then(|(count, _)| count.parse().ok())
                .expect("a dispatch count")
        })
        .collect()
}

fn child_env() -> Vec<(&'static str, String)> {
    vec![
        (CHILD_VAR, "1".to_string()),
        (
            "RUST_LOG",
            "pico_aot_runtime=info,pico_prover=info,pico_vm::proverchain::riscv=info".to_string(),
        ),
        ("RUST_LOGGER", "flat".to_string()),
    ]
}

/// Fib's generated code, loaded at run time, on the snapshot thread and the replay workers, proves
/// to [`Phase::Combine`] with the interpreter's output; the runtime reports compiled blocks
/// dispatched, which the stub never does.
#[test]
fn a_loaded_library_proves_and_verifies_to_combine() {
    const TEST_NAME: &str = "tests::aot_library::a_loaded_library_proves_and_verifies_to_combine";
    const MARKER: &str = "[aot-library] fib proved on its loaded library";
    if !is_child() {
        let stdout = run_child(TEST_NAME, MARKER, &child_env());
        let counts = dispatches(&stdout, FIB_ELF);
        assert_eq!(counts.len(), 2, "a prove and an execute:\n{stdout}");
        assert!(
            counts.iter().all(|&count| count > 0),
            "compiled blocks ran: {counts:?}\n{stdout}"
        );
        assert!(
            stdout.contains("loaded the AOT library for ELF"),
            "{stdout}"
        );
        return;
    }
    pico_vm::machine::logger::setup_logger();
    let library = load(FIB_ELF);
    assert_eq!(library.elf_sha256(), crate::pure::elf_sha256(FIB_ELF));
    assert!(std::ptr::eq(library, load(FIB_ELF)), "one load per ELF");

    let mut prover = builder()
        .chunk_size(SMALL_CHUNK)
        .aot_library(library)
        .aot_workers()
        .build()
        .expect("prover");
    assert!(prover.emulates_with_aot() && prover.replays_with_aot());
    let interpreted = emulate_fib(emulator_opts(SMALL_CHUNK));
    assert!(interpreted.chunks > 1);

    let proof = prover.prove(Stdin::from(&N)).expect("prove");
    assert_eq!(proof.phase(), Phase::Combine);
    assert_is_fib_output(proof.committed().as_bytes(), N);
    assert_eq!(proof.committed().as_bytes(), interpreted.committed_bytes);

    let execution = prover.execute_chunked(Stdin::from(&N)).expect("execute");
    assert_eq!(execution.committed_bytes, interpreted.committed_bytes);
    assert_eq!(execution.chunks, interpreted.chunks);
    println!("{MARKER}");
}

/// Two guests' libraries in one process, one after the other, each run on its own code; a library
/// still checks against the builder's ELF.
#[test]
fn a_process_switches_between_loaded_libraries() {
    const TEST_NAME: &str = "tests::aot_library::a_process_switches_between_loaded_libraries";
    const MARKER: &str = "[aot-library] two libraries ran one after the other";
    // Runs to its halt given no word, committing nothing out of range.
    const SECOND: &[u8] = COMMIT_OUT_OF_RANGE_ELF;
    if !is_child() {
        let stdout = run_child(TEST_NAME, MARKER, &child_env());
        let fib = dispatches(&stdout, FIB_ELF);
        let second = dispatches(&stdout, SECOND);
        assert_eq!((fib.len(), second.len()), (2, 1), "{stdout}");
        assert!(
            fib.iter().chain(&second).all(|&count| count > 0),
            "{stdout}"
        );
        return;
    }
    pico_vm::machine::logger::setup_logger();
    let fib = load(FIB_ELF);
    let second = load(SECOND);
    assert!(!std::ptr::eq(fib, second));

    let mismatch = crate::Prover::builder(OTHER_ELF)
        .aot_library(fib)
        .build()
        .expect_err("a library generated from another ELF");
    assert!(
        matches!(mismatch, ProveError::AotElfMismatch { .. }),
        "{mismatch}"
    );

    let fib_prover = builder()
        .chunk_size(SMALL_CHUNK)
        .aot_library(fib)
        .build()
        .expect("fib prover");
    // Built while a fib run holds the process's AOT slot: the build is not refused for it.
    let fib_run = pico_aot_runtime::activate(fib.program()).expect("a lease on fib's program");
    let second_prover = crate::Prover::builder(SECOND)
        .chunk_size(SMALL_CHUNK)
        .aot_library(second)
        .build()
        .expect("a second guest's prover, built while a fib run is in flight");
    drop(fib_run);
    let fib_interpreted = emulate_fib(emulator_opts(SMALL_CHUNK)).committed_bytes;
    let second_interpreted = crate::Prover::builder(SECOND)
        .chunk_size(SMALL_CHUNK)
        .serial_emulation()
        .execute_chunked(Stdin::from(&None::<u32>))
        .expect("the second guest on the interpreter")
        .committed_bytes;
    for (prover, stdin, expected) in [
        (&fib_prover, Stdin::from(&N), &fib_interpreted),
        (
            &second_prover,
            Stdin::from(&None::<u32>),
            &second_interpreted,
        ),
        (&fib_prover, Stdin::from(&N), &fib_interpreted),
    ] {
        let execution = prover.execute_chunked(stdin).expect("execute");
        assert_eq!(&execution.committed_bytes, expected);
    }
    println!("{MARKER}");
}
