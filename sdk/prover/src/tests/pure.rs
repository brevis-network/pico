//! Pure `execute` against `execute_chunked`: the same committed bytes and cycles when the chunked
//! emulation completes, and, for the guests here, a failure of the same kind when it does not. One
//! failure pure execution cannot see is a `HINT_READ` into memory the guest wrote as zero; see
//! `ProverBuilder::execute`.
//!
//! Without AOT code `execute` runs the stepping interpreter, which also runs the system calls and
//! unconstrained regions in AOT mode; the guests here between them call every precompile family,
//! the hooks and unconstrained regions. The AOT path is checked by `pure_aot_library_*`, which
//! builds each guest's library with cargo and so is ignored by default.

use std::mem::discriminant;

use super::fixture::{COMMIT_OUT_OF_RANGE_ELF, FIB_ELF, POSEIDON2_ELF};
use crate::{ExecuteEngine, ProveError, Prover, ProverBuilder, Stdin};

macro_rules! bench_elf {
    ($name:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../perf/bench_data/rv64/",
            $name
        ))
        .as_slice()
    };
}

fn ed25519_stdin() -> Stdin {
    let mut basepoint = [0x66u8; 32];
    basepoint[0] = 0x58;
    let mut negated = basepoint;
    negated[31] |= 0x80;
    let mut scalar = [0u8; 32];
    scalar[..4].copy_from_slice(&10u32.to_le_bytes());
    let mut second = scalar;
    second[4] = 1;
    let mut stdin = Stdin::new();
    stdin
        .write(&basepoint)
        .write(&negated)
        .write(&scalar)
        .write(&second);
    stdin
}

fn bytes(data: &[u8]) -> Stdin {
    let mut stdin = Stdin::new();
    stdin.write_bytes(data);
    stdin
}

/// The guests, each with the input it reads, or none.
fn guests() -> Vec<(&'static str, &'static [u8], Stdin)> {
    let keccak_input: String = (0..300).map(|_| 'x').collect();
    vec![
        ("fib", FIB_ELF, Stdin::from(&20u32)),
        ("poseidon2", POSEIDON2_ELF, Stdin::from(&8u32)),
        ("ed25519", bench_elf!("ed25519-elf"), ed25519_stdin()),
        (
            "tiny-keccak",
            bench_elf!("tiny-keccak-elf"),
            Stdin::from(&keccak_input),
        ),
        (
            "commit-out-of-range",
            COMMIT_OUT_OF_RANGE_ELF,
            Stdin::from(&None::<u32>),
        ),
        (
            "commit-out-of-range, fails",
            COMMIT_OUT_OF_RANGE_ELF,
            Stdin::from(&Some(8u32)),
        ),
        (
            "chip-coverage",
            bench_elf!("chip-coverage-elf"),
            Stdin::new(),
        ),
        ("coprocessor", bench_elf!("coprocessor-elf"), Stdin::new()),
        (
            "standard-io",
            bench_elf!("standard-io-elf"),
            Stdin::from_input(b"pure execute"),
        ),
        ("k256", bench_elf!("k256-elf"), Stdin::new()),
        ("sha2", bench_elf!("sha2-elf"), bytes(b"abc")),
        ("sha3", bench_elf!("sha3-elf"), bytes(b"abc")),
        ("bn254", bench_elf!("bn254-elf-ws-add-double"), Stdin::new()),
        ("bn254-fp", bench_elf!("bn254-fp-elf"), Stdin::new()),
        (
            "bls12381",
            bench_elf!("bls12381-elf-ws-add-double-decompress"),
            Stdin::new(),
        ),
        ("bls12381-fp", bench_elf!("bls12381-fp-elf"), Stdin::new()),
    ]
}

/// The abnormal termination behind a failed run, if that is what failed it.
fn termination(error: &ProveError) -> Option<String> {
    match error {
        ProveError::Emulate(pico_vm::mle::machine::riscv::EmulateError::Emulation(e)) => {
            e.abnormal_termination().map(|t| format!("{t:?}"))
        }
        _ => None,
    }
}

/// `pure`'s `execute` agrees with `execute_chunked` on `stdin`.
fn assert_agrees(name: &str, elf: &[u8], pure: &ProverBuilder, stdin: Stdin) {
    let chunked = Prover::builder(elf).execute_chunked(stdin.clone());
    let executed = pure.execute(stdin);
    match (chunked, executed) {
        (Ok(chunked), Ok(executed)) => {
            assert_eq!(
                executed.committed_bytes, chunked.committed_bytes,
                "{name}: the committed bytes differ"
            );
            assert_eq!(executed.cycles, chunked.cycles, "{name}: the cycles differ");
            assert_eq!(
                executed.misaligned_accesses, chunked.misaligned_accesses,
                "{name}: the misaligned-access counts differ"
            );
        }
        (Err(chunked), Err(executed)) => {
            assert_eq!(
                discriminant(&executed),
                discriminant(&chunked),
                "{name}: the failures differ: execute {executed}, execute_chunked {chunked}"
            );
            // An abnormal termination is held to its reason, pc and address included.
            if let (Some(e), Some(c)) = (termination(&executed), termination(&chunked)) {
                assert_eq!(e, c, "{name}: the terminations differ");
            }
        }
        (chunked, executed) => panic!(
            "{name}: only one completes: execute_chunked {:?}, execute {:?}",
            chunked.map(|e| e.cycles),
            executed.map(|e| e.cycles)
        ),
    }
}

#[test]
fn interpreter_agrees_with_chunked() {
    for (name, elf, stdin) in guests() {
        let builder = Prover::builder(elf);
        assert_eq!(builder.execute_engine(), ExecuteEngine::Interpreter);
        assert_agrees(name, elf, &builder, stdin);
    }
}

/// The guests above call a precompile of every family, so the comparison covers each.
#[test]
fn the_guests_call_every_precompile_family() {
    use pico_vm::emulator::riscv::syscalls::SyscallCode::*;
    let mut called = std::collections::BTreeSet::new();
    for (_, elf, stdin) in guests() {
        if let Ok(execution) = Prover::builder(elf).execute_chunked(stdin) {
            called.extend(execution.precompile_calls.into_keys());
        }
    }
    for code in [
        SHA_EXTEND,
        SHA_COMPRESS,
        KECCAK_PERMUTE,
        POSEIDON2_PERMUTE,
        ED_ADD,
        ED_DECOMPRESS,
        SECP256K1_ADD,
        SECP256K1_DOUBLE,
        BN254_ADD,
        BN254_DOUBLE,
        BN254_FP_ADD,
        BN254_FP2_MUL,
        BLS12381_ADD,
        BLS12381_DOUBLE,
        BLS12381_DECOMPRESS,
        BLS12381_FP_ADD,
        BLS12381_FP2_MUL,
        UINT256_MUL,
    ] {
        assert!(called.contains(&code), "no guest here calls {code:?}");
    }
}

/// Every ACT4 test: the stepping interpreter decodes and runs each
/// instruction as the chunked emulation does.
#[test]
fn interpreter_agrees_with_chunked_on_act4() {
    use super::act4::{suite, MUST_PASS};
    for (name, _) in MUST_PASS {
        for (test, path) in suite(name) {
            let elf = std::fs::read(&path).expect("ACT4 ELF");
            assert_agrees(
                &format!("{name}/{test}"),
                &elf,
                &Prover::builder(&elf),
                Stdin::new(),
            );
        }
    }
}

#[test]
fn require_pure_aot_refuses_the_interpreter() {
    let refused = Prover::builder(FIB_ELF)
        .require_pure_aot(true)
        .execute(Stdin::from(&20u32));
    assert!(
        matches!(refused, Err(ProveError::PureAotRequired)),
        "{refused:?}"
    );
}

#[test]
fn a_built_prover_executes_as_its_builder() {
    let prover = Prover::builder(FIB_ELF)
        .log_stacked_height(super::fixture::SMALL_LOG_STACKED_HEIGHT)
        .build()
        .expect("prover");
    let from_prover = prover.execute(Stdin::from(&20u32)).expect("execute");
    let from_builder = Prover::builder(FIB_ELF)
        .execute(Stdin::from(&20u32))
        .expect("execute");
    assert_eq!(from_prover, from_builder);
}

/// Bytes that are not an ELF fail the build the way they fail `execute`, before any cargo run.
#[cfg(feature = "pure-build")]
#[test]
fn pure_build_refuses_a_bad_elf() {
    use crate::{build_pure_library, PureBuildOptions};

    let cache = super::fixture::scratch_dir("pure-bad-elf");
    let built = build_pure_library(b"not an elf", &cache, &PureBuildOptions::default());
    assert!(matches!(built, Err(ProveError::InvalidElf(_))), "{built:?}");
    assert!(
        matches!(
            Prover::builder(b"not an elf").execute(Stdin::new()),
            Err(ProveError::InvalidElf(_))
        ),
        "execute takes the same bytes as an invalid ELF"
    );
    assert_eq!(
        std::fs::read_dir(&*cache).expect("cache").count(),
        0,
        "a failed build leaves nothing behind"
    );
}

/// The static route: crates generated into another workspace for linking join that workspace, and
/// export `PURE`. `cargo check` stands in for linking them into a host.
#[cfg(feature = "pure-build")]
#[test]
#[ignore = "checks generated crates with cargo; run with --ignored --features pure-build"]
fn pure_crates_link_inside_another_workspace() {
    use std::{fs, path::Path, process::Command};

    use pico_aot_codegen::{parse_elf, pure_dispatch_package, AotCompiler, AotConfig, RuntimeSpec};

    let workspace = super::fixture::scratch_dir("pure-static");
    let generated = workspace.join("aot-generated");
    let program = parse_elf(FIB_ELF);
    let package = pure_dispatch_package(&program.elf_sha256);
    let runtime = format!(
        "path = {:?}",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../aot-pure")
    );
    AotCompiler::new(program, AotConfig::new(generated).with_pure(true))
        .compile_with(&RuntimeSpec::Entry(runtime))
        .expect("generate");

    fs::write(
        workspace.join("Cargo.toml"),
        "[workspace]\nmembers = [\"host\"]\nresolver = \"2\"\n",
    )
    .expect("workspace manifest");
    fs::create_dir_all(workspace.join("host/src")).expect("host dir");
    fs::write(
        workspace.join("host/Cargo.toml"),
        format!(
            "[package]\nname = \"host\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\n{package} = {{ path = \"../aot-generated\" }}\n"
        ),
    )
    .expect("host manifest");
    fs::write(
        workspace.join("host/src/lib.rs"),
        format!(
            "pub static PROGRAM: &{0}::PureProgram = &{0}::PURE;\n",
            package.replace('-', "_")
        ),
    )
    .expect("host source");

    let output = Command::new("cargo")
        .arg("check")
        .arg("--manifest-path")
        .arg(workspace.join("Cargo.toml"))
        .output()
        .expect("cargo");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Builds each guest's pure-mode library and checks the AOT path against `execute_chunked`, and a
/// library against an ELF it was not generated from.
#[cfg(feature = "pure-build")]
#[test]
#[ignore = "builds a library per guest with cargo; run with --ignored --features pure-build"]
fn pure_aot_library_agrees_with_chunked() {
    use std::sync::Arc;

    use crate::{build_pure_library, PureBuildOptions, PureLibrary};

    let cache = super::fixture::scratch_dir("pure-aot");
    for (name, elf, stdin) in guests() {
        let path = build_pure_library(elf, &cache, &PureBuildOptions::default())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // SAFETY: built just now by the generator.
        let library = Arc::new(unsafe { PureLibrary::load(&path) }.expect("load"));
        let builder = Prover::builder(elf)
            .pure_aot_library(library.clone())
            .require_pure_aot(true);
        assert_eq!(builder.execute_engine(), ExecuteEngine::Aot);
        assert_agrees(name, elf, &builder, stdin);

        let other = Prover::builder(FIB_ELF).pure_aot_library(library);
        if elf != FIB_ELF {
            assert!(
                matches!(
                    other.execute(Stdin::from(&20u32)),
                    Err(ProveError::PureAotElfMismatch { .. })
                ),
                "{name}: a library ran against another ELF"
            );
        }
    }
}

/// Two builders of one key at once, sharing a cache: one runs cargo, both get the library.
#[cfg(feature = "pure-build")]
#[test]
#[ignore = "builds a library with cargo; run with --ignored --features pure-build"]
fn concurrent_builders_of_one_key_share_one_build() {
    use std::{fs, path::PathBuf};

    use crate::{build_pure_library, library_build::CARGO_RUNS, PureBuildOptions, PureLibrary};

    let cache = super::fixture::scratch_dir("pure-concurrent");
    let paths: Vec<PathBuf> = std::thread::scope(|scope| {
        let builders: Vec<_> = (0..2)
            .map(|_| {
                let cache = &cache;
                scope
                    .spawn(move || build_pure_library(FIB_ELF, cache, &PureBuildOptions::default()))
            })
            .collect();
        builders
            .into_iter()
            .map(|b| b.join().unwrap().expect("build"))
            .collect()
    });
    assert_eq!(paths[0], paths[1]);
    let builds = CARGO_RUNS
        .lock()
        .unwrap()
        .iter()
        .filter(|scratch| scratch.starts_with(&cache))
        .count();
    assert_eq!(builds, 1, "one build");
    // SAFETY: built just now by the generator.
    unsafe { PureLibrary::load(&paths[0]) }.expect("load");
    let leftovers = fs::read_dir(&cache)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".build-"))
        .count();
    assert_eq!(leftovers, 0, "no scratch directory left behind");
}

/// An opt-out runs the interpreter and says why, without the missing-program warning.
#[test]
fn a_disabled_pure_mode_runs_the_interpreter() {
    let builder = Prover::builder(FIB_ELF).disable_pure_aot();
    assert_eq!(builder.execute_engine(), ExecuteEngine::Interpreter);
    assert_eq!(
        builder.execute_fallback_reason(),
        Some("pure-mode execution is disabled")
    );
    builder.execute(Stdin::from(&20u32)).expect("execute");
}

/// The opt-out wins over a program set before it, and a program set after it wins over it.
#[test]
fn the_last_of_a_program_and_the_opt_out_wins() {
    unsafe extern "C" fn never_run(_: *mut pico_aot_pure::PureState, _: u64) -> u32 {
        unreachable!("the opt-out runs the interpreter")
    }
    static PROGRAM: pico_aot_pure::PureProgram = pico_aot_pure::PureProgram {
        abi_version: pico_aot_pure::ABI_VERSION,
        source_fingerprint: pico_aot_pure::SOURCE_FINGERPRINT,
        elf_sha256: [0; 32],
        run: never_run,
    };
    let off = Prover::builder(FIB_ELF)
        .pure_aot(&PROGRAM)
        .disable_pure_aot();
    assert_eq!(off.execute_engine(), ExecuteEngine::Interpreter);
    off.execute(Stdin::from(&20u32)).expect("execute");
    let on = Prover::builder(FIB_ELF)
        .disable_pure_aot()
        .pure_aot(&PROGRAM);
    assert_eq!(on.execute_engine(), ExecuteEngine::Aot);
    assert_eq!(on.execute_fallback_reason(), None);
}
