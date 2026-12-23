use super::{execute_command, find_target_file};
use crate::{
    clean_command_env, log_command,
    subcommand::{build::BuildArgs, install::Rustup},
    RUSTUP_TOOLCHAIN_NAME,
};
use anyhow::{bail, Context, Error, Result};
use cargo_metadata::{MetadataCommand, Package};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

pub(crate) const TARGET_TRIPLE: &str = "riscv64im-pico-zkvm-elf";
/// The copied ELF's name when neither `--elf-name` nor `--bin` gives one.
const TARGET_ELF: &str = TARGET_TRIPLE;

pub fn build_program(args: &BuildArgs, program_dir: Option<PathBuf>) -> Result<PathBuf, Error> {
    // Checked here rather than left to cargo, whose message for a missing toolchain is rustup's
    // and names no fix.
    let rustup = Rustup::default();
    if !rustup.installed(RUSTUP_TOOLCHAIN_NAME) {
        bail!("the `{RUSTUP_TOOLCHAIN_NAME}` toolchain is not installed; run `cargo pico install`");
    }
    // A warning, not an error: a toolchain linked by hand is a legitimate choice.
    if let Some(version) = rustup.unpinned_compiler() {
        eprintln!(
            "warning: `rustc +{RUSTUP_TOOLCHAIN_NAME}` is `{version}`, not the compiler \
             `cargo pico install` installs; run `cargo pico install` to update it"
        );
    }
    let program_dir = match program_dir {
        Some(dir) => dir,
        None => env::current_dir().context("reading the current directory")?,
    };

    let (pkg, target_dir) = get_package(&program_dir)?;
    let build_dir = target_dir.join(TARGET_TRIPLE).join("release");
    let binary_file = find_target_file(&pkg, &build_dir, args.binary())?;
    fs::create_dir_all(&target_dir)
        .with_context(|| format!("creating {}", target_dir.display()))?;

    // The flags are set whole, so neither variable reaches the build: `CARGO_ENCODED_RUSTFLAGS` is
    // replaced, and it outranks `RUSTFLAGS`.
    for name in ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"] {
        if env::var_os(name).is_some_and(|value| !value.is_empty()) {
            eprintln!("warning: {name} is ignored for the guest build; pass `--rustflags` instead");
        }
    }
    // Trimming remaps sources, not the target dir that build scripts generate sources into. A path
    // dependency outside the workspace still moves the ELF: cargo hashes its absolute path into
    // `-C metadata`, which reaches symbol hashes and type ids, and no rustc flag undoes that.
    let target_remap = format!("--remap-path-prefix={}=/pico/target", target_dir.display());
    let linker_script = write_linker_script(&target_dir)?;
    let link_with_script = format!("link-arg=-T{}", linker_script.display());
    let rust_flags: Vec<&str> = [target_remap.as_str(), "-C", link_with_script.as_str()]
        .into_iter()
        .chain(
            args.rustflags
                .iter()
                .flat_map(|flags| flags.split_whitespace()),
        )
        .collect();

    let mut build_command: Command = create_cargo_build_command("build", &rust_flags, true);
    build_command.args(cargo_build_args(args, &pkg, &target_dir));

    log_command(&build_command);

    env::vars()
        .map(|v| v.0)
        .filter(|v| v.starts_with("CARGO_FEATURE_") || v.starts_with("CARGO_CFG_"))
        .fold(&mut build_command, Command::env_remove);

    execute_command(build_command)?;
    println!("Build directory: {:?}", build_dir.display());
    println!("Found binary file: {:?}", binary_file.display());
    super::memory_functions::check_memory_functions(&binary_file)?;
    super::memory_functions::check_no_atomic_instructions(&binary_file)?;

    let output_dir = program_dir.join(&args.output_directory);
    println!("Copying binary file to {:?}", output_dir);

    copy_elf_file(args, binary_file, output_dir)
}

fn cargo_build_args(args: &BuildArgs, pkg: &Package, target_dir: &Path) -> Vec<String> {
    let mut cargo_args = Vec::new();
    if !args.features.is_empty() {
        cargo_args.extend(["--features".to_string(), args.features.join(",")]);
    }
    if args.no_default_features {
        cargo_args.push("--no-default-features".to_string());
    }
    if args.ignore_rust_version {
        cargo_args.push("--ignore-rust-version".to_string());
    }
    if let Some(bin) = args.binary() {
        cargo_args.extend(["--bin".to_string(), bin.to_string()]);
    }
    cargo_args.extend([
        "--manifest-path".to_string(),
        pkg.manifest_path.to_string(),
        "--target-dir".to_string(),
        target_dir.display().to_string(),
    ]);
    cargo_args
}

/// Whether the guest toolchain ships a prebuilt `std` for the guest target. A toolchain that
/// cannot be asked counts as not shipping one, and `std` is built from source.
fn toolchain_has_prebuilt_std() -> bool {
    let out = clean_command_env("rustc")
        .args([
            format!("+{RUSTUP_TOOLCHAIN_NAME}").as_str(),
            "--print",
            "sysroot",
        ])
        .output();
    let out = match out {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            eprintln!("warning: `rustc --print sysroot` failed ({})", out.status);
            return false;
        }
        Err(e) => {
            eprintln!("warning: cannot run rustc to find the sysroot: {e}");
            return false;
        }
    };
    let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let lib = sysroot.join("lib/rustlib").join(TARGET_TRIPLE).join("lib");
    fs::read_dir(lib).is_ok_and(|entries| {
        entries.flatten().any(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("libstd-") && name.ends_with(".rlib")
        })
    })
}

/// A `cargo` command that builds for the guest target. A Rust guest (`std_mem`) links the
/// toolchain's prebuilt `std` when there is one, so it builds offline like other zkVMs' guests;
/// otherwise, and for the static library, which brings its own `memcpy` family, `std` is built
/// from source.
pub fn create_cargo_build_command(subcmd: &str, rust_flags: &[&str], std_mem: bool) -> Command {
    let toolchain = format!("+{RUSTUP_TOOLCHAIN_NAME}");
    let std_features = if std_mem {
        "build-std-features=compiler-builtins-mem"
    } else {
        "build-std-features="
    };

    let mut cmd = clean_command_env("cargo");
    let mut args = vec![
        &toolchain as &str,
        subcmd,
        "--release",
        "--target",
        TARGET_TRIPLE,
    ];
    // Which one decides the guest's ELF, and so its program vk. The prebuilt std is compiled with
    // misaligned accesses, so a guest that turns them off builds its own.
    let aligned_only = turns_off_misaligned_accesses(rust_flags);
    let prebuilt = std_mem && !aligned_only && toolchain_has_prebuilt_std();
    if std_mem {
        println!(
            "Guest std: {}",
            if prebuilt {
                "the toolchain's prebuilt std"
            } else if aligned_only {
                "built from source (-Z build-std), since the rustflags turn off \
                 unaligned-scalar-mem"
            } else {
                "built from source (-Z build-std)"
            }
        );
    }
    if !prebuilt {
        args.extend([
            "-Z",
            "build-std=alloc,core,proc_macro,panic_abort,std",
            "-Z",
            std_features,
        ]);
    }
    args.extend([
        // Panic locations and `file!()` are string data in the ELF, and its memory image is the
        // program id. Trimmed, the toolchain, the cargo home and every dependency outside the
        // workspace appear by name and version, not by where this machine keeps them.
        "-Z",
        "trim-paths",
        "--config",
        "profile.release.trim-paths=\"all\"",
    ]);

    println!("Building guest package: cargo {}", args.join(" "));

    let encoded_rust_flags = encode_rust_flags(rust_flags);

    cmd.env("CARGO_ENCODED_RUSTFLAGS", encoded_rust_flags)
        .args(args);
    cmd
}

/// Whether `rust_flags` turn `unaligned-scalar-mem` off. rustc takes the last setting of a target
/// feature; the default `+` that `encode_rust_flags` puts first is what `off = false` stands for.
fn turns_off_misaligned_accesses(rust_flags: &[&str]) -> bool {
    let mut off = false;
    let mut after_c = false;
    for &flag in rust_flags {
        // `-C x`, `-Cx`, `--codegen x` or `--codegen=x`; rustc reads `_` in `x`'s name as `-`.
        let option = if after_c {
            Some(flag)
        } else {
            flag.strip_prefix("-C")
                .filter(|rest| !rest.is_empty())
                .or_else(|| flag.strip_prefix("--codegen="))
        };
        after_c = matches!(flag, "-C" | "--codegen");
        let features = option
            .and_then(|option| option.split_once('='))
            .filter(|(name, _)| name.replace('_', "-") == "target-feature")
            .map(|(_, list)| list);
        for feature in features.into_iter().flat_map(|list| list.split(',')) {
            match feature {
                "+unaligned-scalar-mem" => off = false,
                "-unaligned-scalar-mem" => off = true,
                _ => {}
            }
        }
    }
    off
}

/// Returns a string that can be set as the value of CARGO_ENCODED_RUSTFLAGS when compiling guests
pub(crate) fn encode_rust_flags(rustc_flags: &[&str]) -> String {
    [
        &[
            // Pico proves misaligned loads and stores (Zicclsm), so the compiler may use one word
            // access where it would otherwise put a value together a byte at a time. The target
            // spec carries it from pico-4e34c34; kept for older toolchains, and first so the
            // caller's `-C target-feature=-unaligned-scalar-mem` turns it off.
            "-C",
            "target-feature=+unaligned-scalar-mem",
        ][..],
        rustc_flags,
        &[
            // Replace atomic ops with nonatomic versions since the guest is single threaded.
            "-C",
            "passes=lower-atomic",
            // Apparently not having an entry point is only a linker warning(!), so
            // error out in this case.
            "-C",
            "link-arg=--fatal-warnings",
            "-C",
            "panic=abort",
            // getrandom 0.4 (reached through p3's `rand`) has no backend for this target and
            // refuses to compile without one; `pico_sdk` supplies it.
            "--cfg",
            "getrandom_backend=\"custom\"",
        ],
    ]
    .concat()
    .join("\x1f")
}

/// The guest linker script, `sdk/sdk/pico.ld`: the memory layout, the segments and the symbols
/// the runtime reads (`_stack_top`, `_heap_start`, `_heap_end`, the constructor tables).
pub(crate) const LINKER_SCRIPT: &str = include_str!("../../../sdk/pico.ld");

/// Writes [`LINKER_SCRIPT`] into the target dir, where the guest link reads it.
fn write_linker_script(target_dir: &Path) -> Result<PathBuf> {
    let path = target_dir.join("pico.ld");
    fs::write(&path, LINKER_SCRIPT).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// Returns the given cargo Package from the metadata in the Cargo.toml manifest
/// within the provided `manifest_dir`, and the target directory it builds into.
pub fn get_package(manifest_dir: impl AsRef<Path>) -> Result<(Package, PathBuf)> {
    let manifest_dir = manifest_dir.as_ref();
    let manifest_path = manifest_dir.join("Cargo.toml");
    if !manifest_path.is_file() {
        bail!("no Cargo.toml in {}; pass --path", manifest_dir.display());
    }
    let manifest_path = fs::canonicalize(&manifest_path)
        .with_context(|| format!("cannot resolve {}", manifest_path.display()))?;
    let manifest_meta = MetadataCommand::new()
        .manifest_path(&manifest_path)
        .no_deps()
        .exec()
        .context("cargo metadata command failed")?;
    let target_dir = manifest_meta.target_directory.into();
    let mut matching: Vec<Package> = manifest_meta
        .packages
        .into_iter()
        .filter(|pkg| {
            let std_path: &Path = pkg.manifest_path.as_ref();
            std_path == manifest_path
        })
        .collect();
    match matching.len() {
        0 => bail!(
            "no package found in {}; pass --path",
            manifest_dir.display()
        ),
        1 => Ok((matching.remove(0), target_dir)),
        _ => bail!("multiple packages found in {}", manifest_dir.display()),
    }
}

fn copy_elf_file(args: &BuildArgs, from: PathBuf, to_dir: PathBuf) -> Result<PathBuf> {
    let elf_name = args.elf_name().or(args.binary()).unwrap_or(TARGET_ELF);
    fs::create_dir_all(&to_dir).with_context(|| format!("creating {}", to_dir.display()))?;
    let to_file = to_dir.join(elf_name);
    fs::copy(&from, &to_file)
        .with_context(|| format!("copying {} to {}", from.display(), to_file.display()))?;
    Ok(to_file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::tests::package;
    use clap::Parser;

    fn cargo_args(cli: &[&str]) -> Vec<String> {
        let args =
            BuildArgs::try_parse_from(std::iter::once("build").chain(cli.iter().copied())).unwrap();
        cargo_build_args(&args, &package(&["first", "second"]), Path::new("/target"))
    }

    fn has(args: &[String], flag: &str) -> bool {
        args.iter().any(|arg| arg == flag)
    }

    #[test]
    fn no_default_features_reaches_cargo_only_when_set() {
        assert!(!has(&cargo_args(&[]), "--no-default-features"));
        assert!(has(
            &cargo_args(&["--no-default-features"]),
            "--no-default-features"
        ));
    }

    #[test]
    fn ignore_rust_version_reaches_cargo_only_when_set() {
        assert!(!has(&cargo_args(&[]), "--ignore-rust-version"));
        assert!(has(
            &cargo_args(&["--ignore-rust-version"]),
            "--ignore-rust-version"
        ));
    }

    #[test]
    fn bin_reaches_cargo_with_its_name_only_when_set() {
        assert!(!has(&cargo_args(&[]), "--bin"));
        assert!(!has(&cargo_args(&["--bin", ""]), "--bin"));
        for spelling in ["--bin", "--binary"] {
            let args = cargo_args(&[spelling, "second"]);
            assert!(
                args.windows(2).any(|pair| pair == ["--bin", "second"]),
                "{args:?}"
            );
        }
    }

    #[test]
    fn features_reach_cargo_joined_only_when_set() {
        assert!(!has(&cargo_args(&[]), "--features"));
        let args = cargo_args(&["--features", "a,b", "--features", "c"]);
        assert!(
            args.windows(2).any(|pair| pair == ["--features", "a,b,c"]),
            "{args:?}"
        );
    }

    /// Guests are built with misaligned word accesses, and a caller's flag after the default
    /// turns them off: rustc takes the last of two settings of one target feature.
    #[test]
    fn misaligned_accesses_are_on_unless_the_caller_turns_them_off() {
        let flags = |caller: &[&str]| -> Vec<String> {
            encode_rust_flags(caller)
                .split('\x1f')
                .map(str::to_string)
                .collect()
        };
        let on = "target-feature=+unaligned-scalar-mem";
        let off = "target-feature=-unaligned-scalar-mem";
        let default = flags(&[]);
        assert!(has(&default, on), "{default:?}");
        let turned_off = flags(&["-C", off]);
        let at = |flag: &str| turned_off.iter().position(|f| f == flag).unwrap();
        assert!(at(on) < at(off), "{turned_off:?}");
    }

    /// Turning misaligned accesses off builds `std` from source; the last setting decides.
    #[test]
    fn the_last_setting_of_misaligned_accesses_decides() {
        let off = turns_off_misaligned_accesses;
        assert!(!off(&[]));
        assert!(!off(&["-C", "opt-level=3"]));
        assert!(off(&["-C", "target-feature=-unaligned-scalar-mem"]));
        assert!(off(&["-Ctarget-feature=-unaligned-scalar-mem"]));
        assert!(off(&[
            "--codegen",
            "target-feature=+m,-unaligned-scalar-mem"
        ]));
        assert!(off(&["--codegen=target-feature=-unaligned-scalar-mem"]));
        assert!(off(&["-C", "target_feature=-unaligned-scalar-mem"]));
        assert!(off(&["-Ctarget_feature=-unaligned-scalar-mem"]));
        assert!(!off(&["-C", "opt-level=-unaligned-scalar-mem"]));
        assert!(!off(&[
            "-Ctarget-feature=-unaligned-scalar-mem",
            "-C",
            "target-feature=+unaligned-scalar-mem",
        ]));
        assert!(off(&[
            "-Ctarget-feature=+unaligned-scalar-mem,-unaligned-scalar-mem"
        ]));
        // A value that only looks like a feature setting, not after `-C`.
        assert!(!off(&["target-feature=-unaligned-scalar-mem"]));
    }

    #[test]
    fn a_directory_without_a_manifest_is_refused() {
        let message = get_package("/no/such/guest").unwrap_err().to_string();
        assert_eq!(message, "no Cargo.toml in /no/such/guest; pass --path");
    }

    #[test]
    fn manifest_and_target_dir_are_always_passed() {
        let args = cargo_args(&[]);
        assert_eq!(
            args,
            [
                "--manifest-path",
                "/guest/Cargo.toml",
                "--target-dir",
                "/target"
            ]
        );
    }
}
