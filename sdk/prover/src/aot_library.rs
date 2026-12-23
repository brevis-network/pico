//! Prove-time AOT code for an ELF received at run time: [`build_aot_library`] generates a guest's
//! AOT crates and builds them into a cached dynamic library, and [`AotLibrary::load`] loads one for
//! [`crate::ProverBuilder::aot_library`], the run-time counterpart of
//! [`crate::ProverBuilder::aot`].
//!
//! A loaded library stays loaded for the life of the process, and one ELF's library is loaded
//! once: its program is a `&'static` the AOT registry holds, and the host's statics it was linked
//! to cannot be unlinked.

use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};

use pico_aot_runtime::AotProgram;

use crate::ProveError;

/// A guest's prove-time AOT program, loaded from a library [`build_aot_library`] built.
#[derive(Debug)]
pub struct AotLibrary {
    program: &'static AotProgram,
    path: PathBuf,
}

/// Every library this process loaded, one per ELF.
static LOADED: Mutex<Vec<&'static AotLibrary>> = Mutex::new(Vec::new());

impl AotLibrary {
    /// Loads and links the library at `path` as [`pico_aot_runtime::library::load`] does, refusing
    /// with [`ProveError::AotLibraryLoad`] what that refuses; the same ELF's library again returns
    /// the one already loaded.
    ///
    /// # Safety
    ///
    /// Loading runs the library's initialisers, and its code then runs in this process with the
    /// host's memory. `path` must be a library [`build_aot_library`] built, from a trusted
    /// location.
    pub unsafe fn load(path: &Path) -> Result<&'static AotLibrary, ProveError> {
        // SAFETY: the caller's contract.
        let program = unsafe { pico_aot_runtime::library::load(path) }
            .map_err(|e| ProveError::AotLibraryLoad(format!("`{}`: {e}", path.display())))?;
        let mut loaded = LOADED.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&known) = loaded
            .iter()
            .find(|known| std::ptr::eq(known.program, program))
        {
            return Ok(known);
        }
        let this: &'static AotLibrary = Box::leak(Box::new(AotLibrary {
            program,
            path: path.to_path_buf(),
        }));
        loaded.push(this);
        Ok(this)
    }

    /// The library's program.
    pub fn program(&self) -> &'static AotProgram {
        self.program
    }

    /// The SHA-256 of the ELF the library's code was generated from.
    pub fn elf_sha256(&self) -> [u8; 32] {
        self.program.elf_sha256()
    }

    /// Where the library was first loaded from.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(feature = "aot-build")]
pub use build::{build_aot_library, AotBuildOptions};

#[cfg(feature = "aot-build")]
mod build {
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    use pico_aot_codegen::{
        try_parse_elf, AotCompiler, AotConfig, RuntimeSpec, GENERATOR_FINGERPRINT,
    };
    use pico_aot_runtime::{
        library::{
            layout_fingerprint, library_features, LIBRARY_ABI_VERSION, RUSTC_VERSION,
            SOURCE_FINGERPRINT,
        },
        AotProgram,
    };

    use crate::{
        error::hex,
        library_build::{
            build_cached, cargo_command, catch_generator, fnv, host_toolchain, run_cargo,
            sourced_packages, take_lock, CargoRun, PICO_LOCKFILE,
        },
        pure::elf_sha256,
        ProveError,
    };

    /// How [`build_aot_library`] builds.
    #[derive(Clone, Debug, Default)]
    pub struct AotBuildOptions {
        /// The `pico-aot-runtime` the generated crates depend on, as the body of a Cargo dependency
        /// entry: an absolute `path = ".../aot-runtime"` into a Pico checkout of the commit this
        /// host was built from, or `git = "https://github.com/brevis-network/pico", rev = "..."`
        /// of it. `None` takes this build's own checkout, by a path fixed when `pico-prover` was
        /// compiled. A library built from other sources than the host's is refused on load.
        pub runtime: Option<String>,
        /// Pass `--offline` to cargo: every dependency must already be in its cache (or vendored).
        pub offline: bool,
        /// The cargo to run; `cargo` on the `PATH` when `None`.
        pub cargo: Option<PathBuf>,
        /// The rustflags to build with, e.g. the `-C target-cpu` the host was built with; none of
        /// the caller's environment or cargo config reaches the build. Part of the cache key.
        pub rustflags: Vec<String>,
        /// The `Cargo.lock` the loading host was built with: the library reads the host's data, so
        /// it must share its dependency versions. `None` is Pico's own, right only for a host built
        /// in Pico's workspace.
        pub lockfile: Option<String>,
        /// Where the compiled dependencies are kept between builds, so each ELF compiles only its
        /// own crates; under `cache_dir` when `None`. Builds of every key share it, one at a
        /// time, and it may sit apart from `cache_dir`, e.g. prepared in a container image.
        pub deps_dir: Option<PathBuf>,
    }

    fn fail(message: String) -> ProveError {
        ProveError::AotLibraryBuild(message)
    }

    /// The library file a build installs.
    fn library_file() -> String {
        format!(
            "{}pico_aot_library{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        )
    }

    /// Generates `elf`'s prove-time AOT crates and builds them into a dynamic library under
    /// `cache_dir`, for [`super::AotLibrary::load`]; returns the library's path. A library already
    /// there is returned as it is, and a failed build leaves nothing behind.
    ///
    /// The cache key holds everything the library depends on: the ELF, the generator and runtime
    /// sources, the options, the lockfile and the toolchain. Processes and containers may share
    /// `cache_dir`, one building a key while the others wait. Compiled dependencies are kept in
    /// [`AotBuildOptions::deps_dir`], so later builds compile only the guest's crates. The build
    /// fails rather than resolve a dependency the lockfile does not have.
    ///
    /// Bytes that are not an ELF return [`ProveError::InvalidElf`]; a failed generation or cargo
    /// run returns [`ProveError::AotLibraryBuild`]. Needs a Rust toolchain and cargo where it runs,
    /// even to find a library already cached, since the key holds the toolchain.
    pub fn build_aot_library(
        elf: &[u8],
        cache_dir: &Path,
        options: &AotBuildOptions,
    ) -> Result<PathBuf, ProveError> {
        // `build.rs` found no Pico sources beside `pico-aot-runtime`: no library would load.
        if SOURCE_FINGERPRINT == 0 {
            return Err(fail(
                "this host's `pico-aot-runtime` was built without Pico's sources (vendored or \
                 from a registry); build it from a Pico checkout or git dependency"
                    .into(),
            ));
        }
        let sha = elf_sha256(elf);
        let program = try_parse_elf(elf).map_err(ProveError::InvalidElf)?;
        let decoded = fnv(format!(
            "{:?}{}{}",
            program.instructions, program.pc_base, program.pc_start
        )
        .as_bytes());
        let runtime = match &options.runtime {
            Some(entry) => entry.clone(),
            None => format!(
                "path = {:?}",
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../aot-runtime")
            ),
        };
        let features = library_features();
        let lockfile = options.lockfile.as_deref().unwrap_or(PICO_LOCKFILE);
        // Everything a build depends on but the guest: what separates the compiled dependencies.
        // The compiler is the host's, which a build checks, so a cache hit needs no toolchain.
        let deps_key = fnv(format!(
            "abi{LIBRARY_ABI_VERSION} layout{:016x} src{SOURCE_FINGERPRINT:016x} \
             stamp{} {runtime} {features:?} {:?} lock{:016x} {RUSTC_VERSION}",
            layout_fingerprint(),
            AotProgram::CODEGEN_STAMP,
            options.rustflags,
            fnv(lockfile.as_bytes()),
        )
        .as_bytes());
        let key = format!(
            "{}-{decoded:016x}-gen{GENERATOR_FINGERPRINT}-{deps_key:016x}",
            hex(&sha)
        );
        let deps_root = options
            .deps_dir
            .clone()
            .unwrap_or_else(|| cache_dir.join("deps"));
        let deps = deps_root.join(format!("{deps_key:016x}"));
        let file = library_file();
        build_cached(cache_dir, &key, &file, fail, |scratch| {
            let (toolchain, host) = host_toolchain(options.cargo.as_deref(), cache_dir, fail)?;
            // The library shares the host's types, and two compilers may lay one out differently.
            if toolchain != RUSTC_VERSION {
                let first = |id: &str| id.lines().next().unwrap_or_default().to_owned();
                return Err(fail(format!(
                    "cargo would build with {}, and this host was built with {}: run it with \
                     that toolchain (`RUSTUP_TOOLCHAIN`, or `AotBuildOptions::cargo`)",
                    first(&toolchain),
                    first(RUSTC_VERSION)
                )));
            }
            generate(program, scratch, &runtime, &features, lockfile)?;
            fs::create_dir_all(&deps)
                .map_err(|e| fail(format!("cannot create the dependency cache: {e}")))?;
            // One build at a time in the shared target directory, its clean-up included: every
            // guest's crates have the same names.
            let _deps_lock = take_lock(
                &deps_root.join(format!("{deps_key:016x}.lock")),
                "building in the shared dependency cache",
            )
            .map_err(|e| fail(format!("cannot take the dependency cache's lock: {e}")))?;
            let manifest = scratch.join("crates").join("Cargo.toml");
            let run = CargoRun {
                cargo: options.cargo.as_deref(),
                manifest: &manifest,
                target_dir: &deps,
                host: &host,
                offline: options.offline,
                rustflags: &options.rustflags,
                cwd: scratch,
            };
            let built = run_cargo(cargo_command(&run, &["build", "--lib"]), fail).and_then(|()| {
                // Cargo resolves what the lockfile leaves open on its own; any such version is not
                // the host's, and its types would cross the boundary.
                let resolved = fs::read_to_string(scratch.join("crates").join("Cargo.lock"))
                    .map_err(|e| fail(format!("cannot read the resolved lockfile: {e}")))?;
                let foreign: Vec<_> = sourced_packages(&resolved)
                    .difference(&sourced_packages(lockfile))
                    .cloned()
                    .collect();
                if !foreign.is_empty() {
                    return Err(fail(format!(
                        "the library resolved dependencies the host's lockfile does not have \
                         (pass the host's `Cargo.lock` as `AotBuildOptions::lockfile`): {}",
                        foreign.join(", ")
                    )));
                }
                // Out of the shared directory before its clean-up removes it.
                let out = scratch.join(&file);
                fs::copy(deps.join(&host).join("release").join(&file), &out)
                    .map_err(|e| fail(format!("cannot copy the library out: {e}")))?;
                Ok(out)
            });
            clear_guest_crates(&deps.join(&host).join("release"));
            built
        })
    }

    /// Writes the guest's AOT crates under `scratch/crates`: the dispatch crate with its chunks,
    /// and a `cdylib` root that exports its program.
    fn generate(
        program: pico_aot_codegen::ProgramInfo,
        scratch: &Path,
        runtime: &str,
        features: &[&str],
        lockfile: &str,
    ) -> Result<(), ProveError> {
        let crates = scratch.join("crates");
        catch_generator(fail, || {
            AotCompiler::new(program, AotConfig::new(crates.join("dispatch")))
                .compile_with(&RuntimeSpec::Entry(runtime.to_owned()))
        })?;
        let manifest = format!(
            "[package]\nname = \"pico-aot-library\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [lib]\npath = \"lib.rs\"\ncrate-type = [\"cdylib\"]\n\n\
             [dependencies]\npico-aot-runtime = {{ {runtime}, features = {features:?} }}\n\
             pico-aot-dispatch = {{ path = \"dispatch\" }}\n\n[workspace]\n"
        );
        let write = |name: &str, contents: &str| {
            fs::write(crates.join(name), contents)
                .map_err(|e| fail(format!("cannot write `{name}`: {e}")))
        };
        write("Cargo.toml", &manifest)?;
        // Sources other than the host's (a checkout moved since the host was built) fail the
        // build, rather than leaving a library `load` refuses in the cache.
        write(
            "lib.rs",
            &format!(
                "pico_aot_runtime::export_library!(pico_aot_dispatch::AOT);\n\n\
                 const _: () = assert!(\n    \
                 pico_aot_runtime::library::SOURCE_FINGERPRINT == {SOURCE_FINGERPRINT:#018x},\n    \
                 \"pico-aot-runtime is built from other Pico sources than the host's\"\n);\n"
            ),
        )?;
        // The host's lockfile, so the library shares its dependency versions. Cargo drops the
        // entries the crates do not use.
        write("Cargo.lock", lockfile)
    }

    /// Removes a guest's crates from the shared target directory's `release`: every guest's have
    /// the same names, so they would only pile up.
    fn clear_guest_crates(release: &Path) {
        const GUEST: [&str; 6] = [
            "pico_aot_chunk_",
            "pico-aot-chunk-",
            "pico_aot_dispatch",
            "pico-aot-dispatch",
            "pico_aot_library",
            "pico-aot-library",
        ];
        let is_guest = |name: &str| {
            let name = name.strip_prefix("lib").unwrap_or(name);
            GUEST.iter().any(|prefix| name.starts_with(prefix))
        };
        for dir in [
            release.to_path_buf(),
            release.join("deps"),
            release.join(".fingerprint"),
            release.join("build"),
        ] {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if entry.file_name().to_str().is_some_and(is_guest) {
                    let path = entry.path();
                    let _ = if path.is_dir() {
                        fs::remove_dir_all(path)
                    } else {
                        fs::remove_file(path)
                    };
                }
            }
        }
    }
}
