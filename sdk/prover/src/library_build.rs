//! Building a guest's generated crates into a dynamic library under a cache, for pure-mode
//! execution (`build_pure_library`) and prove-time AOT (`build_aot_library`): the cache entry and
//! its file lock, the atomic install, and the cargo run, isolated from the caller's environment.

use std::{
    collections::hash_map::RandomState,
    fs,
    hash::{BuildHasher, Hasher},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, OnceLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use crate::ProveError;

/// Draws for scratch names, so two in one process differ even within a clock tick.
static DRAWS: AtomicU64 = AtomicU64::new(0);

/// The scratch directory of every cargo run this process started; tests count builds with it.
#[cfg(test)]
pub(crate) static CARGO_RUNS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Variables, by name or by prefix, that would change what cargo builds behind the cache key's
/// back: the build runs without them.
const CLEARED_ENV: [&str; 2] = ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"];
const CLEARED_ENV_PREFIXES: [&str; 3] = ["CARGO_BUILD_", "CARGO_PROFILE_", "CARGO_TARGET_"];

/// The workspace lockfile of the Pico checkout `pico-prover` was compiled from. Read from outside
/// the crate, so `pico-prover` builds from a checkout, not from a packaged crate.
pub(crate) const PICO_LOCKFILE: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"));

/// A name no other build picks, in this process or another: containers all run as pid 1.
pub(crate) fn unique_suffix() -> String {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(DRAWS.fetch_add(1, Ordering::Relaxed));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{}-{nanos:x}-{:016x}", std::process::id(), hasher.finish())
}

/// 64-bit FNV-1a offset basis: the hash's starting value.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// 64-bit FNV-1a prime: each byte is XORed in, then the hash is multiplied by it.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// FNV-1a, for cache keys.
pub(crate) fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(FNV_OFFSET_BASIS, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME)
    })
}

/// The toolchain cargo builds with (`rustc -vV`: version, commit and host triple), so a cache
/// shared by hosts of other toolchains or architectures never hands one a library it cannot load.
/// Asked from `dir`, where cargo runs, since a toolchain file or override there picks rustup's
/// toolchain. Asked once per `rustc` and directory a process uses, not on every lookup.
pub(crate) fn toolchain_id(cargo: Option<&Path>, dir: &Path) -> std::io::Result<String> {
    static SEEN: OnceLock<Mutex<Vec<(PathBuf, PathBuf, String)>>> = OnceLock::new();
    let rustc = match cargo {
        Some(cargo) => cargo.with_file_name("rustc"),
        None => PathBuf::from(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())),
    };
    let seen = SEEN.get_or_init(Mutex::default);
    if let Some((_, _, id)) = seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|(path, at, _)| *path == rustc && at == dir)
    {
        return Ok(id.clone());
    }
    let output = Command::new(&rustc).arg("-vV").current_dir(dir).output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "rustc -vV: {}",
            output.status
        )));
    }
    let id = String::from_utf8_lossy(&output.stdout).into_owned();
    seen.lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((rustc, dir.to_path_buf(), id.clone()));
    Ok(id)
}

/// The toolchain cargo builds with from `cache_dir`, created if missing, and its host triple.
pub(crate) fn host_toolchain(
    cargo: Option<&Path>,
    cache_dir: &Path,
    fail: fn(String) -> ProveError,
) -> Result<(String, String), ProveError> {
    fs::create_dir_all(cache_dir).map_err(|e| fail(format!("cannot create the cache: {e}")))?;
    let toolchain =
        toolchain_id(cargo, cache_dir).map_err(|e| fail(format!("cannot query rustc: {e}")))?;
    let host = host_triple(&toolchain)
        .ok_or_else(|| fail("cannot read the host triple: `rustc -vV` names none".into()))?
        .to_owned();
    Ok((toolchain, host))
}

/// The host triple a [`toolchain_id`] names.
pub(crate) fn host_triple(toolchain: &str) -> Option<&str> {
    toolchain
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
}

/// A lock file, created if missing; read-only where the cache is not writable by this user, which
/// `flock` still accepts.
pub(crate) fn open_lock(path: &Path) -> std::io::Result<fs::File> {
    match fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
    {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => fs::File::open(path),
        opened => opened,
    }
}

/// Takes the lock at `path`, waiting for its holder; `Ok(None)` on a filesystem without file
/// locks, where the caller goes on unlocked (logged with `what`).
pub(crate) fn take_lock(path: &Path, what: &str) -> std::io::Result<Option<fs::File>> {
    let lock = open_lock(path)?;
    match lock.lock() {
        Ok(()) => Ok(Some(lock)),
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
            log::warn!("{} has no file locks; {what} unlocked", path.display());
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Removes scratch directories dead builds left: this key's, which nobody else can be using while
/// its lock is held, and another key's once its lock is free, so its builder is gone. A directory
/// with no lock file beside it is left alone: nothing shows its builder is dead.
pub(crate) fn clear_stale_scratch(cache_dir: &Path, key: &str) {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some((owner, _)) = name.to_str().and_then(|n| n.split_once(".build-")) else {
            continue;
        };
        let dead = owner == key
            || fs::File::open(cache_dir.join(format!("{owner}.lock")))
                .is_ok_and(|lock| lock.try_lock().is_ok());
        if dead {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// The library `file` under `cache_dir/key`, built by `build` if it is not there yet.
///
/// One builder per key, across processes and containers sharing the cache: the others wait on the
/// key's lock and then find the library. `build` gets a fresh scratch directory and returns the
/// path of the library it built there; the library is copied in under a name of its own, synced
/// and renamed into place, so a reader sees all of it or none, even after a crash. The scratch
/// directory is removed however the build ends. `fail` makes the caller's error.
pub(crate) fn build_cached(
    cache_dir: &Path,
    key: &str,
    file: &str,
    fail: fn(String) -> ProveError,
    build: impl FnOnce(&Path) -> Result<PathBuf, ProveError>,
) -> Result<PathBuf, ProveError> {
    let library = cache_dir.join(key).join(file);
    if library.is_file() {
        return Ok(library);
    }
    fs::create_dir_all(cache_dir).map_err(|e| fail(format!("cannot create the cache: {e}")))?;
    let _lock = take_lock(
        &cache_dir.join(format!("{key}.lock")),
        &format!("building {key}"),
    )
    .map_err(|e| fail(format!("cannot take the build lock: {e}")))?;
    if library.is_file() {
        return Ok(library);
    }
    clear_stale_scratch(cache_dir, key);

    let suffix = unique_suffix();
    let scratch = cache_dir.join(format!("{key}.build-{suffix}"));
    let installed = build(&scratch).and_then(|built| {
        let dir = cache_dir.join(key);
        fs::create_dir_all(&dir)
            .map_err(|e| fail(format!("cannot create the cache entry: {e}")))?;
        let staged = dir.join(format!("{file}.{suffix}"));
        fs::copy(&built, &staged)
            .and_then(|_| fs::File::open(&staged)?.sync_all())
            .and_then(|()| fs::rename(&staged, &library))
            .map_err(|e| {
                let _ = fs::remove_file(&staged);
                fail(format!("cannot install the library: {e}"))
            })?;
        let _ = fs::File::open(&dir).and_then(|d| d.sync_all());
        Ok(())
    });
    let _ = fs::remove_dir_all(&scratch);
    installed.map(|()| library)
}

/// How [`cargo_command`] builds.
pub(crate) struct CargoRun<'a> {
    pub(crate) cargo: Option<&'a Path>,
    pub(crate) manifest: &'a Path,
    pub(crate) target_dir: &'a Path,
    pub(crate) host: &'a str,
    pub(crate) offline: bool,
    /// The only rustflags the build sees; none of the caller's environment or cargo config.
    pub(crate) rustflags: &'a [String],
    /// Run from here, so the caller's project config is not read.
    pub(crate) cwd: &'a Path,
}

/// A release cargo command for `run`'s manifest and the host, `args` being the subcommand and its
/// own arguments (`["build", "--lib"]`): for the host whatever a cargo config says, and with none
/// of the caller's rustflags or build, profile and target settings.
pub(crate) fn cargo_command(run: &CargoRun, args: &[&str]) -> Command {
    let mut cargo = Command::new(run.cargo.unwrap_or(Path::new("cargo")));
    cargo
        .args(args)
        .arg("--release")
        .arg("--manifest-path")
        .arg(run.manifest)
        .arg("--target-dir")
        .arg(run.target_dir)
        .args(["--target", run.host])
        .args(["--config", "build.rustflags=[]"])
        .args(["--config", &format!("target.{}.rustflags=[]", run.host)])
        .current_dir(run.cwd);
    if run.offline {
        cargo.arg("--offline");
    }
    for var in CLEARED_ENV {
        cargo.env_remove(var);
    }
    for (var, _) in std::env::vars_os() {
        if var
            .to_str()
            .is_some_and(|v| CLEARED_ENV_PREFIXES.iter().any(|p| v.starts_with(p)))
        {
            cargo.env_remove(var);
        }
    }
    // Set, it wins over every other source of rustflags, `cfg(...)` targets too.
    cargo.env("CARGO_ENCODED_RUSTFLAGS", run.rustflags.join("\x1f"));
    cargo
}

/// Runs `cargo`, failing with the tail of its stderr.
pub(crate) fn run_cargo(
    mut cargo: Command,
    fail: fn(String) -> ProveError,
) -> Result<(), ProveError> {
    #[cfg(test)]
    if let Some(dir) = cargo.get_current_dir() {
        CARGO_RUNS.lock().unwrap().push(dir.to_path_buf());
    }
    let output = cargo
        .output()
        .map_err(|e| fail(format!("cannot run cargo: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tail: Vec<&str> = stderr.lines().rev().take(20).collect();
        return Err(fail(format!(
            "cargo failed ({}):\n{}",
            output.status,
            tail.into_iter().rev().collect::<Vec<_>>().join("\n")
        )));
    }
    Ok(())
}

/// The packages of a `Cargo.lock` that come from a registry or a repository, as
/// `name version source`; path packages have no source and are left out.
#[cfg(feature = "aot-build")]
pub(crate) fn sourced_packages(lockfile: &str) -> std::collections::BTreeSet<String> {
    lockfile
        .split("[[package]]")
        .filter_map(|entry| {
            let field = |key: &str| {
                entry.lines().find_map(|line| {
                    line.strip_prefix(key)
                        .and_then(|rest| rest.strip_prefix(" = "))
                        .map(|value| value.trim_matches('"'))
                })
            };
            Some(format!(
                "{} {} {}",
                field("name")?,
                field("version")?,
                field("source")?
            ))
        })
        .collect()
}

/// A generator panic, as a failed build, so the caller still clears its scratch directory.
pub(crate) fn catch_generator<T>(
    fail: fn(String) -> ProveError,
    generate: impl FnOnce() -> Result<T, String>,
) -> Result<T, ProveError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(generate))
        .map_err(|panic| {
            let message = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic.downcast_ref::<&str>().copied())
                .unwrap_or("no message");
            fail(format!("the code generator panicked: {message}"))
        })?
        .map_err(|e| fail(format!("cannot generate the crates: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pico-library-cache-{name}-{}", unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scratch_names_differ_within_one_process() {
        assert_ne!(unique_suffix(), unique_suffix());
    }

    /// Under its key's lock a build clears that key's leftovers, and another key's only once that
    /// key's lock is free; one with no lock file stays.
    #[test]
    fn a_dead_builds_scratch_is_cleared() {
        let cache = scratch("stale");
        let ours = cache.join("k1.build-1-a-b");
        let live = cache.join("k2.build-1-a-b");
        let dead = cache.join("k3.build-1-a-b");
        let unknown = cache.join("k4.build-1-a-b");
        let entry = cache.join("k3");
        for dir in [&ours, &live, &dead, &unknown, &entry] {
            fs::create_dir_all(dir).unwrap();
        }
        let held = open_lock(&cache.join("k2.lock")).unwrap();
        held.lock().unwrap();
        open_lock(&cache.join("k3.lock")).unwrap();

        clear_stale_scratch(&cache, "k1");

        assert!(!ours.exists() && !dead.exists());
        assert!(live.exists() && unknown.exists() && entry.exists());
        drop(held);
        fs::remove_dir_all(&cache).unwrap();
    }
}
