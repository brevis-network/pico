//! `build_aot_library <elf> <cache-dir>`: builds the guest's runtime-loadable AOT library with
//! `pico_prover::build_aot_library`, for this harness's own layout features, and prints its path.
//! `PICO_AOT_LIBRARY=<path>` then has `aot-bench` and the record-parity test run it in place of
//! `aot-generated/`.

fn main() {
    let mut args = std::env::args_os().skip(1);
    let (Some(elf), Some(cache)) = (args.next(), args.next()) else {
        eprintln!("usage: build_aot_library <elf> <cache-dir>");
        std::process::exit(2);
    };
    let elf = std::fs::read(&elf).unwrap_or_else(|e| panic!("{}: {e}", elf.to_string_lossy()));
    // The cache sits outside Pico's tree, so rustup would pick its default there: the library has
    // to be built by the toolchain Pico pins, which built this harness.
    if std::env::var_os("RUSTUP_TOOLCHAIN").is_none() {
        let pinned = include_str!("../../../../../rust-toolchain");
        if let Some(channel) = pinned
            .lines()
            .find_map(|line| line.trim().strip_prefix("channel = "))
        {
            std::env::set_var("RUSTUP_TOOLCHAIN", channel.trim_matches('"'));
        }
    }
    let start = std::time::Instant::now();
    let path = pico_prover::build_aot_library(
        &elf,
        std::path::Path::new(&cache),
        &pico_prover::AotBuildOptions {
            // This harness's own: its dependency versions are not Pico's workspace's.
            lockfile: Some(include_str!("../../../Cargo.lock").to_owned()),
            // `PICO_AOT_RUSTFLAGS`, e.g. `-g` for a library a debugger can read.
            rustflags: std::env::var("PICO_AOT_RUSTFLAGS")
                .map(|flags| flags.split_whitespace().map(str::to_owned).collect())
                .unwrap_or_default(),
            ..Default::default()
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    eprintln!("build_aot_library: {:.1} s", start.elapsed().as_secs_f64());
    println!("{}", path.display());
}
