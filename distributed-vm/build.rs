fn main() {
    wrap_pthread_create_for_tcmalloc();
    tonic_build::compile_protos("proto/prover_server.proto").unwrap();
    tonic_build::compile_protos("proto/scheduler.proto").unwrap();
}

/// With `tcmalloc` on Linux, routes every `pthread_create` through `pico-vm`'s
/// `__wrap_pthread_create`, which keeps tcmalloc's thread caches from leaking. The same helper is in
/// the build scripts of `pico-vm`, `distributed-vm`, `pico-prover` and `perf/aot/bench`.
fn wrap_pthread_create_for_tcmalloc() {
    if std::env::var_os("CARGO_FEATURE_TCMALLOC").is_some()
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
    {
        println!("cargo:rustc-link-arg=-Wl,--wrap=pthread_create");
    }
}
