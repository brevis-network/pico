//! A `tcmalloc` build links `-Wl,--wrap=pthread_create` (`vm/build.rs`), so a std thread starts
//! through `pico-vm`'s `__wrap_pthread_create`. Fails when the link argument or the wrapper's symbol
//! goes missing.
#![cfg(all(feature = "tcmalloc", target_os = "linux"))]

use pico_vm::tcmalloc_wrapped_threads as wrapped_threads;

#[test]
fn std_threads_start_through_the_wrapper() {
    let before = wrapped_threads();
    for _ in 0..8 {
        std::thread::spawn(|| std::hint::black_box(vec![0u8; 64]).len())
            .join()
            .unwrap();
    }
    assert!(
        wrapped_threads() >= before + 8,
        "std threads bypassed __wrap_pthread_create: before {before}, after {}",
        wrapped_threads()
    );
}
