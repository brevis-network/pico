//! `__wrap_pthread_create`, which a `tcmalloc` binary links with `-Wl,--wrap=pthread_create`.
//!
//! Every new thread `malloc`s once before its start routine, so tcmalloc sets its pthread key in the
//! outermost call. Otherwise, once other libraries have created 32 or more keys, Rust std's
//! `pthread_setspecific` can be the thread's first `malloc`, glibc allocates the key block twice,
//! and the block holding tcmalloc's key is lost with the thread's cache in it.

use core::{
    ffi::{c_int, c_void},
    sync::atomic::{AtomicUsize, Ordering},
};
use libc::{pthread_attr_t, pthread_t};

type StartRoutine = extern "C" fn(*mut c_void) -> *mut c_void;

extern "C" {
    fn __real_pthread_create(
        thread: *mut pthread_t,
        attr: *const pthread_attr_t,
        start: StartRoutine,
        arg: *mut c_void,
    ) -> c_int;
}

static TRAMPOLINE_ENTRIES: AtomicUsize = AtomicUsize::new(0);

/// Threads that have entered the trampoline: a test reads it to see the wrap is linked in.
pub fn wrapped_threads() -> usize {
    TRAMPOLINE_ENTRIES.load(Ordering::Relaxed)
}

extern "C" fn trampoline(pair: *mut c_void) -> *mut c_void {
    // SAFETY: `pair` is the `(start, arg)` pair `__wrap_pthread_create` allocated for this thread
    // alone, read once and freed; `start(arg)` is what the caller asked `pthread_create` to run.
    unsafe {
        // black_box: `free(malloc(n))` alone is optimized away.
        libc::free(core::hint::black_box(libc::malloc(16)));
        let (start, arg) = pair.cast::<(StartRoutine, *mut c_void)>().read();
        libc::free(pair);
        TRAMPOLINE_ENTRIES.fetch_add(1, Ordering::Relaxed);
        start(arg)
    }
}

/// # Safety
/// The same contract as `pthread_create`.
#[no_mangle]
pub unsafe extern "C" fn __wrap_pthread_create(
    thread: *mut pthread_t,
    attr: *const pthread_attr_t,
    start: StartRoutine,
    arg: *mut c_void,
) -> c_int {
    let pair = libc::malloc(size_of::<(StartRoutine, *mut c_void)>())
        .cast::<(StartRoutine, *mut c_void)>();
    if pair.is_null() {
        return libc::EAGAIN;
    }
    // SAFETY: `pair` is a fresh allocation of the pair's size, which `malloc` aligns for it; the
    // trampoline takes it over once the thread starts, and it is freed here if the thread does not.
    let rc = unsafe {
        pair.write((start, arg));
        __real_pthread_create(thread, attr, trampoline, pair.cast())
    };
    if rc != 0 {
        libc::free(pair.cast());
    }
    rc
}
