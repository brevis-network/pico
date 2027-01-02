//! Smoke tests on a real GPU (card 0): data survives moves and in-place growth.

use std::ffi::c_void;

use crate::runtime::{
    paged_pool::{
        cuda::CudaDriver,
        driver::On,
        pool::{Config, Pool, GIB, MIB},
    },
    stream::{cudaStreamPerThread, cudaStream_t, current_stream_id, device_synchronize},
};

#[link(name = "cudart", kind = "dylib")]
unsafe extern "C" {
    fn cudaMemcpy(dst: *mut c_void, src: *const c_void, n: usize, kind: i32) -> i32;
}

/// Block until card 0 has finished everything queued so far.
fn wait_idle() {
    device_synchronize().expect("device synchronize failed");
}

fn on() -> On<cudaStream_t> {
    On {
        id: current_stream_id().unwrap(),
        raw: cudaStreamPerThread,
    }
}

fn pool() -> Option<Pool<CudaDriver>> {
    crate::runtime::context::set_device(0).ok()?;
    if CudaDriver::probe(0).is_ok() {
        let cfg = Config {
            frame: 32 * MIB,
            unit: 8 * MIB,
            va_bytes: 4 * 64 * GIB,
            ..Config::default()
        };
        Some(Pool::new(CudaDriver { device: 0 }, cfg, on()).unwrap())
    } else {
        eprintln!("no VMM support on card 0, skipping");
        None
    }
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn put(va: u64, data: &[u8]) {
    assert_eq!(
        unsafe {
            cudaMemcpy(
                va as *mut c_void,
                data.as_ptr() as *const c_void,
                data.len(),
                1,
            )
        },
        0
    );
}

fn get(va: u64, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    assert_eq!(
        unsafe { cudaMemcpy(out.as_mut_ptr() as *mut c_void, va as *const c_void, n, 2) },
        0
    );
    out
}

#[test]
fn gpu_moved_frames_keep_their_bytes() {
    let Some(mut p) = pool() else { return };
    let a = p.alloc(64 * MIB, on()).unwrap();
    let pa = pattern(64 * MIB, 7);
    put(a, &pa);
    let b = p.alloc(32 * MIB, on()).unwrap();
    let pb = pattern(32 * MIB, 99);
    put(b, &pb);
    p.free(a, on()).unwrap();
    wait_idle();
    // 96 MiB: a's two frames are moved (in order) and one frame is created; no hole fits.
    let c = p.alloc(96 * MIB, on()).unwrap();
    assert_ne!(c, a);
    assert_eq!(p.stats.moved_frames, 2);
    assert_eq!(get(c, 64 * MIB), pa, "moved frames lost their contents");
    assert_eq!(get(b, 32 * MIB), pb, "an untouched allocation changed");
    put(c, &pattern(96 * MIB, 3));
    assert_eq!(get(c, 96 * MIB), pattern(96 * MIB, 3));
    p.check().unwrap();
    p.free(b, on()).unwrap();
    p.free(c, on()).unwrap();
    wait_idle();
    p.trim();
    p.check().unwrap();
    assert_eq!(p.mapped_bytes(), 0);
}

#[test]
fn gpu_big_buffer_grows_in_place() {
    let Some(mut p) = pool() else { return };
    let a = p.alloc(GIB, on()).unwrap();
    let pa = pattern(GIB, 11);
    put(a, &pa);
    p.free(a, on()).unwrap();
    let b = p.alloc(GIB + 512 * MIB, on()).unwrap();
    assert_eq!(a, b);
    assert_eq!(p.stats.grew_in_place, 1);
    assert_eq!(get(b, GIB), pa);
    put(b, &pattern(GIB + 512 * MIB, 5));
    assert_eq!(
        get(b + GIB as u64, 512 * MIB),
        pattern(GIB + 512 * MIB, 5)[GIB..].to_vec()
    );
    p.check().unwrap();
    p.free(b, on()).unwrap();
    wait_idle();
}

#[test]
fn gpu_many_moves_stay_consistent() {
    let Some(mut p) = pool() else { return };
    let mut live: Vec<(u64, usize, u8)> = Vec::new();
    let mut seed = 1u8;
    for round in 0..40usize {
        let size = (1 + (round * 7) % 12) * 24 * MIB;
        let va = p.alloc(size, on()).unwrap();
        put(va, &pattern(size, seed));
        live.push((va, size, seed));
        seed = seed.wrapping_add(13);
        if round % 3 == 2 {
            let (va, size, s) = live.remove(round % live.len());
            assert_eq!(get(va, size), pattern(size, s));
            p.free(va, on()).unwrap();
        }
        if round % 5 == 4 {
            wait_idle();
        }
        p.check().unwrap();
    }
    for (va, size, s) in live {
        assert_eq!(
            get(va, size),
            pattern(size, s),
            "contents changed while live"
        );
        p.free(va, on()).unwrap();
    }
    assert!(p.stats.moved_frames > 0, "test did not move any frame");
    wait_idle();
}
