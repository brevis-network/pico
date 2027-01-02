//! Pool tests on the bookkeeping-only driver: no GPU needed.

use std::collections::BTreeMap;

use crate::runtime::paged_pool::{
    driver::{On, Va},
    mock::Mock,
    pool::{Config, Pool, PoolError, GIB, MIB},
};

fn on(id: u64) -> On<u64> {
    On { id, raw: id }
}

fn cfg(frame: usize) -> Config {
    Config {
        frame,
        unit: 8 * MIB,
        va_bytes: 4 * 64 * GIB,
        big: GIB,
        slot: 64 * GIB,
        prealloc: 0,
    }
}

fn pool(frame: usize) -> Pool<Mock> {
    Pool::new(Mock::new(), cfg(frame), on(1)).unwrap()
}

/// The pool's tables are consistent, and agree with what the driver has mapped.
fn verify(p: &Pool<Mock>) {
    p.check().unwrap();
    let exp = p.expected_mappings();
    let got: Vec<(Va, u64)> = p.driver().maps.iter().map(|(&a, &(h, _))| (a, h)).collect();
    assert_eq!(exp.len(), got.len(), "mapping count differs");
    for ((ea, eh), (ga, gh)) in exp.iter().zip(&got) {
        assert_eq!(ea, ga, "mapped VA differs");
        if let Some(h) = eh {
            assert_eq!(h, gh, "wrong handle at {ea:#x}");
        }
    }
}

#[test]
fn alloc_rounds_to_unit_and_reuses_on_same_stream() {
    let mut p = pool(32 * MIB);
    let a = p.alloc(10 * MIB, on(1)).unwrap();
    assert_eq!(p.live_len(a), Some(16 * MIB));
    assert_eq!(p.mapped_bytes(), 32 * MIB);
    verify(&p);
    assert_eq!(p.free(a, on(1)).unwrap(), 16 * MIB);
    // Same stream: the pending free is usable at once.
    let b = p.alloc(16 * MIB, on(1)).unwrap();
    assert_eq!(a, b);
    assert_eq!(p.stats.slow, 1);
    verify(&p);
}

#[test]
fn best_fit_takes_smallest_then_lowest() {
    let mut p = pool(32 * MIB);
    p.driver_mut().auto_done = true;
    let big = p.alloc(256 * MIB, on(1)).unwrap();
    p.free(big, on(1)).unwrap();
    // Carve [a 8][b 16][c 8][d 16] and free a, c: two 8 MiB holes; the lower must win.
    let a = p.alloc(8 * MIB, on(1)).unwrap();
    let b = p.alloc(16 * MIB, on(1)).unwrap();
    let c = p.alloc(8 * MIB, on(1)).unwrap();
    let _d = p.alloc(16 * MIB, on(1)).unwrap();
    assert!(a < b && b < c);
    p.free(c, on(1)).unwrap();
    p.free(a, on(1)).unwrap();
    assert_eq!(p.alloc(8 * MIB, on(1)).unwrap(), a);
    verify(&p);
}

#[test]
fn other_stream_pending_is_skipped_fast_and_waited_slow() {
    let mut p = pool(32 * MIB);
    let a = p.alloc(32 * MIB, on(1)).unwrap();
    p.free(a, on(1)).unwrap();
    // Stream 2 may not use stream 1's pending free without waiting: it moves the frame.
    let b = p.alloc(32 * MIB, on(2)).unwrap();
    assert_ne!(a, b);
    assert_eq!(p.stats.moved_frames, 1);
    assert_eq!(p.stats.waited_frames, 1);
    assert_eq!(p.driver().calls.waits, 1);
    assert_eq!(p.mapped_bytes(), 32 * MIB, "no new frame");
    // The old VA stays mapped until stream 1's event completes.
    assert!(p.driver().maps.contains_key(&a));
    verify(&p);
    p.driver_mut().complete_all();
    assert_eq!(p.driver().calls.unmapped, 0);
    let _ = p.alloc(8 * MIB, on(2)); // any call retires completed moves (and may reuse the VA)
    assert_eq!(p.driver().calls.unmapped, 1);
    assert_eq!(p.stats.retired_mappings, 1);
    verify(&p);
}

#[test]
fn completed_free_is_usable_by_any_stream() {
    let mut p = pool(32 * MIB);
    let a = p.alloc(32 * MIB, on(1)).unwrap();
    p.free(a, on(1)).unwrap();
    p.driver_mut().complete_all();
    assert_eq!(p.alloc(32 * MIB, on(2)).unwrap(), a);
    assert_eq!(p.stats.slow, 1);
    verify(&p);
}

#[test]
fn partly_used_frame_does_not_move() {
    let mut p = pool(32 * MIB);
    p.driver_mut().auto_done = true;
    let small = p.alloc(8 * MIB, on(1)).unwrap();
    // 24 MiB of that frame is free, but the frame holds a live byte: a 64 MiB request needs
    // two new frames.
    let big = p.alloc(64 * MIB, on(1)).unwrap();
    assert_eq!(p.stats.moved_frames, 0);
    assert_eq!(p.mapped_bytes(), 96 * MIB);
    assert_eq!(p.handles_of(small, 8 * MIB).len(), 1);
    p.free(big, on(1)).unwrap();
    verify(&p);
}

#[test]
fn free_frames_are_moved_before_new_ones_are_made() {
    let mut p = pool(32 * MIB);
    p.driver_mut().auto_done = true;
    let x: Vec<Va> = (0..4).map(|_| p.alloc(32 * MIB, on(1)).unwrap()).collect();
    // Free frames 0 and 2: two free frames that are not contiguous.
    p.free(x[0], on(1)).unwrap();
    p.free(x[2], on(1)).unwrap();
    let before = p.mapped_bytes();
    let y = p.alloc(64 * MIB, on(1)).unwrap();
    assert_eq!(p.mapped_bytes(), before, "moved, not created");
    assert_eq!(p.stats.moved_frames, 2);
    verify(&p);
    p.free(y, on(1)).unwrap();
    verify(&p);
}

#[test]
fn big_request_grows_in_place() {
    let mut p = pool(32 * MIB);
    p.driver_mut().auto_done = true;
    let a = p.alloc(2 * GIB, on(1)).unwrap();
    p.free(a, on(1)).unwrap();
    let b = p.alloc(3 * GIB, on(1)).unwrap();
    assert_eq!(a, b, "grown in place at the same address");
    assert_eq!(p.stats.grew_in_place, 1);
    assert_eq!(p.stats.moved_frames, 0);
    assert_eq!(p.mapped_bytes(), 3 * GIB);
    verify(&p);
}

#[test]
fn prealloc_serves_later_requests() {
    let mut c = cfg(32 * MIB);
    c.prealloc = 18 * GIB;
    let mut p = Pool::new(Mock::new(), c, on(1)).unwrap();
    assert_eq!(p.mapped_bytes(), 18 * GIB);
    p.driver_mut().complete_all();
    let a = p.alloc(100 * MIB, on(3)).unwrap();
    assert_eq!(p.stats.slow, 1, "only the prealloc took the slow path");
    assert_eq!(p.mapped_bytes(), 18 * GIB);
    p.free(a, on(3)).unwrap();
    verify(&p);
}

#[test]
fn trim_returns_every_free_frame() {
    let mut p = pool(32 * MIB);
    let a = p.alloc(200 * MIB, on(1)).unwrap();
    let b = p.alloc(8 * MIB, on(2)).unwrap();
    p.free(a, on(1)).unwrap();
    let _c = p.alloc(64 * MIB, on(2)).unwrap(); // moves frames of `a` with a wait
    p.driver_mut().complete_all();
    p.trim();
    verify(&p);
    // Only frames holding live bytes are left: b's frame and c's two.
    assert_eq!(p.mapped_bytes(), 96 * MIB);
    assert_eq!(p.driver().live_handles(), 3);
    p.free(b, on(2)).unwrap();
}

#[test]
fn trim_keeps_frames_whose_free_is_pending() {
    // As after a device sync that failed: the frees' events have not completed.
    let mut p = pool(32 * MIB);
    let a = p.alloc(64 * MIB, on(1)).unwrap();
    let b = p.alloc(32 * MIB, on(2)).unwrap();
    p.free(b, on(2)).unwrap();
    p.driver_mut().complete_all();
    p.free(a, on(1)).unwrap(); // pending
    p.trim();
    verify(&p);
    assert_eq!(p.mapped_bytes(), 64 * MIB, "a's frames were trimmed");
    assert_eq!(p.driver().live_handles(), 2);
    p.driver_mut().complete_all();
    p.trim();
    verify(&p);
    assert_eq!(p.mapped_bytes(), 0);
}

#[test]
fn trim_keeps_a_moved_frame_while_its_old_mapping_retires() {
    let mut p = pool(32 * MIB);
    let a = p.alloc(32 * MIB, on(1)).unwrap(); // event 0
    p.free(a, on(1)).unwrap(); // event 1, pending
    let b = p.alloc(32 * MIB, on(2)).unwrap(); // moves a's frame with a wait; event 2
    assert_eq!(p.stats.moved_frames, 1);
    p.free(b, on(2)).unwrap(); // event 3
                               // b's free completed, a's did not: the frame is free at b but still mapped at a.
    p.driver_mut().complete_where(|e| e.id >= 2);
    p.trim();
    verify(&p);
    assert_eq!(
        p.mapped_bytes(),
        32 * MIB,
        "a frame with a retiring mapping was destroyed"
    );
    p.driver_mut().complete_all();
    p.trim();
    verify(&p);
    assert_eq!(p.mapped_bytes(), 0);
    assert_eq!(p.driver().live_handles(), 0);
}

#[test]
fn live_bytes_and_their_high_water() {
    let mut p = pool(32 * MIB);
    let a = p.alloc(10 * MIB, on(1)).unwrap();
    let b = p.alloc(24 * MIB, on(1)).unwrap();
    assert_eq!((p.live_bytes(), p.high_live_bytes()), (40 * MIB, 40 * MIB));
    p.free(a, on(1)).unwrap();
    assert_eq!((p.live_bytes(), p.high_live_bytes()), (24 * MIB, 40 * MIB));
    p.reset_high();
    assert_eq!(p.high_live_bytes(), 24 * MIB);
    p.free(b, on(1)).unwrap();
    assert_eq!(p.live_bytes(), 0);
    verify(&p);

    // The startup frames are mapped but not in use.
    let mut c = cfg(32 * MIB);
    c.prealloc = GIB;
    let p = Pool::new(Mock::new(), c, on(1)).unwrap();
    assert_eq!(p.mapped_bytes(), GIB);
    assert_eq!((p.live_bytes(), p.high_live_bytes()), (0, 0));
}

#[test]
fn invalid_free_is_an_error() {
    let mut p = pool(32 * MIB);
    let a = p.alloc(16 * MIB, on(1)).unwrap();
    assert_eq!(
        p.free(a + 8 * MIB as u64, on(1)),
        Err(PoolError::InvalidPointer)
    );
    p.free(a, on(1)).unwrap();
    assert_eq!(p.free(a, on(1)), Err(PoolError::InvalidPointer));
    assert_eq!(p.alloc(0, on(1)), Err(PoolError::Zero));
}

/// A snapshot of everything a failed slow path must leave untouched.
type Snapshot = (Vec<(Va, Option<u64>)>, usize, usize, usize, usize);

fn snapshot(p: &Pool<Mock>) -> Snapshot {
    (
        p.expected_mappings(),
        p.mapped_bytes(),
        p.free_bytes(),
        p.live_bytes(),
        p.driver().live_handles(),
    )
}

#[test]
fn failed_create_or_map_changes_nothing() {
    for which in 0..2 {
        let mut p = pool(32 * MIB);
        let a = p.alloc(96 * MIB, on(1)).unwrap();
        let _keep = p.alloc(8 * MIB, on(1)).unwrap();
        p.free(a, on(1)).unwrap();
        let before = snapshot(&p);
        if which == 0 {
            p.driver_mut().fail_create_in = Some(0);
        } else {
            p.driver_mut().fail_map_in = Some(0);
        }
        // Needs the 3 moved frames plus new ones, from another stream.
        let r = p.alloc(256 * MIB, on(2));
        assert!(r.is_err());
        assert_eq!(snapshot(&p), before, "case {which}");
        verify(&p);
        // And the pool still works.
        let ok = p.alloc(256 * MIB, on(2)).unwrap();
        p.free(ok, on(2)).unwrap();
        verify(&p);
    }
}

/// xorshift64*: deterministic and dependency-free.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn stress(frame: usize, seed: u64, steps: usize) {
    let mut c = cfg(frame);
    c.prealloc = 4 * GIB;
    let mut p = Pool::new(Mock::new(), c, on(1)).unwrap();
    p.driver_mut().max_frames = Some(24 * GIB / frame);
    let mut r = Rng(seed);
    // live: va -> (len, stream, handles at alloc time)
    let mut live: BTreeMap<Va, (usize, u64, Vec<Option<u64>>)> = BTreeMap::new();
    let (mut oom, mut faults) = (0, 0);
    for step in 0..steps {
        match r.below(100) {
            0..=44 => {
                let size = match r.below(20) {
                    0 => (1 + r.below(10)) as usize * GIB + r.below(8) as usize * 128 * MIB,
                    1..=4 => (1 + r.below(64)) as usize * 8 * MIB,
                    _ => (1 + r.below(16 * MIB as u64)) as usize,
                };
                let s = 1 + r.below(3);
                if r.below(200) == 0 {
                    if r.below(2) == 0 {
                        p.driver_mut().fail_create_in = Some(0);
                    } else {
                        p.driver_mut().fail_map_in = Some(0);
                    }
                }
                let before = snapshot(&p);
                match p.alloc(size, on(s)) {
                    Ok(a) => {
                        let len = p.live_len(a).unwrap();
                        assert!(len >= size);
                        // No overlap with any live allocation.
                        if let Some((&b, &(bl, _, _))) = live.range(..a + len as u64).next_back() {
                            assert!(b + bl as u64 <= a, "overlap at step {step}");
                        }
                        live.insert(a, (len, s, p.handles_of(a, len)));
                    }
                    Err(PoolError::Oom) => {
                        oom += 1;
                        assert_eq!(snapshot(&p).3, before.3, "live bytes changed by a failure");
                    }
                    Err(PoolError::Driver(_)) => {
                        faults += 1;
                        // Only retire/promote may have run before the failure.
                        assert_eq!(snapshot(&p).3, before.3, "live bytes changed by a failure");
                    }
                    Err(e) => panic!("step {step}: {e:?}"),
                }
                p.driver_mut().fail_create_in = None;
                p.driver_mut().fail_map_in = None;
            }
            45..=84 => {
                if let Some(&a) = live.keys().nth(r.below(live.len().max(1) as u64) as usize) {
                    let (len, s, hs) = live.remove(&a).unwrap();
                    // The allocation's backing never moved while it was live.
                    assert_eq!(
                        p.handles_of(a, len),
                        hs,
                        "live memory remapped at step {step}"
                    );
                    let fs = if r.below(4) == 0 { 1 + r.below(3) } else { s };
                    assert_eq!(p.free(a, on(fs)).unwrap(), len);
                }
            }
            85..=97 => {
                let k = r.below(4);
                p.driver_mut().complete_where(|e| e.id as u64 % 4 >= k);
            }
            _ => {
                // Half the trims see every free complete, as after a device sync; the rest as
                // after one that failed.
                if r.below(2) == 0 {
                    p.driver_mut().complete_all();
                }
                p.trim();
            }
        }
        verify(&p);
    }
    for (a, (len, s, hs)) in std::mem::take(&mut live) {
        assert_eq!(p.handles_of(a, len), hs);
        p.free(a, on(s)).unwrap();
    }
    p.driver_mut().complete_all();
    p.trim();
    verify(&p);
    assert_eq!(p.mapped_bytes(), 0);
    assert_eq!(p.driver().live_handles(), 0);
    assert!(
        p.stats.slow > 0 && p.stats.moved_frames > 0,
        "stress did not exercise moves"
    );
    let _ = (oom, faults);
}

#[test]
fn stress_8mib_frames() {
    for seed in 1..=3 {
        stress(8 * MIB, seed, 3000);
    }
}

#[test]
fn stress_32mib_frames() {
    for seed in 1..=3 {
        stress(32 * MIB, seed, 3000);
    }
}

#[test]
fn stress_64mib_frames() {
    for seed in 1..=3 {
        stress(64 * MIB, seed, 3000);
    }
}
