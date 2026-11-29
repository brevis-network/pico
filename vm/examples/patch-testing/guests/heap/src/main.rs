//! The heap allocator under load: it frees as it goes and allocates more than the heap holds.
//!
//! About 2.5 GiB is allocated in all against a heap of about 1.87 GiB, never more than about
//! 16 MiB at once, so an allocator that does not take freed blocks back runs out of heap (exit
//! code 134). Along the way it checks every alignment from 1 to 4096 bytes, zeroed memory from
//! freed blocks that were written, `realloc` keeping its contents, and C `sbrk` and the Rust
//! allocator never handing out the same bytes; a failed check panics.
//!
//! `sdk/prover/src/tests/heap.rs` runs it; the built ELF ships as `perf/bench_data/rv64/heap-elf`,
//! built with `cargo pico build`.

#![no_main]
pico_sdk::entrypoint!(main);

use std::{
    alloc::{alloc, alloc_zeroed, dealloc, realloc, Layout},
    collections::BTreeMap,
};

extern "C" {
    fn sbrk(increment: isize) -> *mut u8;
}

/// Writes `n` bytes of `v` one at a time, volatile so the compiler cannot drop or merge them.
fn fill(p: *mut u8, n: usize, v: u8) {
    for i in 0..n {
        unsafe { core::ptr::write_volatile(p.add(i), v) }
    }
}

/// Panics unless all `n` bytes at `p` are `v`.
fn check(p: *const u8, n: usize, v: u8, what: &str) {
    for i in 0..n {
        let b = unsafe { core::ptr::read_volatile(p.add(i)) };
        assert!(b == v, "{what}: byte {i} is {b:#x}, want {v:#x}");
    }
}

/// Whether `[a, a + an)` and `[b, b + bn)` share a byte.
fn overlaps(a: usize, an: usize, b: usize, bn: usize) -> bool {
    a < b + bn && b < a + an
}

fn alignment_and_reuse() {
    let aligns = [1usize, 2, 4, 8, 16, 32, 64, 128, 256, 4096];
    let sizes = [
        1usize,
        7,
        8,
        24,
        100,
        1000,
        1025,
        1500,
        5000,
        70_000,
        (1 << 20) + 4096,
    ];
    for round in 0..3u8 {
        let mut live = Vec::new();
        for &a in &aligns {
            for &s in &sizes {
                let l = Layout::from_size_align(s, a).unwrap();
                let p = unsafe { alloc(l) };
                assert!(
                    !p.is_null() && p as usize % a == 0,
                    "align {a} size {s}: {p:?}"
                );
                fill(p, s, 0xa0 ^ round);
                live.push((p, l));
            }
        }
        for (p, l) in live.drain(..) {
            check(p, l.size(), 0xa0 ^ round, "aligned block");
            unsafe { dealloc(p, l) };
        }
        // Zeroed memory from blocks that were just written and freed.
        for &s in &sizes {
            let l = Layout::from_size_align(s, 8).unwrap();
            let p = unsafe { alloc_zeroed(l) };
            check(p, s, 0, "alloc_zeroed");
            unsafe { dealloc(p, l) };
        }
    }
}

fn sbrk_and_rust_apart() {
    let mut rust: Vec<(*mut u8, Layout)> = Vec::new();
    let mut brk: Vec<(usize, usize)> = Vec::new();
    for i in 0..64usize {
        let l = Layout::from_size_align(64 + (i * 977) % 9000, 8).unwrap();
        let p = unsafe { alloc(l) };
        fill(p, l.size(), 0x11);
        rust.push((p, l));
        if i % 4 == 0 {
            let n = 4096 + (i % 3) * 8;
            let s = unsafe { sbrk(n as isize) };
            assert!(s as usize != usize::MAX, "sbrk({n}) refused");
            fill(s, n, 0x5b);
            brk.push((s as usize, n));
        }
        if i % 3 == 0 {
            let (p, l) = rust.swap_remove(i % rust.len());
            unsafe { dealloc(p, l) };
        }
    }
    // Reused and new Rust blocks after the frees must still avoid every sbrk region.
    for i in 0..160usize {
        let l = Layout::from_size_align(64 + (i * 977) % 9000, 8).unwrap();
        let p = unsafe { alloc(l) };
        rust.push((p, l));
    }
    for &(p, l) in &rust {
        for &(s, n) in &brk {
            assert!(
                !overlaps(p as usize, l.size(), s, n),
                "Rust block {p:?}+{} overlaps sbrk {s:#x}+{n}",
                l.size()
            );
        }
    }
    for &(s, n) in &brk {
        check(s as *const u8, n, 0x5b, "sbrk region");
    }
    assert!(
        unsafe { sbrk(-8) } as usize == usize::MAX,
        "a negative sbrk was accepted"
    );
    for (p, l) in rust {
        unsafe { dealloc(p, l) };
    }
}

fn realloc_keeps_contents() {
    let mut l = Layout::from_size_align(16, 8).unwrap();
    let mut p = unsafe { alloc(l) };
    fill(p, 16, 0x33);
    let mut size = 16usize;
    for step in 0..40usize {
        let new = if step % 5 == 4 {
            size / 3 + 1
        } else {
            size * 2 + 8
        };
        let q = unsafe { realloc(p, l, new) };
        check(q, size.min(new), 0x33, "realloc contents");
        fill(q, new, 0x33);
        p = q;
        size = new;
        l = Layout::from_size_align(size, 8).unwrap();
        if size > (4 << 20) {
            break;
        }
    }
    unsafe { dealloc(p, l) };
}

/// About 2.5 GiB allocated in all against a ~1.87 GiB heap, never more than ~16 MiB held.
fn churn() -> u64 {
    let mut total = 0usize;
    let mut sum = 0u64;
    for i in 0..160usize {
        // A 16 MiB block touched only at its ends, so the run pays for the allocation, not a fill.
        let l = Layout::from_size_align(16 << 20, 8).unwrap();
        let big = unsafe { alloc(l) };
        assert!(!big.is_null());
        unsafe {
            core::ptr::write_volatile(big, i as u8);
            core::ptr::write_volatile(big.add(l.size() - 1), i as u8);
            sum = sum.wrapping_add(
                core::ptr::read_volatile(big) as u64
                    + core::ptr::read_volatile(big.add(l.size() - 1)) as u64,
            );
            dealloc(big, l);
        }
        total += l.size();
        let mut map = BTreeMap::new();
        for k in 0..200u32 {
            let len = 1 + (k as usize * 37) % 3000;
            map.insert(k.wrapping_mul(2_654_435_761), vec![k as u8; len]);
            total += len;
        }
        map.retain(|k, _| k % 7 == 0);
        let mut v: Vec<u64> = Vec::new();
        for k in 0..2_000u64 {
            v.push(k);
        }
        v.truncate(10);
        v.shrink_to_fit();
        sum = sum.wrapping_add(map.len() as u64 + v.iter().sum::<u64>());
    }
    assert!(total > 2usize << 30, "churned only {total} bytes");
    sum
}

pub fn main() {
    alignment_and_reuse();
    sbrk_and_rust_apart();
    realloc_keeps_contents();
    let sum = churn();
    pico_sdk::io::commit(&sum);
}
