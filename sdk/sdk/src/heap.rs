//! The heap allocator of a Rust guest: [`SimpleAlloc`], which [`entrypoint!`](crate::entrypoint)
//! registers, as does the static library `cargo pico lib` builds.
//!
//! Memory comes from the bump pointer in `riscv_ecalls::memory`, which only moves up and which a C
//! library's `sbrk` moves too, so the two never hand out the same bytes. A freed block does not go
//! back to it: it goes on a free list, and a later request of its size takes it from there.
//!
//! - **Up to 1 KiB** a request takes a block of its size rounded up to 8 bytes, and **up to 1 MiB**
//!   one of the next of four sizes an octave: 1280, 1536, 1792, 2048, 2560, and so on. Each block
//!   size has a list, and a request takes the block freed last on its size's list.
//! - **Above 1 MiB** a block keeps its own size, rounded up to 8, and all such blocks share one
//!   list. A request takes the smallest that holds it, and what is left over goes on the lists.
//! - A request no list serves takes new memory from the bump pointer. With the heap used up, it
//!   splits a block of a larger size before the run ends as out of memory.
//! - `realloc` keeps the block when the new size takes the same, gives the tail back when it
//!   shrinks, and grows the block in place when it is the last the bump pointer handed out.
//!
//! **A `HINT_READ` must land in new memory.** The emulator writes a hint as the initial value of
//! the memory it lands in, and refuses memory written before, as a freed block was. So `read_vec`
//! reads into a block from `sys_alloc_aligned`, which hands out new memory only, in a block of the
//! size this allocator gives the same request so that the block can go on a list once freed; and
//! `syscall_hint_read`, which other code reads through into blocks of this allocator, lands the
//! hint in such a block of its own and copies it over.
//!
//! **Nothing here relies on memory it has not written.** What lies past `.bss` holds no value the
//! proof fixes until it is written (a hint's initial value is the prover's to give), so a free
//! block's link is written when it is freed, and `alloc_zeroed` writes its zeros. A block that
//! `realloc` moves is copied whole, bytes its owner never wrote included: they were undefined in
//! the old block and stay so in the new one.

use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    ptr,
};

/// Every block's size and address are multiples of 8, the largest alignment Rust's integers need
/// on RV64 but `u128`'s. A request aligned more takes a listed block only at a multiple of its
/// alignment.
pub(crate) const GRANULE: usize = 8;

/// The largest request with a block size of its own: 8, 16, ..., 1024 bytes.
const SMALL_MAX: usize = 1 << 10;

/// The largest request on the size lists: above it, a block is large.
const MEDIUM_MAX: usize = 1 << 20;

/// One list for each multiple of 8 up to [`SMALL_MAX`].
const SMALL_SIZES: usize = SMALL_MAX / GRANULE;

/// Four lists an octave from [`SMALL_MAX`] to [`MEDIUM_MAX`]: sizes 5, 6, 7 and 8 times a quarter
/// of the octave's bottom.
const MEDIUM_SIZES: usize = 4 * (MEDIUM_MAX.ilog2() - SMALL_MAX.ilog2()) as usize;

/// The number of size lists.
const SIZES: usize = SMALL_SIZES + MEDIUM_SIZES;

/// `x` rounded up to a multiple of 8, unless that overflows.
fn round_up(x: usize) -> Option<usize> {
    Some(x.checked_add(GRANULE - 1)? & !(GRANULE - 1))
}

/// The list a request of `size` bytes takes its block from, for `size <= MEDIUM_MAX`.
#[inline(always)]
fn size_index(size: usize) -> usize {
    if size <= SMALL_MAX {
        // 0..=8 -> 0, 9..=16 -> 1, ..., 1017..=1024 -> 127.
        size.saturating_sub(1) / GRANULE
    } else {
        SMALL_SIZES + MEDIUM_LISTS[(size - 1) >> 8] as usize
    }
}

/// The list a request of 1025 bytes to 1 MiB takes, counted from the first medium list, by
/// `(size - 1) >> 8`. `size - 1` in `[2^octave, 2^(octave + 1))` picks the quarter of that octave
/// it falls in, whose top is the list's size; from `2^10` up a quarter is a multiple of 256 bytes,
/// so the bits above the eighth decide it. A table, because without Zbb counting leading zeros
/// takes RV64IM about 45 instructions, and a medium request would pay that twice.
static MEDIUM_LISTS: [u8; MEDIUM_MAX >> 8] = medium_lists();

const fn medium_lists() -> [u8; MEDIUM_MAX >> 8] {
    let mut table = [0; MEDIUM_MAX >> 8];
    let mut i = SMALL_MAX >> 8;
    while i < table.len() {
        // `size - 1` from `i << 8` to `(i << 8) + 255`: all in one quarter of one octave.
        let low = i << 8;
        let octave = low.ilog2() as usize;
        let quarter = (low >> (octave - 2)) & 3;
        table[i] = (4 * (octave - SMALL_MAX.ilog2() as usize) + quarter) as u8;
        i += 1;
    }
    table
}

/// The size of the blocks on list `index`.
#[inline(always)]
fn list_size(index: usize) -> usize {
    if index < SMALL_SIZES {
        (index + 1) * GRANULE
    } else {
        let i = index - SMALL_SIZES;
        let octave = SMALL_MAX.ilog2() as usize + i / 4;
        (5 + i % 4) << (octave - 2)
    }
}

/// The bytes a block for a request of `size` bytes takes: the size of its list, or above
/// [`MEDIUM_MAX`] its own rounded up to 8. `None` if that overflows.
pub(crate) fn block_size(size: usize) -> Option<usize> {
    if size <= MEDIUM_MAX {
        Some(list_size(size_index(size)))
    } else {
        round_up(size)
    }
}

/// The list of the largest blocks that fit in `len` bytes, for `8 <= len <= MEDIUM_MAX`: the
/// smallest that holds `len`, or the one below it when that one's blocks are larger.
fn fitting_index(len: usize) -> usize {
    debug_assert!((GRANULE..=MEDIUM_MAX).contains(&len));
    let index = size_index(len);
    if list_size(index) > len {
        index - 1
    } else {
        index
    }
}

/// Where new memory comes from: the bump pointer in a guest, an arena in the tests.
pub(crate) trait NewMemory {
    /// `len` bytes at a multiple of `align` that were never handed out, or null if not as many
    /// are left. `len` is a multiple of 8 and `align` a power of two, at least 8.
    fn take(&mut self, len: usize, align: usize) -> *mut u8;

    /// Hands out `extra` more bytes after `end`, if `end` is where new memory starts and that
    /// many are left: the last block taken, which ends there, grows in place.
    fn extend(&mut self, end: usize, extra: usize) -> bool;
}

/// The free blocks, a list for each block size and one for the large blocks.
pub(crate) struct FreeLists {
    /// The block freed last on each list; a free block's first word holds the next one.
    heads: [*mut u8; SIZES],
    /// The large free blocks; each holds the next one and, in its second word, its size.
    large: *mut u8,
}

impl FreeLists {
    pub(crate) const fn new() -> Self {
        FreeLists {
            heads: [ptr::null_mut(); SIZES],
            large: ptr::null_mut(),
        }
    }

    /// A block for `layout`, or null when neither the lists nor new memory hold one.
    ///
    /// # Safety
    ///
    /// The blocks on the lists are free, as [`Self::dealloc`] and [`Self::realloc`] require.
    #[inline(always)]
    pub(crate) unsafe fn alloc(&mut self, layout: Layout, memory: &mut impl NewMemory) -> *mut u8 {
        let (size, align) = (layout.size(), layout.align());
        if size <= MEDIUM_MAX {
            let index = size_index(size);
            let head = self.heads[index];
            if !head.is_null() && head as usize & (align - 1) == 0 {
                self.heads[index] = *head.cast::<*mut u8>();
                return head;
            }
        }
        self.alloc_unlisted(layout, memory)
    }

    /// [`Self::alloc`] when the size's list has no block for it: new memory, or a large block.
    /// Apart, so that a request a list serves runs no further and saves no registers.
    #[inline(never)]
    unsafe fn alloc_unlisted(&mut self, layout: Layout, memory: &mut impl NewMemory) -> *mut u8 {
        let (size, align) = (layout.size(), layout.align());
        if size <= MEDIUM_MAX {
            let index = size_index(size);
            let block = memory.take(list_size(index), align.max(GRANULE));
            if !block.is_null() {
                return block;
            }
            return self.alloc_when_full(index, align);
        }
        let Some(len) = round_up(size) else {
            return ptr::null_mut();
        };
        let block = self.take_large(len, align);
        if !block.is_null() {
            return block;
        }
        memory.take(len, align.max(GRANULE))
    }

    /// Puts a block back.
    ///
    /// # Safety
    ///
    /// `block` came from [`Self::alloc`] or [`Self::realloc`] for `layout`, or from
    /// `sys_alloc_aligned` for `layout.size()` bytes, and nothing uses it any more.
    pub(crate) unsafe fn dealloc(&mut self, block: *mut u8, layout: Layout) {
        let size = layout.size();
        if size <= MEDIUM_MAX {
            self.push(block, size_index(size));
        } else {
            // `alloc` gave this block `size` rounded up, which did not overflow.
            self.push_large(block, size.next_multiple_of(GRANULE));
        }
    }

    /// `block` resized to `new_size` bytes, its contents kept up to the smaller size, or null
    /// (with `block` untouched) when there is no memory for the larger one.
    ///
    /// # Safety
    ///
    /// As for [`Self::dealloc`]; `new_size` is valid for `layout.align()`.
    pub(crate) unsafe fn realloc(
        &mut self,
        block: *mut u8,
        layout: Layout,
        new_size: usize,
        memory: &mut impl NewMemory,
    ) -> *mut u8 {
        let old_len = block_size(layout.size()).unwrap_or(usize::MAX);
        let Some(new_len) = block_size(new_size) else {
            return ptr::null_mut();
        };
        if new_len <= old_len {
            // Shrinking keeps the block and gives back what the smaller size does not take.
            if new_len < old_len {
                self.recycle(block.add(new_len), old_len - new_len);
            }
            return block;
        }
        if memory.extend(block as usize + old_len, new_len - old_len) {
            return block;
        }
        let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
        let new_block = self.alloc(new_layout, memory);
        if !new_block.is_null() {
            ptr::copy_nonoverlapping(block, new_block, layout.size());
            self.dealloc(block, layout);
        }
        new_block
    }

    #[inline(always)]
    unsafe fn push(&mut self, block: *mut u8, index: usize) {
        *block.cast::<*mut u8>() = self.heads[index];
        self.heads[index] = block;
    }

    unsafe fn push_large(&mut self, block: *mut u8, len: usize) {
        let words = block.cast::<usize>();
        *words = self.large as usize;
        *words.add(1) = len;
        self.large = block;
    }

    /// Puts `len` free bytes at `block` on the list of the largest blocks that fit in them, or
    /// on the large list. `len` is a multiple of 8; with none to put back, nothing happens.
    unsafe fn recycle(&mut self, block: *mut u8, len: usize) {
        if len > MEDIUM_MAX {
            self.push_large(block, len);
        } else if len >= GRANULE {
            self.push(block, fitting_index(len));
        }
    }

    /// The smallest large free block of at least `len` bytes at a multiple of `align`, taken off
    /// the list with what it holds past `len` given back, or null if there is none.
    unsafe fn take_large(&mut self, len: usize, align: usize) -> *mut u8 {
        let mut best: *mut *mut u8 = ptr::null_mut();
        let mut best_len = usize::MAX;
        let mut link: *mut *mut u8 = &mut self.large;
        while !(*link).is_null() {
            let block = *link;
            let block_len = *block.cast::<usize>().add(1);
            if block_len >= len && block_len < best_len && block as usize & (align - 1) == 0 {
                best = link;
                best_len = block_len;
                if block_len == len {
                    break;
                }
            }
            // A free block's first word is the link to the next.
            link = block.cast();
        }
        if best.is_null() {
            return ptr::null_mut();
        }
        let block = *best;
        *best = *block.cast::<*mut u8>();
        self.recycle(block.add(len), best_len - len);
        block
    }

    /// A block for list `index` once new memory has run out: the first block of a larger size,
    /// or the smallest large one, with what it holds past the size given back. Null if none.
    #[cold]
    unsafe fn alloc_when_full(&mut self, index: usize, align: usize) -> *mut u8 {
        let len = list_size(index);
        for larger in index + 1..SIZES {
            let head = self.heads[larger];
            if !head.is_null() && head as usize & (align - 1) == 0 {
                self.heads[larger] = *head.cast::<*mut u8>();
                self.recycle(head.add(len), list_size(larger) - len);
                return head;
            }
        }
        self.take_large(len, align)
    }
}

/// The guest's free lists. The guest has one thread, and nothing here calls back into the
/// allocator, so no two borrows of them overlap.
struct GlobalLists(UnsafeCell<FreeLists>);

// SAFETY: one thread; see `GlobalLists`.
unsafe impl Sync for GlobalLists {}

static LISTS: GlobalLists = GlobalLists(UnsafeCell::new(FreeLists::new()));

#[inline(always)]
fn lists() -> &'static mut FreeLists {
    // SAFETY: see `GlobalLists`.
    unsafe { &mut *LISTS.0.get() }
}

/// The bump pointer, as the free lists' new memory.
struct Bump;

impl NewMemory for Bump {
    #[inline(always)]
    fn take(&mut self, len: usize, align: usize) -> *mut u8 {
        crate::riscv_ecalls::take_new_memory(len, align).unwrap_or(ptr::null_mut())
    }

    #[inline(always)]
    fn extend(&mut self, end: usize, extra: usize) -> bool {
        crate::riscv_ecalls::extend_new_memory(end, extra)
    }
}

/// The guest's allocator; see the module documentation. A request the heap has no room for ends
/// the run as out of memory.
pub struct SimpleAlloc;

unsafe impl GlobalAlloc for SimpleAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let block = lists().alloc(layout, &mut Bump);
        if block.is_null() {
            crate::riscv_ecalls::out_of_memory();
        }
        block
    }

    #[inline]
    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        lists().dealloc(block, layout);
    }

    #[inline]
    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_block = lists().realloc(block, layout, new_size, &mut Bump);
        if new_block.is_null() {
            crate::riscv_ecalls::out_of_memory();
        }
        new_block
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// New memory from a buffer of the test's own: `bytes` of it, from a 4096-aligned start.
    struct Arena {
        _buffer: Vec<u64>,
        start: usize,
        next: usize,
        end: usize,
    }

    impl Arena {
        fn new(bytes: usize) -> Self {
            let buffer = alloc::vec![0u64; (bytes + 4096) / 8];
            let start = (buffer.as_ptr() as usize).next_multiple_of(4096);
            Arena {
                _buffer: buffer,
                start,
                next: start,
                end: start + bytes,
            }
        }

        fn used(&self) -> usize {
            self.next - self.start
        }
    }

    impl NewMemory for Arena {
        fn take(&mut self, len: usize, align: usize) -> *mut u8 {
            assert_eq!(len % GRANULE, 0, "a block of {len} bytes");
            assert!(
                align.is_power_of_two() && align >= GRANULE,
                "alignment {align}"
            );
            let start = self.next.next_multiple_of(align);
            if start + len > self.end {
                return ptr::null_mut();
            }
            self.next = start + len;
            start as *mut u8
        }

        fn extend(&mut self, end: usize, extra: usize) -> bool {
            if end != self.next || end + extra > self.end {
                return false;
            }
            self.next += extra;
            true
        }
    }

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    /// A deterministic xorshift, so a failing case replays.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn every_request_takes_the_smallest_list_that_holds_it() {
        assert_eq!(SIZES, 168);
        assert_eq!(list_size(SIZES - 1), MEDIUM_MAX);
        for index in 1..SIZES {
            assert!(list_size(index - 1) < list_size(index), "list {index}");
            assert_eq!(list_size(index) % GRANULE, 0, "list {index}");
        }
        for size in 0..=MEDIUM_MAX {
            let index = size_index(size);
            let len = list_size(index);
            assert!(len >= size.max(1), "{size} bytes in {len}");
            assert!(
                index == 0 || list_size(index - 1) < size,
                "{size} bytes in {len}"
            );
            // A block wastes less than 8 bytes, or a fifth of itself. (A request of 0 bytes, which
            // Rust never makes, takes 8.)
            let wanted = size.max(1);
            assert!(
                len - wanted < GRANULE || 4 * len < 5 * wanted,
                "{size} bytes in {len}"
            );
            assert_eq!(block_size(size), Some(len));
        }
        assert_eq!(block_size(MEDIUM_MAX + 1), Some(MEDIUM_MAX + 8));
        assert_eq!(block_size(usize::MAX), None);
    }

    #[test]
    fn leftovers_go_on_the_largest_list_they_hold() {
        for len in (GRANULE..=MEDIUM_MAX).step_by(GRANULE) {
            let index = fitting_index(len);
            assert!(list_size(index) <= len, "{len} bytes on list {index}");
            assert!(
                index + 1 == SIZES || list_size(index + 1) > len,
                "{len} bytes on list {index}"
            );
        }
    }

    #[test]
    fn a_freed_block_serves_the_next_request_of_its_size() {
        let mut arena = Arena::new(1 << 16);
        let mut lists = FreeLists::new();
        unsafe {
            let a = lists.alloc(layout(100, 8), &mut arena);
            let b = lists.alloc(layout(100, 8), &mut arena);
            assert_ne!(a, b);
            lists.dealloc(a, layout(100, 8));
            // 97 to 104 bytes share a list.
            assert_eq!(lists.alloc(layout(97, 1), &mut arena), a);
            lists.dealloc(b, layout(100, 8));
            lists.dealloc(a, layout(97, 1));
            // The block freed last comes first.
            assert_eq!(lists.alloc(layout(104, 8), &mut arena), a);
            assert_eq!(lists.alloc(layout(104, 8), &mut arena), b);
            let used = arena.used();
            // A medium block, the same way.
            let c = lists.alloc(layout(3000, 8), &mut arena);
            lists.dealloc(c, layout(3000, 8));
            assert_eq!(lists.alloc(layout(2600, 8), &mut arena), c);
            assert_eq!(arena.used(), used + 3072);
        }
    }

    #[test]
    fn freeing_as_it_goes_a_guest_allocates_many_times_its_heap() {
        // 16 MiB allocated in all, with at most 256 KiB live, out of a 1 MiB heap.
        let mut arena = Arena::new(1 << 20);
        let mut lists = FreeLists::new();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut live: Vec<(*mut u8, Layout)> = Vec::new();
        let (mut total, mut live_bytes) = (0, 0);
        while total < 16 << 20 {
            let bound = if rng.below(8) == 0 { 16 << 10 } else { 512 };
            let size = 1 + rng.below(bound);
            let l = layout(size, 8);
            let block = unsafe { lists.alloc(l, &mut arena) };
            assert!(!block.is_null(), "out of memory after {total} bytes");
            unsafe { ptr::write_bytes(block, 0xa5, size) };
            live.push((block, l));
            total += size;
            live_bytes += size;
            while live_bytes > 256 << 10 {
                let (block, l) = live.swap_remove(rng.below(live.len()));
                unsafe { lists.dealloc(block, l) };
                live_bytes -= l.size();
            }
        }
        assert!(arena.used() < 1 << 20);
    }

    /// Random requests, frees and resizes of every kind of size and of several alignments, more
    /// requests than frees so that the arena fills up, against what each block must hold: its
    /// own bytes, at its alignment, inside the arena and apart from every other live block.
    #[test]
    fn random_requests_keep_every_block_whole_and_apart() {
        let mut arena = Arena::new(32 << 20);
        let mut lists = FreeLists::new();
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        // (block, layout, the byte it is filled with)
        let mut live: Vec<(*mut u8, Layout, u8)> = Vec::new();
        let size = |rng: &mut Rng| match rng.below(100) {
            0..=64 => 1 + rng.below(SMALL_MAX + 64),
            65..=89 => 1 + rng.below(32 << 10),
            90..=96 => 1 + rng.below(MEDIUM_MAX + 4096),
            _ => MEDIUM_MAX + 1 + rng.below(2 * MEDIUM_MAX),
        };
        let fill =
            |block: *mut u8, size: usize, byte: u8| unsafe { ptr::write_bytes(block, byte, size) };
        let check = |block: *mut u8, size: usize, byte: u8| {
            let bytes = unsafe { core::slice::from_raw_parts(block, size) };
            assert!(
                bytes.iter().all(|&b| b == byte),
                "block {block:?} lost its bytes"
            );
        };
        let (mut taken, mut refused) = (0, 0);
        for step in 0..12_000u32 {
            let byte = step as u8;
            match rng.below(20) {
                0..=6 if !live.is_empty() => {
                    let (block, l, b) = live.swap_remove(rng.below(live.len()));
                    check(block, l.size(), b);
                    unsafe { lists.dealloc(block, l) };
                }
                7..=11 if !live.is_empty() => {
                    let i = rng.below(live.len());
                    let (block, l, b) = live[i];
                    let new_size = size(&mut rng);
                    let new_block = unsafe { lists.realloc(block, l, new_size, &mut arena) };
                    if new_block.is_null() {
                        // The old block stays as it was.
                        check(block, l.size(), b);
                        refused += 1;
                        continue;
                    }
                    assert_eq!(new_block as usize % l.align(), 0);
                    check(new_block, l.size().min(new_size), b);
                    fill(new_block, new_size, byte);
                    live[i] = (new_block, layout(new_size, l.align()), byte);
                }
                _ => {
                    let align = [1, 8, 8, 16, 64, 4096][rng.below(6)];
                    let l = layout(size(&mut rng), align);
                    let block = unsafe { lists.alloc(l, &mut arena) };
                    if block.is_null() {
                        refused += 1;
                        continue;
                    }
                    taken += 1;
                    assert_eq!(block as usize % align, 0, "{l:?} at {block:?}");
                    fill(block, l.size(), byte);
                    live.push((block, l, byte));
                }
            }
            if step % 2000 == 1999 {
                let mut spans: Vec<(usize, usize)> = live
                    .iter()
                    .map(|&(b, l, _)| (b as usize, b as usize + l.size()))
                    .collect();
                spans.sort_unstable();
                for pair in spans.windows(2) {
                    assert!(pair[0].1 <= pair[1].0, "blocks overlap: {pair:?}");
                }
                for &(start, end) in &spans {
                    assert!(arena.start <= start && end <= arena.end);
                }
                for &(block, l, b) in &live {
                    check(block, l.size(), b);
                }
            }
        }
        // The arena filled up, so the run went through the full-heap paths too.
        assert!(
            taken > 2000 && refused > 0,
            "{taken} blocks taken, {refused} refused"
        );
    }

    #[test]
    fn a_large_request_takes_the_smallest_large_block_and_gives_back_the_rest() {
        let mut arena = Arena::new(16 << 20);
        let mut lists = FreeLists::new();
        unsafe {
            let five = lists.alloc(layout(5 << 20, 8), &mut arena);
            let three = lists.alloc(layout(3 << 20, 8), &mut arena);
            let _guard = lists.alloc(layout(8, 8), &mut arena);
            lists.dealloc(five, layout(5 << 20, 8));
            lists.dealloc(three, layout(3 << 20, 8));
            let used = arena.used();
            // 2 MiB from the 3 MiB block; its last MiB goes on the 1 MiB list.
            assert_eq!(lists.alloc(layout(2 << 20, 8), &mut arena), three);
            assert_eq!(
                lists.alloc(layout(MEDIUM_MAX, 8), &mut arena),
                three.add(2 << 20)
            );
            // 4 MiB from the 5 MiB block; its last MiB too.
            assert_eq!(lists.alloc(layout(4 << 20, 8), &mut arena), five);
            assert_eq!(
                lists.alloc(layout(MEDIUM_MAX - 100, 8), &mut arena),
                five.add(4 << 20)
            );
            assert_eq!(arena.used(), used);
        }
    }

    #[test]
    fn with_new_memory_used_up_a_request_splits_a_larger_block() {
        let mut arena = Arena::new(64 << 10);
        let mut lists = FreeLists::new();
        unsafe {
            let big = lists.alloc(layout(16 << 10, 8), &mut arena);
            while !lists.alloc(layout(4096, 8), &mut arena).is_null() {}
            lists.dealloc(big, layout(16 << 10, 8));
            // The heap is full: 100 bytes (a 104-byte block) come from the 16 KiB block, whose
            // rest goes back on the lists.
            assert_eq!(lists.alloc(layout(100, 8), &mut arena), big);
            assert_eq!(lists.alloc(layout(12 << 10, 8), &mut arena), big.add(104));
        }
    }

    #[test]
    fn realloc_grows_in_place_keeps_its_block_and_gives_back_the_tail() {
        let mut arena = Arena::new(1 << 20);
        let mut lists = FreeLists::new();
        unsafe {
            // The last block handed out grows where it is.
            let a = lists.alloc(layout(64, 8), &mut arena);
            assert_eq!(lists.realloc(a, layout(64, 8), 4096, &mut arena), a);
            assert_eq!(arena.used(), 4096);
            // One that is not the last moves, and its old block is free again.
            let b = lists.alloc(layout(64, 8), &mut arena);
            let a2 = lists.realloc(a, layout(4096, 8), 8192, &mut arena);
            assert_ne!(a2, a);
            assert_eq!(lists.alloc(layout(4096, 8), &mut arena), a);
            // A size that takes the same block keeps it.
            assert_eq!(lists.realloc(b, layout(64, 8), 60, &mut arena), b);
            // Shrinking gives back the tail: 8192 -> 3000 keeps 3072 bytes.
            assert_eq!(lists.realloc(a2, layout(8192, 8), 3000, &mut arena), a2);
            assert_eq!(lists.alloc(layout(5000, 8), &mut arena), a2.add(3072));
        }
    }

    #[test]
    fn an_aligned_request_takes_a_listed_block_only_when_it_is_aligned() {
        let mut arena = Arena::new(1 << 20);
        let mut lists = FreeLists::new();
        unsafe {
            let _skew = lists.alloc(layout(8, 8), &mut arena);
            let a = lists.alloc(layout(256, 8), &mut arena);
            assert_ne!(a as usize % 64, 0);
            lists.dealloc(a, layout(256, 8));
            let b = lists.alloc(layout(256, 64), &mut arena);
            assert_eq!(b as usize % 64, 0);
            assert_ne!(a, b);
            // The unaligned block is still there for a request that does not mind.
            assert_eq!(lists.alloc(layout(256, 8), &mut arena), a);
            lists.dealloc(b, layout(256, 64));
            assert_eq!(lists.alloc(layout(256, 64), &mut arena), b);
        }
    }
}
