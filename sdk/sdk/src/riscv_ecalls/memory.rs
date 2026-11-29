// Copyright 2023 RISC Zero, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// The heap `pico.ld` reserves, between the program image and the stack guard: `_heap_start` to
// `_heap_end`. One bump pointer hands it out, as new memory to the Rust allocator (`crate::heap`),
// to `sys_alloc_aligned` and to a C library's `malloc` (through `sbrk`, in `c_runtime`), so no two
// of them get the same bytes. It only moves up: what lies above it has never been written, as the
// destination of a `HINT_READ` must not have been.
extern "C" {
    static _heap_start: u8;
    static _heap_end: u8;
}

/// The next free heap address, or 0 before the first allocation. The guest has one thread.
static mut HEAP_POS: usize = 0;

fn heap_pos() -> usize {
    // SAFETY: one thread; `HEAP_POS` is only read and written here and in `set_heap_pos`.
    match unsafe { core::ptr::addr_of!(HEAP_POS).read() } {
        0 => unsafe { (&_heap_start) as *const u8 as usize },
        pos => pos,
    }
}

fn set_heap_pos(pos: usize) {
    unsafe { core::ptr::addr_of_mut!(HEAP_POS).write(pos) }
}

fn heap_end() -> usize {
    unsafe { (&_heap_end) as *const u8 as usize }
}

/// `len` bytes of new memory at a multiple of `align`, a power of two, or `None` if the heap has
/// not as many left.
pub(crate) fn take_new_memory(len: usize, align: usize) -> Option<*mut u8> {
    let start = heap_pos().checked_next_multiple_of(align)?;
    let end = start.checked_add(len).filter(|&end| end <= heap_end())?;
    set_heap_pos(end);
    Some(start as *mut u8)
}

/// Moves the bump pointer up by `extra` bytes if it stands at `end` and the heap has room: the
/// block it handed out last, which ends there, grows in place.
pub(crate) fn extend_new_memory(end: usize, extra: usize) -> bool {
    match end.checked_add(extra) {
        Some(new_end) if heap_pos() == end && new_end <= heap_end() => {
            set_heap_pos(new_end);
            true
        }
        _ => false,
    }
}

/// Ends the run as out of memory. Not a panic: the panic machinery may allocate.
pub(crate) fn out_of_memory() -> ! {
    const MSG: &str = "Memory limit exceeded: the heap is full\n";
    super::sys_write(2, MSG.as_ptr(), MSG.len());
    super::halt_with_reason(super::exit_code::ABORT, super::halt_reason::OUT_OF_MEMORY)
}

/// `bytes` bytes of new memory at a multiple of `align`, a power of two: memory nothing has
/// written, as the destination of a `HINT_READ` must be. It is what `read_vec` and `read_input`
/// read their input into, and std's allocator on the zkVM target, for a guest that registers none
/// of its own.
///
/// The block is at least 8-aligned and as large as [`SimpleAlloc`](crate::heap::SimpleAlloc)
/// makes one for a request of `bytes`, so that a guest on that allocator can free it as one of its
/// own, as `read_vec`'s vector is. Ends the run as out of memory if the heap has not as much left.
#[allow(clippy::missing_safety_doc)]
#[no_mangle]
pub unsafe extern "C" fn sys_alloc_aligned(bytes: usize, align: usize) -> *mut u8 {
    match crate::heap::block_size(bytes)
        .and_then(|len| take_new_memory(len, align.max(crate::heap::GRANULE)))
    {
        Some(block) => block,
        None => out_of_memory(),
    }
}

/// `sbrk(increment)` over the same bump pointer: the old break, or `None` if the heap cannot grow
/// by `increment`. A negative increment is refused: what lies below the break may be the Rust
/// allocator's, whose free blocks stay on its own lists, and what lies above it must stay
/// unwritten until it is handed out.
#[cfg(target_os = "zkvm")]
pub(crate) fn sbrk(increment: isize) -> Option<*mut u8> {
    let pos = heap_pos();
    let increment = usize::try_from(increment).ok()?;
    let end = pos
        .checked_add(increment)
        .filter(|&end| end <= heap_end())?;
    set_heap_pos(end);
    Some(pos as *mut u8)
}
