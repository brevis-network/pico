cfg_if::cfg_if! {
    if #[cfg(target_os = "zkvm")] {
        use core::arch::asm;
        use crate::zkvm;
        use sha2::digest::Update;
    }
}

/// Write `nbytes` of data to the prover to a given file descriptor `fd` from `write_buf`.
#[allow(unused_variables)]
#[no_mangle]
pub extern "C" fn syscall_write(fd: u32, write_buf: *const u8, nbytes: usize) {
    cfg_if::cfg_if! {
        if #[cfg(target_os = "zkvm")] {
            const FD_PUBLIC_VALUES: u32 = 3;
            const FD_COPROCESSOR_OUTPUTS: u32 = 9;
            unsafe {
                asm!(
                    "ecall",
                    in("t0") crate::riscv_ecalls::WRITE,
                    in("a0") fd,
                    in("a1") write_buf,
                    in("a2") nbytes,
                );
            }

            // For writes to the public values fd, we update a global program hasher with the bytes
            // being written. At the end of the program, we call the COMMIT ecall with the finalized
            // version of this hash.
            if fd == FD_PUBLIC_VALUES {
                let pi_slice: &[u8] = unsafe { core::slice::from_raw_parts(write_buf, nbytes) };
                #[allow(static_mut_refs)]
                unsafe { zkvm::PUBLIC_VALUES_HASHER.as_mut().unwrap().update(pi_slice) };
            }

            #[cfg(feature = "coprocessor")]
            if fd == FD_COPROCESSOR_OUTPUTS  { // outputs to coprocessor
                let output_slice: &[u8] = unsafe { core::slice::from_raw_parts(write_buf, nbytes) };
                #[allow(static_mut_refs)]
                unsafe { zkvm::COPROCESSOR_OUTPUT_VALUES_HASHER.as_mut().unwrap().update(output_slice) };
            }
        } else {
            unreachable!()
        }
    }
}

/// Returns the length of the next element in the hint stream.
#[allow(unused_variables)]
#[no_mangle]
pub extern "C" fn syscall_hint_len() -> usize {
    #[cfg(target_os = "zkvm")]
    unsafe {
        let len;
        asm!(
            "ecall",
            in("t0") crate::riscv_ecalls::HINT_LEN,
            lateout("t0") len,
        );
        len
    }

    #[cfg(not(target_os = "zkvm"))]
    unreachable!()
}

/// Reads the next element in the hint stream, `len` bytes, into `ptr`, which may be any memory.
///
/// `HINT_READ` writes a hint as the initial value of the memory it lands in, and fails the run if
/// that memory was written before, as a block the heap allocator hands out again was. So the hint
/// lands in new memory of its own, from `sys_alloc_aligned`, which is copied to `ptr` and then
/// freed. A `read_vec` of an older `pico-patch-libs` reads through this, into a block of the global
/// allocator: the hints of a patched crate that pins the library from before
/// [`syscall_hint_read_new`] do. That function lands a hint where it is told, without the copy.
#[allow(unused_variables)]
#[no_mangle]
pub extern "C" fn syscall_hint_read(ptr: *mut u8, len: usize) {
    #[cfg(target_os = "zkvm")]
    unsafe {
        use core::alloc::{GlobalAlloc, Layout};
        if len == 0 {
            // Nothing lands, so no landing block. The emulator still checks that `ptr` is a
            // multiple of 8, as it did before: an empty `Vec<u8>`'s dangling pointer is not.
            return syscall_hint_read_new(ptr, 0);
        }
        let landing = super::memory::sys_alloc_aligned(len, 8);
        syscall_hint_read_new(landing, len);
        core::ptr::copy_nonoverlapping(landing, ptr, len);
        // `sys_alloc_aligned` sized the block as the allocator sizes this request, so the
        // allocator takes it back as one of its own.
        crate::heap::SimpleAlloc.dealloc(landing, Layout::from_size_align_unchecked(len, 8));
    }

    #[cfg(not(target_os = "zkvm"))]
    unreachable!()
}

/// Reads the next element in the hint stream, `len` bytes, into `ptr`, which must be new memory
/// that nothing has written, at a multiple of 8, as `sys_alloc_aligned` hands it out: `HINT_READ`
/// fails the run otherwise. `read_vec` and `read_input` read so; [`syscall_hint_read`] takes any
/// destination, for a copy.
#[allow(unused_variables)]
#[no_mangle]
pub extern "C" fn syscall_hint_read_new(ptr: *mut u8, len: usize) {
    #[cfg(target_os = "zkvm")]
    unsafe {
        asm!(
            "ecall",
            in("t0") crate::riscv_ecalls::HINT_READ,
            in("a0") ptr,
            in("a1") len,
        );
    }

    #[cfg(not(target_os = "zkvm"))]
    unreachable!()
}
