#![allow(unused_unsafe)]
use crate::{sys_alloc_aligned, syscall_hint_len, syscall_hint_read_new, syscall_write};
use serde::{de::DeserializeOwned, Serialize};
use std::io::{Result, Write};

/// The file descriptor for public values.
pub const FD_PUBLIC_VALUES: u32 = 3;

/// The file descriptor for hints.
pub const FD_HINT: u32 = 4;

/// The file descriptor for the `ecreover` hook.
pub const FD_ECRECOVER_HOOK: u32 = 5;

/// The file descriptor through which to access `hook_ecrecover_2`.
pub const FD_ECRECOVER_HOOK_2: u32 = 7;

/// The file descriptor through which to access `ed_decompress`.
pub const FD_EDDECOMPRESS: u32 = 8;

/// The file descriptor for brevis coprocessor outputs.
pub const FD_COPROCESSOR_OUTPUTS: u32 = 9;

/// The file descriptor through which to access `hook_fp_sqrt`.
pub const FD_FP_SQRT: u32 = 10;

/// The file descriptor through which to access `hook_fp_inverse`.
pub const FD_FP_INV: u32 = 11;

/// The file descriptor through which to access `hook_bls12_381_sqrt`.
pub const FD_BLS12_381_SQRT: u32 = 12;

/// The file descriptor through which to access `hook_bls12_381_inverse`.
pub const FD_BLS12_381_INVERSE: u32 = 13;

/// The file descriptor through which to access `hook_fp2_inverse`.
pub const FD_FP2_INV: u32 = 14;

/// The file descriptor through which to access `hook_fp2_sqrt`.
pub const FD_FP2_SQRT: u32 = 15;

/// The file descriptor through which to access `hook_secp256k1_glv`.
pub const FD_SECP256K1_GLV: u32 = 16;

/// The file descriptor through which to access `hook_bn254_final_exp`.
pub const FD_BN254_FINAL_EXP: u32 = 17;

/// The file descriptor through which to access `hook_bls12_381_final_exp`.
pub const FD_BLS12_381_FINAL_EXP: u32 = 18;

/// The file descriptor through which to access `hook_bn254_g2_slopes`.
pub const FD_BN254_G2_SLOPES: u32 = 19;

/// A writer that writes to a file descriptor inside the zkVM.
pub struct SyscallWriter {
    pub fd: u32,
}

impl Write for SyscallWriter {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let nbytes = buf.len();
        let write_buf = buf.as_ptr();
        unsafe {
            syscall_write(self.fd, write_buf, nbytes);
        }
        Ok(nbytes)
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

#[repr(C)]
pub struct ReadVecResult {
    pub ptr: *mut u8,
    pub len: usize,
    pub capacity: usize,
}

/// The bytes a hint of `len` bytes lands in: `len` rounded up to whole dwords, or `None` when that
/// does not fit. The length comes from the host, so it is not rounded with wrapping arithmetic.
fn hint_capacity(len: usize) -> Option<usize> {
    len.checked_next_multiple_of(8)
}

/// Read a buffer from the input stream.
///
/// The buffer is read into uninitialized memory.
fn read_vec_raw() -> ReadVecResult {
    // Get the length of the input buffer.
    let len = unsafe { syscall_hint_len() };

    // If the length is u32::MAX, then the input stream is exhausted.
    if len == usize::MAX {
        return ReadVecResult {
            ptr: std::ptr::null_mut(),
            len: 0,
            capacity: 0,
        };
    }

    // Whole dwords, since a hint lands a dword at a time.
    let capacity = hint_capacity(len).expect("the hint is too long");

    let ptr = if capacity == 0 {
        // An empty hint lands nowhere, so it takes no memory: its pointer dangles, aligned, as an
        // empty vector's does.
        std::ptr::NonNull::<u64>::dangling().as_ptr().cast::<u8>()
    } else {
        // An 8-byte-aligned buffer of new memory: `HINT_READ` writes only into memory nothing has
        // written, which a block the allocator hands out again was. `sys_alloc_aligned` sizes it
        // as the SDK's allocator sizes a request of `capacity` bytes, so that the allocator takes
        // it back when the vector is dropped.
        unsafe { sys_alloc_aligned(capacity, 8) }
    };

    // Read the vec into the new memory, where the hint lands without a copy.
    unsafe {
        syscall_hint_read_new(ptr, len);
    }

    // Return the result.
    ReadVecResult { ptr, len, capacity }
}

/// Read a buffer from the input stream.
///
/// ### Examples
/// ```ignore
/// let data: Vec<u8> = pico_sdk::io::read_vec();
/// ```
pub fn read_vec() -> Vec<u8> {
    let ReadVecResult { ptr, len, capacity } = unsafe { read_vec_raw() };

    if ptr.is_null() {
        panic!(
            "Tried to read from the input stream, but it was empty @ {} \n
            Was the correct data written into Stdin?",
            std::panic::Location::caller(),
        )
    }

    unsafe { Vec::from_raw_parts(ptr, len, capacity) }
}

/// Read a deserializable object from the input stream.
///
/// ### Examples
/// ```ignore
/// use serde::{Deserialize, Serialize};
///
/// #[derive(Serialize, Deserialize)]
/// struct MyStruct {
///     a: u32,
///     b: u32,
/// }
///
/// let data: MyStruct = pico_sdk::io::read();
/// ```
pub fn read<T: DeserializeOwned>() -> T {
    let vec = read_vec();
    bincode::deserialize(&vec).expect("deserialization failed")
}

/// Commit a serializable object to the public values stream.
///
/// ### Examples
/// ```ignore
/// use serde::{Deserialize, Serialize};
///
/// #[derive(Serialize, Deserialize)]
/// struct MyStruct {
///     a: u32,
///     b: u32,
/// }
///
/// let data = MyStruct {
///     a: 1,
///     b: 2,
/// };
/// pico_sdk::io::commit(&data);
/// ```
pub fn commit<T: Serialize>(value: &T) {
    let writer = SyscallWriter {
        fd: FD_PUBLIC_VALUES,
    };
    bincode::serialize_into(writer, value).expect("serialization failed");
}

/// Commit bytes to the public values stream.
///
/// ### Examples
/// ```ignore
/// let data = vec![1, 2, 3, 4];
/// pico_sdk::io::commit_slice(&data);
/// ```
pub fn commit_slice(buf: &[u8]) {
    let mut my_writer = SyscallWriter {
        fd: FD_PUBLIC_VALUES,
    };
    my_writer.write_all(buf).unwrap();
}

/// Hint a serializable object to the hint stream.
///
/// ### Examples
/// ```ignore
/// use serde::{Deserialize, Serialize};
///
/// #[derive(Serialize, Deserialize)]
/// struct MyStruct {
///     a: u32,
///     b: u32,
/// }
///
/// let data = MyStruct {
///     a: 1,
///     b: 2,
/// };
/// pico_sdk::io::hint(&data);
/// ```
pub fn hint<T: Serialize>(value: &T) {
    let writer = SyscallWriter { fd: FD_HINT };
    bincode::serialize_into(writer, value).expect("serialization failed");
}

/// Hint bytes to the hint stream.
///
/// ### Examples
/// ```ignore
/// let data = vec![1, 2, 3, 4];
/// pico_sdk::io::hint_slice(&data);
/// ```
pub fn hint_slice(buf: &[u8]) {
    let mut my_reader = SyscallWriter { fd: FD_HINT };
    my_reader.write_all(buf).unwrap();
}

/// Write the data `buf` to the file descriptor `fd`.
///
/// ### Examples
/// ```ignore
/// let data = vec![1, 2, 3, 4];
/// pico_sdk::io::write(3, &data);
/// ```
pub fn write(fd: u32, buf: &[u8]) {
    SyscallWriter { fd }.write_all(buf).unwrap();
}

#[cfg(test)]
mod tests {
    use super::hint_capacity;

    #[test]
    fn a_hint_lands_in_whole_dwords() {
        assert_eq!(hint_capacity(0), Some(0));
        assert_eq!(hint_capacity(1), Some(8));
        assert_eq!(hint_capacity(8), Some(8));
        assert_eq!(hint_capacity(9), Some(16));
        assert_eq!(hint_capacity(usize::MAX - 7), Some(usize::MAX - 7));
    }

    /// A length within seven of `usize::MAX` has no multiple of eight above it.
    #[test]
    fn a_length_that_cannot_be_rounded_up_is_refused() {
        for len in usize::MAX - 6..usize::MAX {
            assert_eq!(hint_capacity(len), None);
        }
    }
}
