use crate::chips::{
    chips::riscv_memory::read_write::columns::{MemoryReadLiteCols, MemoryReadWriteLiteCols},
    gadgets::{code_range::CodeRangeCols, u16_to_u8::U16ToU8Gadget},
};
use pico_derive::AlignedBorrow;
use std::mem::size_of;

pub const NUM_MEMORY_COPY_COLS: usize = size_of::<MemoryCopyCols<u8>>();

/// The bytes in a dword.
pub const DWORD_BYTES: usize = 8;

/// One row of a MEMCPY / MEMSET call: the control row, which takes the call, or one of its data
/// rows, which writes one destination dword. See the module docs.
#[derive(AlignedBorrow, Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct MemoryCopyCols<T> {
    // ---- The row's kind ----
    /// The call's control row: it takes the syscall message and reads `a2`.
    pub is_ctrl: T,
    /// A data row: it writes one destination dword.
    pub is_data: T,
    /// The call's first data row, right after its control row.
    pub is_first: T,
    /// The call's last data row.
    pub is_last: T,

    // ---- The call: the same on each of its rows ----
    /// The chunk and the ECALL's clk, from the syscall message.
    pub chunk: T,
    pub clk: T,
    /// MEMCPY; MEMSET when 0.
    pub is_copy: T,
    /// `(src - dst) mod 8`, one-hot: a destination byte `j` takes byte `j + k` of the sixteen in
    /// the previous row's source dword and this row's. All zero on a MEMSET call.
    pub shift: [T; DWORD_BYTES],
    /// The byte MEMSET writes; meaningless on a MEMCPY call.
    pub fill: T,

    // ---- The control row ----
    /// `is_ctrl * is_copy`, the multiplicity of the source's bound checks.
    pub ctrl_copy: T,
    /// `a0` as two u16 limbs and `a1` as three, from the syscall message. MEMCPY's `a1` is its
    /// source, below `2^32`; MEMSET writes the low byte of its `a1`, whatever the rest.
    pub dst: [T; 2],
    pub arg2: [T; 3],
    /// MEMSET: the high byte of `a1`'s low limb, the limb being `fill + 256 fill_hi`.
    pub fill_hi: T,
    /// `1 / dst[1]` and `1 / arg2[1]` (MEMCPY): both addresses lie at or above `2^16`.
    pub dst_inv: T,
    pub src_inv: T,
    /// The borrow out of the low limb of `src_addr` on the control row: the source less the
    /// destination's offset and the shift.
    pub src_borrow: T,
    /// The written range `[dst, dst + len)` misses the program's code.
    pub code_range: CodeRangeCols<T>,

    // ---- Both ----
    /// The control row's read of `a2` (register 12); a data row's write of its destination dword.
    pub access: MemoryReadWriteLiteCols<T>,
    /// The access's dword address: `[12, 0]` on the control row.
    pub addr: [T; 2],
    /// `addr + 8` carries into limb 1, pinned by `addr_carry_inv` on a data row.
    pub addr_carry: T,
    pub addr_carry_inv: T,
    /// Whether the row reads `src_addr`, the source dword this row stands for.
    pub reads: T,
    pub src: MemoryReadLiteCols<T>,
    pub src_addr: [T; 2],
    pub src_carry: T,
    pub src_carry_inv: T,
    /// The low byte of each limb of the source dword read here; the high bytes are affine in these
    /// and the limbs.
    pub src_bytes: U16ToU8Gadget<T>,
    /// The previous row's source dword and the low bytes of its limbs, copied down: the low half
    /// of a data row's sixteen-byte window. A copy rather than a look at the previous row keeps
    /// the write's selection at degree 3, where a transition constraint would add one.
    pub lo: [T; 4],
    pub lo_bytes: U16ToU8Gadget<T>,

    /// The first byte of the dword the row writes, one-hot: the destination's offset on the
    /// control row and the first data row, 0 on the other data rows.
    pub start: [T; DWORD_BYTES],

    // ---- A data row ----
    /// The call's bytes this row and the later ones write.
    pub remaining: T,
    /// The last byte of the dword the row writes, one-hot: the last byte's offset on the last data
    /// row, 7 on the others, and all zero on the control row, which writes nothing.
    pub end: [T; DWORD_BYTES],
    /// Byte `j` is written: `start <= j <= end`.
    pub mask: [T; DWORD_BYTES],
    /// The low byte of each limb of the destination dword before the write.
    pub old_bytes: U16ToU8Gadget<T>,
}
