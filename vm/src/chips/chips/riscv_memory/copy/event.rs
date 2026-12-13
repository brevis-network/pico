//! What one MEMCPY or MEMSET ecall did, and the dwords it touches.

use crate::chips::chips::riscv_memory::event::{MemoryReadRecord, MemoryWriteRecord};
use serde::{Deserialize, Serialize};

/// The most bytes one call moves. The SDK splits a longer `memcpy` / `memset` into calls of at
/// most this many, so a call adds at most [`MAX_ROWS_PER_CALL`] rows and the chunk split can cut
/// between two of them; the chip bounds the length the same way.
pub const MEMORY_COPY_MAX_BYTES: u64 = 2048;

/// `log2(MEMORY_COPY_MAX_BYTES)`: the chip range-checks `len - 1` to this many bits.
pub const MEMORY_COPY_LEN_BITS: u32 = 11;

const _: () = assert!(MEMORY_COPY_MAX_BYTES == 1 << MEMORY_COPY_LEN_BITS);

/// The most rows one call takes: its control row and one row per destination dword, at most
/// `MEMORY_COPY_MAX_BYTES / 8 + 1` of those.
pub const MAX_ROWS_PER_CALL: usize = (MEMORY_COPY_MAX_BYTES / 8) as usize + 2;

/// Where a call's bytes lie, in dwords. Row 0 is the call's control row, rows `1..=dst_dwords` its
/// data rows: data row `i + 1` writes the destination dword `dst_dword + 8 i`, and every row `r`
/// may read the source dword `src_dword + 8 r`.
///
/// Destination byte `dst + t` takes source byte `src + t`. Measured from the destination's dword,
/// that is byte `j` of destination dword `i` taking byte `shift + j` of the sixteen in source
/// dwords `i` and `i + 1`: `src_dword` is the source address less the destination's offset in its
/// dword, rounded down to a dword, and `shift` what the rounding took off. A source dword is read
/// only when it holds a source byte, which leaves out row 0's when the source's offset is below
/// the destination's, and the last row's unless the last bytes run into it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyGeometry {
    /// The destination's first dword.
    pub dst_dword: u64,
    /// The destination dwords the call writes, one data row each.
    pub dst_dwords: u64,
    /// The source dword row 0 stands for, read or not.
    pub src_dword: u64,
    /// `(src - dst) mod 8`: which byte of the sixteen a destination byte takes.
    pub shift: u64,
    /// Whether row 0 reads `src_dword`: the source starts in it.
    pub reads_first: bool,
    /// Whether the last row reads its source dword: the last source byte lies in it.
    pub reads_last: bool,
}

impl CopyGeometry {
    /// The geometry of `len >= 1` bytes from `src` to `dst`, both 32-bit addresses.
    #[must_use]
    pub fn new(dst: u64, src: u64, len: u64) -> Self {
        debug_assert!(len >= 1);
        let dst_offset = dst & 7;
        let dst_dword = dst - dst_offset;
        let dst_dwords = ((dst + len + 7) >> 3) - (dst >> 3);
        let aligned = src.wrapping_sub(dst_offset);
        let shift = aligned & 7;
        let src_dword = aligned.wrapping_sub(shift);
        let first_needed = src & !7;
        let last_needed = (src + len - 1) & !7;
        let last = src_dword.wrapping_add(8 * dst_dwords);
        Self {
            dst_dword,
            dst_dwords,
            src_dword,
            shift,
            reads_first: src_dword == first_needed,
            reads_last: last == last_needed,
        }
    }

    /// Whether row `r` (`0..=dst_dwords`) reads its source dword: every row between the first and
    /// the last does.
    #[must_use]
    pub fn reads(&self, r: u64) -> bool {
        if r == 0 {
            self.reads_first
        } else if r == self.dst_dwords {
            self.reads_last
        } else {
            true
        }
    }

    /// The mask of the bytes of data row `i + 1`'s dword that lie in `[dst, dst + len)`: bit `j`
    /// for byte `j`.
    #[must_use]
    pub fn mask(dst: u64, len: u64, dword: u64) -> u8 {
        let lo = dst.max(dword) - dword;
        let hi = (dst + len).min(dword + 8) - dword;
        (((1u16 << hi) - (1u16 << lo)) & 0xff) as u8
    }
}

/// One MEMCPY or MEMSET ecall, proven on the `MemoryCopy` chip in the chunk that runs it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryCopyEvent {
    /// The chunk and the ECALL's clk.
    pub chunk: u32,
    pub clk: u32,
    /// MEMCPY; MEMSET when false.
    pub is_copy: bool,
    /// `a0`: the destination.
    pub dst: u64,
    /// `a1`: the source (MEMCPY) or the fill, whose low byte is written (MEMSET).
    pub arg2: u64,
    /// `a2`, the byte count, read at `clk` on the control row.
    pub len_record: MemoryReadRecord,
    /// Per row `0..=dst_dwords`, the source dword it reads at `clk`, if any. Empty for MEMSET.
    pub reads: Vec<Option<MemoryReadRecord>>,
    /// The destination dwords, written at `clk + 1` in address order.
    pub writes: Vec<MemoryWriteRecord>,
}

impl MemoryCopyEvent {
    /// The byte count.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len_record.value
    }

    /// Whether the call moves no bytes; never true of a call the emulator ran.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The rows the call takes on the chip.
    #[must_use]
    pub fn rows(&self) -> usize {
        self.writes.len() + 1
    }

    /// The call's geometry; for MEMSET the source half is meaningless.
    #[must_use]
    pub fn geometry(&self) -> CopyGeometry {
        CopyGeometry::new(self.dst, self.arg2, self.len())
    }
}

/// One call as the device kernel takes it (`memory_copy.cuh`'s `MemoryCopyCall`): the call, and
/// the trace row its control row lands on.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct FfiMemoryCopyCall {
    pub dst: u64,
    pub arg2: u64,
    pub len_record: MemoryReadRecord,
    pub chunk: u32,
    pub clk: u32,
    pub row_start: u32,
    pub is_copy: u32,
}

/// One row's memory records as the device kernel takes them (`MemoryCopyRow`): the source dword
/// it reads, when it reads one, and a data row's destination write (default on a control row).
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct FfiMemoryCopyRow {
    pub read: MemoryReadRecord,
    pub write: MemoryWriteRecord,
    pub has_read: u32,
    pub _pad: u32,
}

const _: () = assert!(std::mem::size_of::<FfiMemoryCopyCall>() == 56);
const _: () = assert!(std::mem::size_of::<FfiMemoryCopyRow>() == 64);

impl FfiMemoryCopyCall {
    /// `events` as the kernel takes them: a call each, and a row each in trace order, so row `k`
    /// of the trace is `rows[k]`.
    pub fn stage(
        events: &[MemoryCopyEvent],
        calls: &mut Vec<FfiMemoryCopyCall>,
        rows: &mut Vec<FfiMemoryCopyRow>,
    ) {
        let total: usize = events.iter().map(MemoryCopyEvent::rows).sum();
        calls.reserve(events.len());
        rows.reserve(total);
        for event in events {
            calls.push(FfiMemoryCopyCall {
                dst: event.dst,
                arg2: event.arg2,
                len_record: event.len_record,
                chunk: event.chunk,
                clk: event.clk,
                row_start: u32::try_from(rows.len()).expect("MemoryCopy rows past u32"),
                is_copy: u32::from(event.is_copy),
            });
            for r in 0..event.rows() {
                let read = if event.is_copy { event.reads[r] } else { None };
                rows.push(FfiMemoryCopyRow {
                    read: read.unwrap_or_default(),
                    write: if r == 0 {
                        MemoryWriteRecord::default()
                    } else {
                        event.writes[r - 1]
                    },
                    has_read: u32::from(read.is_some()),
                    _pad: 0,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CopyGeometry;

    /// The geometry's read flags and masks against a byte-by-byte account: every source byte's
    /// dword is read, and no other; every destination byte is in its dword's mask.
    #[test]
    fn the_geometry_reads_and_writes_exactly_the_bytes_moved() {
        let base_d = 0x2_0000u64;
        let base_s = 0x3_0000u64;
        for dst_off in 0..16 {
            for src_off in 0..16 {
                for len in 1..40 {
                    let (dst, src) = (base_d + dst_off, base_s + src_off);
                    let g = CopyGeometry::new(dst, src, len);
                    let mut read = std::collections::BTreeSet::new();
                    for r in 0..=g.dst_dwords {
                        if g.reads(r) {
                            read.insert(g.src_dword + 8 * r);
                        }
                    }
                    let needed: std::collections::BTreeSet<u64> =
                        (src..src + len).map(|a| a & !7).collect();
                    assert_eq!(read, needed, "dst {dst:#x} src {src:#x} len {len}");
                    let mut written = 0u64;
                    for i in 0..g.dst_dwords {
                        let dword = g.dst_dword + 8 * i;
                        let mask = CopyGeometry::mask(dst, len, dword);
                        for j in 0..8 {
                            let inside = (dst..dst + len).contains(&(dword + j));
                            assert_eq!(mask >> j & 1 == 1, inside);
                            if inside {
                                // The byte comes from the source dword the window names.
                                let k = g.shift + j;
                                let from = g.src_dword + 8 * (i + k / 8) + k % 8;
                                assert_eq!(from, src + (dword + j - dst));
                                written += 1;
                            }
                        }
                    }
                    assert_eq!(written, len);
                }
            }
        }
    }
}
