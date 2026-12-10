#![allow(clippy::assign_op_pattern)]

use super::{
    columns::{MemoryCopyCols, DWORD_BYTES, NUM_MEMORY_COPY_COLS},
    event::MEMORY_COPY_LEN_BITS,
    MemoryCopyChip,
};
use crate::{
    chips::{
        chips::riscv_memory::event::MemoryAccessPosition,
        gadgets::{code_range::CodeRangeCols, u16_to_u8::U16ToU8Gadget},
    },
    compiler::riscv::{opcode::ByteOpcode, register::Register},
    emulator::riscv::syscalls::SyscallCode,
    machine::builder::{ChipBuilder, ChipLookupBuilder, RiscVMemoryBuilder},
};
use core::borrow::Borrow;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};

impl<F: Field> BaseAir<F> for MemoryCopyChip<F> {
    fn width(&self) -> usize {
        NUM_MEMORY_COPY_COLS
    }
}

impl<F: Field, CB: ChipBuilder<F>> Air<CB> for MemoryCopyChip<F>
where
    CB::Var: Sized,
{
    fn eval(&self, builder: &mut CB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &MemoryCopyCols<CB::Var> = (*local).borrow();
        let next = main.next_slice();
        let next: &MemoryCopyCols<CB::Var> = (*next).borrow();

        let one = || CB::Expr::ONE;
        let e = |v: CB::Var| -> CB::Expr { v.into() };
        let is_ctrl = e(local.is_ctrl);
        let is_data = e(local.is_data);
        let is_real = is_ctrl.clone() + is_data.clone();

        // ---- The row's kind, and the order of a call's rows ----
        //
        // A call is a control row, then its data rows, the first flagged `is_first` and the last
        // `is_last` (one row may be both). Padding rows are neither kind, so a control row is
        // never followed by padding and a data row never ends the trace unless it is a last one.
        for flag in [
            local.is_ctrl,
            local.is_data,
            local.is_first,
            local.is_last,
            local.is_copy,
            local.reads,
            local.addr_carry,
            local.src_carry,
            local.src_borrow,
        ] {
            builder.assert_bool(flag);
        }
        builder.assert_zero(is_ctrl.clone() * is_data.clone());
        builder.assert_zero(e(local.is_first) * (one() - is_data.clone()));
        builder.assert_zero(e(local.is_last) * (one() - is_data.clone()));
        builder.when_first_row().assert_zero(local.is_data);
        builder.when_last_row().assert_zero(local.is_ctrl);
        builder
            .when_last_row()
            .assert_zero(is_data.clone() - local.is_last);
        {
            let mut t = builder.when_transition();
            // A control row is followed by its first data row, and only it precedes one.
            t.assert_zero(is_ctrl.clone() * (one() - next.is_first));
            t.assert_zero(e(next.is_first) * (one() - is_ctrl.clone()));
            // A data row other than the last is followed by a data row other than a first, and
            // only such a row precedes one.
            t.assert_zero(
                (is_data.clone() - local.is_last) * (one() - next.is_data + next.is_first),
            );
            t.assert_zero(
                (e(next.is_data) - next.is_first) * (one() - is_data.clone() + local.is_last),
            );
            // The call's own columns carry down its rows.
            for (a, b) in [
                (next.chunk, local.chunk),
                (next.clk, local.clk),
                (next.is_copy, local.is_copy),
                (next.fill, local.fill),
            ]
            .into_iter()
            .chain(next.shift.into_iter().zip(local.shift))
            {
                t.assert_zero(e(next.is_data) * (e(a) - b));
            }
        }

        // ---- The call: MEMCPY or MEMSET ----
        //
        // `is_copy` is zero on padding, and `shift` is one-hot on a MEMCPY call and all zero on a
        // MEMSET one.
        builder.assert_zero(e(local.is_copy) * (one() - is_real.clone()));
        builder.assert_eq(local.ctrl_copy, is_ctrl.clone() * local.is_copy);
        let mut shift_sum = CB::Expr::ZERO;
        let mut shift_value = CB::Expr::ZERO;
        for (k, s) in local.shift.iter().enumerate() {
            builder.assert_bool(*s);
            shift_sum = shift_sum + *s;
            shift_value = shift_value + e(*s) * CB::F::from_u8(k as u8);
        }
        builder.assert_eq(shift_sum.clone(), local.is_copy);

        // ---- The control row: the syscall message, `a2`, and the bounds ----
        //
        // The Ecall chip sends `[chunk, clk, id + 256 a0[0], a0[1], a0[2], a1[0], a1[1], a1[2]]`
        // for every ecall whose code says it has a table. This chip takes the message of a MEMCPY
        // (id 0x36) or MEMSET (0x37), which no other chip takes: `SyscallRiscv` passes a message
        // on to a precompile chunk, where no chip answers these ids. The destination's third limb
        // is zero here, and so is MEMCPY's source's: both addresses lie below `2^32`.
        let memcpy = SyscallCode::MEMCPY.syscall_id();
        let memset = SyscallCode::MEMSET.syscall_id();
        assert_eq!(memset, memcpy + 1);
        let syscall_id = CB::Expr::from_u32(memset) - local.is_copy;
        builder.looked_syscall(
            local.chunk,
            local.clk,
            syscall_id,
            [e(local.dst[0]), e(local.dst[1]), CB::Expr::ZERO],
            [e(local.arg2[0]), e(local.arg2[1]), e(local.arg2[2])],
            local.is_ctrl,
        );
        builder.assert_zero(e(local.ctrl_copy) * local.arg2[2]);
        // Both addresses lie at or above `2^16` (`addr[1] * inv = 1`), and a call's dwords stay
        // below `2^32`: from `dst` its destination runs at most `MEMORY_COPY_MAX_BYTES + 7` bytes
        // on, so limb 1 grows by at most one, and so does the source's from `src - 15`.
        builder.assert_zero(is_ctrl.clone() * (e(local.dst[1]) * local.dst_inv - one()));
        builder.assert_zero(e(local.ctrl_copy) * (e(local.arg2[1]) * local.src_inv - one()));
        builder.looking_rangecheck(
            ByteOpcode::U16Range,
            e(local.dst[1]) + one(),
            CB::Expr::ZERO,
            CB::Expr::ZERO,
            CB::Expr::ZERO,
            is_ctrl.clone(),
        );
        builder.looking_rangecheck(
            ByteOpcode::U16Range,
            e(local.arg2[1]) + one(),
            CB::Expr::ZERO,
            CB::Expr::ZERO,
            CB::Expr::ZERO,
            local.ctrl_copy,
        );
        // MEMSET writes the low byte of `a1`: its low limb is `fill + 256 fill_hi`, two bytes.
        let ctrl_set: CB::Expr = is_ctrl.clone() - local.ctrl_copy;
        builder.assert_zero(
            ctrl_set.clone()
                * (e(local.arg2[0]) - local.fill - e(local.fill_hi) * CB::F::from_u16(256)),
        );
        builder.looking_rangecheck(
            ByteOpcode::U8Range,
            CB::Expr::ZERO,
            CB::Expr::ZERO,
            local.fill,
            local.fill_hi,
            ctrl_set,
        );

        // `a2`, read at `clk + Memory` through `access` on the control row: the byte count, in
        // `[1, MEMORY_COPY_MAX_BYTES]`. The register's other limbs are zero.
        let len = local.access.prev_value[0];
        for limb in 1..4 {
            builder.assert_zero(is_ctrl.clone() * local.access.prev_value[limb]);
        }
        builder.looking_byte(
            CB::Expr::from_u8(ByteOpcode::BitRange as u8),
            e(len) - one(),
            CB::Expr::from_u32(MEMORY_COPY_LEN_BITS),
            CB::Expr::ZERO,
            is_ctrl.clone(),
        );
        builder.assert_zero(
            is_ctrl.clone() * (e(local.addr[0]) - CB::F::from_u8(Register::X12 as u8)),
        );
        builder.assert_zero(is_ctrl.clone() * local.addr[1]);

        // The written range misses the code, checked once for the call.
        CodeRangeCols::<F>::eval(
            builder,
            &local.code_range,
            [e(local.dst[0]), e(local.dst[1])],
            e(len),
            is_ctrl.clone(),
        );

        // ---- The destination's offset, and the first and last bytes each row writes ----
        //
        // `start` is one-hot on the control row and every data row, `end` on every data row. The
        // control row's `start` is the destination's offset: what it takes off `dst` leaves a
        // multiple of 8 (the BitRange(13) check on the quotient), the first data row's dword. That
        // row starts there too; every later one starts at byte 0, and every one but the last ends
        // at byte 7. The control row's `end` is zero, so its mask is.
        let mut start_sum = CB::Expr::ZERO;
        let mut end_sum = CB::Expr::ZERO;
        let mut offset = CB::Expr::ZERO;
        for k in 0..DWORD_BYTES {
            builder.assert_bool(local.start[k]);
            builder.assert_bool(local.end[k]);
            start_sum = start_sum + local.start[k];
            end_sum = end_sum + local.end[k];
            offset = offset + e(local.start[k]) * CB::F::from_u8(k as u8);
        }
        builder.assert_eq(start_sum, is_real.clone());
        builder.assert_eq(end_sum, is_data.clone());
        let dst_dword0: CB::Expr = e(local.dst[0]) - offset.clone();
        builder.looking_byte(
            CB::Expr::from_u8(ByteOpcode::BitRange as u8),
            dst_dword0.clone() * CB::F::from_u8(8).inverse(),
            CB::Expr::from_u8(13),
            CB::Expr::ZERO,
            is_ctrl.clone(),
        );
        builder.assert_zero((is_data.clone() - local.is_first) * (one() - local.start[0]));
        builder.assert_zero((is_data.clone() - local.is_last) * (one() - local.end[7]));
        for j in 0..DWORD_BYTES {
            let mut from_start = CB::Expr::ZERO;
            for k in 0..=j {
                from_start = from_start + local.start[k];
            }
            let mut to_end = CB::Expr::ZERO;
            for k in j..DWORD_BYTES {
                to_end = to_end + local.end[k];
            }
            builder.assert_eq(local.mask[j], from_start * to_end);
        }
        let mut written = CB::Expr::ZERO;
        for m in local.mask {
            written = written + m;
        }

        // ---- How many bytes are left ----
        //
        // The first data row has all `a2` of them; each row writes `written` and leaves the rest
        // to the next, and the last writes exactly what is left. With every row but the first and
        // the last writing 8 and `a2 >= 1`, this fixes where the call ends: a row with more than 8
        // left cannot be the last, and one with 8 or fewer has to be, as a later row would start
        // from nothing or less and never end.
        builder.assert_zero(e(local.is_last) * (e(local.remaining) - written.clone()));
        {
            let mut t = builder.when_transition();
            t.assert_zero(is_ctrl.clone() * (e(next.remaining) - len));
            t.assert_zero(
                (e(next.is_data) - next.is_first)
                    * (e(next.remaining) - local.remaining + written.clone()),
            );
            // The first data row starts where the control row says, at the dword it says.
            for k in 0..DWORD_BYTES {
                t.assert_zero(e(next.is_first) * (e(next.start[k]) - local.start[k]));
            }
            t.assert_zero(is_ctrl.clone() * (e(next.addr[0]) - dst_dword0.clone()));
            t.assert_zero(is_ctrl.clone() * (e(next.addr[1]) - local.dst[1]));
        }

        // ---- The destination dwords ----
        //
        // Each data row after the first writes the dword after its predecessor's: `addr + 8`,
        // carrying into limb 1 exactly when limb 0 is `0xfff8`, which `addr_carry_inv` pins both
        // ways on a data row. The first data row's address is a multiple of 8 (above), so every
        // later low limb is one too, below `2^16`.
        let fff8 = CB::F::from_u32(0xfff8);
        builder.assert_zero(e(local.addr_carry) * (e(local.addr[0]) - fff8));
        builder.assert_zero(
            is_data.clone()
                * ((e(local.addr[0]) - fff8) * local.addr_carry_inv - one() + local.addr_carry),
        );
        {
            let mut t = builder.when_transition();
            let later = e(next.is_data) - next.is_first;
            t.assert_zero(
                later.clone()
                    * (e(next.addr[0]) - local.addr[0] - CB::F::from_u8(8)
                        + e(local.addr_carry) * CB::F::from_u32(1 << 16)),
            );
            t.assert_zero(later * (e(next.addr[1]) - local.addr[1] - local.addr_carry));
        }
        builder.eval_memory_access_lite(
            local.chunk,
            e(local.clk) + local.is_data,
            [e(local.addr[0]), e(local.addr[1]), CB::Expr::ZERO],
            &local.access,
            is_real.clone(),
        );

        // ---- The source dwords ----
        //
        // Row `r` of a MEMCPY call stands for the source dword `src_addr`: on the control row the
        // source less the destination's offset and the shift, a multiple of 8, and 8 more on each
        // row after. Destination byte `j` of a data row then takes byte `j + shift` of the
        // previous row's dword and this one's. A row reads its dword when a source byte lies in
        // it: every data row but the last; the control row unless the source's offset is below
        // the destination's (`offset + shift >= 8`); and the last row if its last byte reaches
        // into it (`end + shift >= 8`).
        builder.assert_zero(
            e(local.ctrl_copy)
                * (e(local.src_addr[0]) - local.arg2[0] + offset.clone() + shift_value
                    - e(local.src_borrow) * CB::F::from_u32(1 << 16)),
        );
        builder.assert_zero(
            e(local.ctrl_copy) * (e(local.src_addr[1]) - local.arg2[1] + local.src_borrow),
        );
        builder.looking_byte(
            CB::Expr::from_u8(ByteOpcode::BitRange as u8),
            e(local.src_addr[0]) * CB::F::from_u8(8).inverse(),
            CB::Expr::from_u8(13),
            CB::Expr::ZERO,
            local.ctrl_copy,
        );
        let mut starts_past = CB::Expr::ZERO;
        let mut ends_past = CB::Expr::ZERO;
        for a in 0..DWORD_BYTES {
            for k in (DWORD_BYTES - a)..DWORD_BYTES {
                starts_past = starts_past + e(local.start[a]) * local.shift[k];
                ends_past = ends_past + e(local.end[a]) * local.shift[k];
            }
        }
        builder.assert_zero(is_ctrl.clone() * (e(local.reads) - local.is_copy + starts_past));
        builder.assert_zero((is_data.clone() - local.is_last) * (e(local.reads) - local.is_copy));
        builder.assert_zero(e(local.is_last) * (e(local.reads) - ends_past));
        builder.assert_zero(e(local.reads) * (one() - local.is_copy));

        builder.assert_zero(e(local.src_carry) * (e(local.src_addr[0]) - fff8));
        builder.assert_zero(
            e(local.is_copy)
                * ((e(local.src_addr[0]) - fff8) * local.src_carry_inv - one() + local.src_carry),
        );
        {
            let mut t = builder.when_transition();
            t.assert_zero(
                e(next.is_data)
                    * (e(next.src_addr[0]) - local.src_addr[0] - CB::F::from_u8(8)
                        + e(local.src_carry) * CB::F::from_u32(1 << 16)),
            );
            t.assert_zero(
                e(next.is_data) * (e(next.src_addr[1]) - local.src_addr[1] - local.src_carry),
            );
            // The window's low half is the previous row's source dword.
            for l in 0..4 {
                t.assert_zero(e(next.is_data) * (e(next.lo[l]) - local.src.access.value[l]));
                t.assert_zero(
                    e(next.is_data)
                        * (e(next.lo_bytes.low_bytes[l]) - local.src_bytes.low_bytes[l]),
                );
            }
        }
        builder.eval_memory_access_lite(
            local.chunk,
            e(local.clk) + CB::F::from_u32(MemoryAccessPosition::Memory as u32),
            [e(local.src_addr[0]), e(local.src_addr[1]), CB::Expr::ZERO],
            &local.src,
            local.reads,
        );

        // ---- The bytes written ----
        //
        // `w` is the sixteen-byte window, the previous row's source dword and this row's; `old`
        // the destination dword before the write. Byte `j` becomes the window's byte `j + shift`
        // (MEMCPY) or the fill (MEMSET) where the mask is set, and keeps its value elsewhere: on
        // the control row, whose mask is zero, the read of `a2` keeps the register's value. The
        // window's bytes are checked where a row reads its dword, and only those are selected; the
        // old bytes on every data row. The written limbs are sums of checked bytes.
        let limbs = |w: &crate::compiler::word::Word<CB::Var>| -> [CB::Expr; 4] {
            core::array::from_fn(|i| w[i].into())
        };
        let cur = U16ToU8Gadget::<F>::eval_u16_to_u8_safe(
            builder,
            limbs(&local.src.access.value),
            local.src_bytes,
            e(local.reads),
        );
        let lo = U16ToU8Gadget::<F>::eval_u16_to_u8_unsafe(
            builder,
            core::array::from_fn(|i| local.lo[i].into()),
            local.lo_bytes,
        );
        let old = U16ToU8Gadget::<F>::eval_u16_to_u8_safe(
            builder,
            limbs(&local.access.prev_value),
            local.old_bytes,
            is_data.clone(),
        );
        let window: Vec<CB::Expr> = lo.into_iter().chain(cur).collect();
        let not_copy: CB::Expr = one() - local.is_copy;
        let byte = |j: usize| -> CB::Expr {
            let mut selected = not_copy.clone() * local.fill;
            for k in 0..DWORD_BYTES {
                selected = selected + e(local.shift[k]) * window[j + k].clone();
            }
            old[j].clone() + e(local.mask[j]) * (selected - old[j].clone())
        };
        for l in 0..4 {
            builder.assert_eq(
                local.access.access.value[l],
                byte(2 * l) + byte(2 * l + 1) * CB::F::from_u16(256),
            );
        }
    }
}
