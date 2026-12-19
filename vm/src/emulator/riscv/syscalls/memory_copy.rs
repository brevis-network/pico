//! MEMCPY and MEMSET: the guest's `memcpy` / `memset` of 16 bytes or more as one ecall, proven on
//! the `MemoryCopy` chip in the chunk that runs it.
//!
//! `a0` is the destination, `a1` the source (MEMCPY) or the fill, whose low byte is written
//! (MEMSET), and `a2` the byte count, `1..=MEMORY_COPY_MAX_BYTES`. The call reads `a2` and every
//! source dword that holds a source byte at the ECALL's clk, and writes every destination dword at
//! clk + 1, keeping the bytes outside `[a0, a0 + a2)`. Every read comes before every write, so
//! overlapping ranges copy as `memmove` does.
//!
//! The accesses are the chunk's own, as a load's or store's are: they go to the chunk's memory
//! windows rather than to a precompile record's, and the split counts them as the CPU's
//! (`ChunkSplitState::in_chunk_syscall`). The ECALL sends no cross-chunk syscall event for these
//! codes (`SyscallCode::is_in_chunk`); the chip takes the Ecall chip's syscall message itself.

use super::{syscall_context::SyscallContext, Syscall, SyscallCode};
use crate::{
    chips::chips::riscv_memory::{
        copy::event::{CopyGeometry, MemoryCopyEvent, MEMORY_COPY_MAX_BYTES},
        event::MemoryAccessPosition,
    },
    compiler::riscv::register::Register,
    emulator::riscv::{emulator::EmulationError, event_types::RvValue},
};

pub struct MemoryCopySyscall {
    /// MEMCPY; MEMSET when false.
    pub is_copy: bool,
}

impl Syscall for MemoryCopySyscall {
    fn emulate(
        &self,
        ctx: &mut SyscallContext,
        _syscall_code: SyscallCode,
        dst: RvValue,
        arg2: RvValue,
    ) -> Option<RvValue> {
        let len_record = ctx
            .rt
            .rr_in_chunk(Register::X12, MemoryAccessPosition::Memory);
        let len = len_record.value;
        if len == 0 || len > MEMORY_COPY_MAX_BYTES {
            ctx.fail(EmulationError::InvalidMemoryCopyLength(len));
            return None;
        }
        if !ctx.allowed(dst, len, true) || (self.is_copy && !ctx.allowed(arg2, len, false)) {
            return None;
        }

        let chunk = ctx.current_chunk;
        let read_ts = u32::try_from(ctx.clk).expect("a chunk's clk fits u32");
        let write_ts = read_ts + 1;
        let geometry = CopyGeometry::new(dst, arg2, len);
        let rows = geometry.dst_dwords + 1;

        ctx.rt.chunk_split_state.in_chunk_syscall = true;
        // The bytes of every source dword the rows read, in row order; a row that reads nothing
        // leaves zeros, which no destination byte takes.
        let mut reads = Vec::new();
        let mut window = Vec::new();
        if self.is_copy {
            reads.reserve(rows as usize);
            window.reserve(8 * rows as usize);
            for r in 0..rows {
                let read = geometry
                    .reads(r)
                    .then(|| ctx.rt.mr(geometry.src_dword + 8 * r, chunk, read_ts, None));
                window.extend_from_slice(&read.map_or(0, |record| record.value).to_le_bytes());
                reads.push(read);
            }
        }
        let fill = arg2 as u8;
        let mut writes = Vec::with_capacity(geometry.dst_dwords as usize);
        for i in 0..geometry.dst_dwords {
            let dword = geometry.dst_dword + 8 * i;
            let mask = CopyGeometry::mask(dst, len, dword);
            let mut bytes = ctx.rt.dword(dword).to_le_bytes();
            for (j, byte) in bytes.iter_mut().enumerate() {
                if mask >> j & 1 == 1 {
                    *byte = if self.is_copy {
                        window[8 * i as usize + geometry.shift as usize + j]
                    } else {
                        fill
                    };
                }
            }
            writes.push(
                ctx.rt
                    .mw(dword, u64::from_le_bytes(bytes), chunk, write_ts, None),
            );
        }
        ctx.rt.chunk_split_state.in_chunk_syscall = false;

        if !ctx.rt.is_unconstrained() {
            ctx.rt.chunk_split_state.add_memory_copy_rows(rows as usize);
            ctx.record_mut().memory_copy_events.push(MemoryCopyEvent {
                chunk,
                clk: read_ts,
                is_copy: self.is_copy,
                dst,
                arg2,
                len_record,
                reads,
                writes,
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        compiler::riscv::{instruction::Instruction, opcode::Opcode, program::Program},
        emulator::{
            opts::EmulatorOpts,
            riscv::{
                emulator::{EmulationError, RiscvEmulator, TerminationReason},
                public_values::RecordFinalPvsState,
                record::EmulationRecord,
                syscalls::SyscallCode,
            },
        },
        primitives::layout::TEXT_START,
    };
    use p3_koala_bear::KoalaBear;
    use std::sync::Arc;

    const A: u64 = 0x3_0000;
    const B: u64 = 0x3_1000;

    fn li(rd: u8, imm: u64) -> Instruction {
        Instruction::new(Opcode::ADD, rd, 0, imm, true, true)
    }

    /// `a0 = dst`, `a1 = arg2`, `a2 = len`, `t0 = code`, `ECALL`.
    fn ecall(code: SyscallCode, dst: u64, arg2: u64, len: u64) -> Vec<Instruction> {
        vec![
            li(10, dst),
            li(11, arg2),
            li(12, len),
            li(5, u64::from(code as u32)),
            Instruction::new(Opcode::ECALL, 5, 10, 11, false, false),
        ]
    }

    /// Runs `calls` then HALT, the code at `TEXT_START`: the records, and the emulator for its
    /// memory, or the error that ended the run.
    fn run(
        calls: &[(SyscallCode, u64, u64, u64)],
    ) -> Result<(Vec<EmulationRecord>, RiscvEmulator), EmulationError> {
        let mut code: Vec<Instruction> = calls
            .iter()
            .flat_map(|&(c, d, a, n)| ecall(c, d, a, n))
            .collect();
        code.extend(ecall(SyscallCode::HALT, 0, 0, 0));
        let program = Arc::new(Program::new(code, TEXT_START, TEXT_START));
        let mut emulator = RiscvEmulator::new_single::<KoalaBear>(
            program,
            Arc::new(RecordFinalPvsState::default()),
            EmulatorOpts::default(),
        );
        let mut records = Vec::new();
        loop {
            let report = emulator.emulate_batch(&mut |record| records.push(record))?;
            if report.done {
                return Ok((records, emulator));
            }
        }
    }

    fn byte(emulator: &mut RiscvEmulator, addr: u64) -> u8 {
        emulator.dword(addr & !7).to_le_bytes()[(addr & 7) as usize]
    }

    /// A MEMSET, then a MEMCPY out of it at another offset over a range that overlaps its own
    /// source: the bytes are `memmove`'s, the bytes around them untouched, and the chunk records
    /// both calls with a row per destination dword and a control row.
    #[test]
    fn memset_then_an_overlapping_memcpy() {
        let (records, mut emu) = run(&[
            (SyscallCode::MEMSET, A + 3, 0x15a, 21),
            (SyscallCode::MEMSET, A + 24, 0x77, 16),
            (SyscallCode::MEMCPY, A + 13, A + 2, 30),
        ])
        .expect("the calls run");
        // Before the copy: A+3..A+24 is 0x5a (the fill's low byte), A+24..A+40 is 0x77.
        let before: Vec<u8> = (0..64)
            .map(|t| match t {
                3..24 => 0x5a,
                24..40 => 0x77,
                _ => 0,
            })
            .collect();
        let mut after = before.clone();
        after[13..43].copy_from_slice(&before[2..32]);
        for (t, want) in after.iter().enumerate() {
            assert_eq!(byte(&mut emu, A + t as u64), *want, "byte {t}");
        }
        let events: Vec<_> = records
            .iter()
            .flat_map(|r| r.memory_copy_events.iter())
            .collect();
        assert_eq!(events.len(), 3);
        // 21 bytes from offset 3: dwords A..A+24, three of them, and the control row.
        assert_eq!(events[0].rows(), 4);
        assert!(!events[0].is_copy && events[2].is_copy);
        assert_eq!(events[2].len(), 30);
    }

    #[test]
    fn a_call_of_no_bytes_or_past_the_most_ends_the_run() {
        for len in [0, 2049, u64::MAX] {
            let err = run(&[(SyscallCode::MEMCPY, A, B, len)])
                .err()
                .unwrap_or_else(|| panic!("a call of {len} bytes ran"));
            assert!(
                matches!(err, EmulationError::InvalidMemoryCopyLength(n) if n == len),
                "{len}: {err}"
            );
        }
        assert!(run(&[(SyscallCode::MEMCPY, A, B, 2048)]).is_ok());
    }

    #[test]
    fn a_call_into_the_code_ends_the_run() {
        let err = run(&[(SyscallCode::MEMSET, TEXT_START - 8, 1, 16)])
            .err()
            .expect("a MEMSET into the code ran");
        assert!(
            matches!(
                err.abnormal_termination().map(|t| &t.reason),
                Some(TerminationReason::StoreToCode { .. })
            ),
            "{err}"
        );
        // Below the code, up to its first byte, is fine.
        assert!(run(&[(SyscallCode::MEMSET, TEXT_START - 16, 1, 16)]).is_ok());
    }
}
