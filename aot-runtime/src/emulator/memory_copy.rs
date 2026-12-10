//! MEMCPY and MEMSET on the AOT core, as the interpreter's `MemoryCopySyscall` runs them: `a2`
//! read at clk, every source dword holding a source byte read at clk, every destination dword
//! written at clk + 1, all into the chunk's own windows, and the call's event into the record.

use super::{
    sink::{by_sink, LentSink},
    state::Touch,
    AotEmulatorCore,
};
use pico_vm::{
    chips::chips::riscv_memory::{
        copy::event::{CopyGeometry, MemoryCopyEvent, MEMORY_COPY_MAX_BYTES},
        event::MemoryAccessPosition,
    },
    compiler::riscv::register::Register,
    emulator::riscv::riscv_emulator::EmulationError,
};

impl AotEmulatorCore {
    /// Runs a MEMCPY (`is_copy`) or MEMSET with `a0 = dst`, `a1 = arg2`. A refused access leaves
    /// its fault for `execute_syscall`, as the other syscalls' do; a bad length fails here.
    pub(crate) fn memory_copy(&mut self, is_copy: bool, dst: u64, arg2: u64) -> Result<(), String> {
        by_sink!(self.memory_copy_at(is_copy, dst, arg2))
    }

    /// [`Self::memory_copy`], its accesses and event written into `sink` when `EMIT`.
    pub(crate) fn memory_copy_at<const EMIT: bool>(
        &mut self,
        mut sink: LentSink<'_>,
        is_copy: bool,
        dst: u64,
        arg2: u64,
    ) -> Result<(), String> {
        let len_record = self.read_reg_in_chunk::<EMIT>(
            sink.as_deref_mut(),
            Register::X12 as usize,
            MemoryAccessPosition::Memory,
        );
        let len = len_record.value;
        if len == 0 || len > MEMORY_COPY_MAX_BYTES {
            return Err(self.fail(EmulationError::InvalidMemoryCopyLength(len)));
        }
        if !self.syscall_access_allowed(dst, len, true)
            || (is_copy && !self.syscall_access_allowed(arg2, len, false))
        {
            return Ok(());
        }

        let read_ts = self.clk;
        let write_ts = read_ts + 1;
        let geometry = CopyGeometry::new(dst, arg2, len);
        let rows = geometry.dst_dwords + 1;

        self.chunk_split_state.in_chunk_syscall = true;
        let mut reads = Vec::new();
        let mut window = Vec::new();
        if is_copy {
            window.reserve(8 * rows as usize);
            for r in 0..rows {
                let read = if geometry.reads(r) {
                    Some(self.read_dword_in_chunk::<EMIT>(
                        sink.as_deref_mut(),
                        geometry.src_dword + 8 * r,
                        read_ts,
                    ))
                } else {
                    None
                };
                window.extend_from_slice(&read.map_or(0, |record| record.value).to_le_bytes());
                if EMIT {
                    reads.push(read);
                }
            }
        }
        let fill = arg2 as u8;
        let mut writes = Vec::new();
        for i in 0..geometry.dst_dwords {
            let dword = geometry.dst_dword + 8 * i;
            let mask = CopyGeometry::mask(dst, len, dword);
            let mut bytes = self.memory.peek_dword(dword).to_le_bytes();
            for (j, byte) in bytes.iter_mut().enumerate() {
                if mask >> j & 1 == 1 {
                    *byte = if is_copy {
                        window[8 * i as usize + geometry.shift as usize + j]
                    } else {
                        fill
                    };
                }
            }
            let touch = if mask == 0xff {
                Touch::FullStore
            } else {
                Touch::PartialStore
            };
            let write = self.write_dword_in_chunk::<EMIT>(
                sink.as_deref_mut(),
                dword,
                u64::from_le_bytes(bytes),
                write_ts,
                touch,
            );
            if EMIT {
                writes.push(write);
            }
        }
        self.chunk_split_state.in_chunk_syscall = false;

        if !self.is_unconstrained_mode() {
            self.chunk_split_state.add_memory_copy_rows(rows as usize);
            if EMIT {
                if let Some(sink) = sink {
                    sink.record_mut().memory_copy_events.push(MemoryCopyEvent {
                        chunk: self.current_chunk,
                        clk: read_ts,
                        is_copy,
                        dst,
                        arg2,
                        len_record,
                        reads,
                        writes,
                    });
                }
            }
        }
        Ok(())
    }
}
