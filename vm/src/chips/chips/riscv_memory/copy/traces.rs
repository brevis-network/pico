#[cfg(feature = "cuda")]
use super::event::{FfiMemoryCopyCall, FfiMemoryCopyRow};
use super::{
    columns::{MemoryCopyCols, NUM_MEMORY_COPY_COLS},
    event::{CopyGeometry, MemoryCopyEvent},
    MemoryCopyChip,
};
#[cfg(feature = "cuda")]
use crate::{
    chips::trace::TraceData,
    cuda_adaptor::resource_pool::{
        mem_pool::get_global_mem_pool, stream_pool::get_global_stream_pool,
    },
    instances::preparer::{PreallocatedGpuMemory, PreparedGpuEvents},
    machine::chip::GpuChipBehavior,
    mle::spans::device,
};
use crate::{
    chips::{
        chips::byte::event::{ByteLookupEvent, ByteRecordBehavior},
        utils::{next_power_of_two, zeroed_host_trace},
    },
    compiler::riscv::{opcode::ByteOpcode, program::Program, register::Register},
    emulator::riscv::record::EmulationRecord,
    iter::{IntoPicoIterator, PicoIterator},
    machine::{chip::ChipBehavior, estimator::EventCapture},
};
#[cfg(feature = "cuda")]
use cudart::{
    memory_pools::DevicePoolAllocation,
    slice::{CudaSlice, CudaSliceMut},
    stream::{CudaStream, CudaStreamCreateFlags},
};
#[cfg(feature = "cuda")]
use cudart_sys::{cudaMemcpyAsync, CudaMemoryCopyKind};
use p3_field::{Field, PrimeField32};
#[cfg(feature = "cuda")]
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
#[cfg(feature = "cuda")]
use pico_gpu_api::cuda_memory_copy_generate_main;
use std::borrow::BorrowMut;

/// The two u16 limbs of a 32-bit address.
fn limbs<F: Field>(addr: u64) -> [F; 2] {
    assert!(addr < 1 << 32, "address 0x{addr:x} is not below 2^32");
    [F::from_u16(addr as u16), F::from_u16((addr >> 16) as u16)]
}

/// `1 / x`, or zero where `x` is zero: the row is then unsatisfiable rather than this panicking.
fn inverse_or_zero<F: Field>(x: F) -> F {
    x.try_inverse().unwrap_or(F::ZERO)
}

/// The carry flag and its pin for `low + 8`, where `low` is a dword's low limb.
fn carry<F: Field>(low: u16) -> (F, F) {
    if low == 0xfff8 {
        (F::ONE, F::ZERO)
    } else {
        (F::ZERO, (F::from_u16(low) - F::from_u16(0xfff8)).inverse())
    }
}

impl<F: PrimeField32> ChipBehavior<F> for MemoryCopyChip<F> {
    type Record = EmulationRecord;
    type Program = Program;

    fn name(&self) -> String {
        "MemoryCopy".to_string()
    }

    fn generate_main(&self, input: &Self::Record, _: &mut Self::Record) -> RowMajorMatrix<F> {
        self.trace(input, false).0
    }

    fn extra_record(&self, input: &Self::Record, extra: &mut Self::Record) {
        let (_, lookups) = self.trace(input, true);
        for (event, count) in lookups.into_events() {
            *extra.byte_lookups.entry(event).or_insert(0) += count;
        }
    }

    fn is_active(&self, record: &Self::Record) -> bool {
        if let Some(shape) = record.shape.as_ref() {
            return shape.included::<F, _>(self);
        }
        !record.memory_copy_events.is_empty()
    }
}

#[cfg(feature = "cuda")]
impl<F: PrimeField32> GpuChipBehavior<F> for MemoryCopyChip<F> {
    fn is_active_for_extra_record(&self, record: &PreparedGpuEvents) -> bool {
        if let Some(shape) = record.shape.as_ref() {
            return shape.included::<F, _>(self);
        }
        record.event_counter.num_memory_copy_rows > 0
    }

    /// Generated on the device from the calls and rows the preparer staged
    /// (`FfiMemoryCopyCall::stage`), its byte lookups into the device table.
    fn gpu_generate_extra_record_and_main(
        &self,
        device_id: usize,
        input: &Self::Record,
        prepared_gpu_events: &PreparedGpuEvents,
        preallocated_gpu_memory: &mut PreallocatedGpuMemory,
    ) -> TraceData<'_, F> {
        let calls = &prepared_gpu_events.memory_copy_calls;
        let rows = &prepared_gpu_events.memory_copy_rows;
        debug_assert_eq!(
            rows.len(),
            input
                .memory_copy_events
                .iter()
                .map(MemoryCopyEvent::rows)
                .sum::<usize>(),
            "the staged rows are the record's"
        );
        let height = match input.shape_chip_size("MemoryCopy") {
            Some(log2_rows) => 1 << log2_rows,
            None => next_power_of_two(rows.len(), None),
        };
        assert!(
            rows.len() <= height,
            "{} MemoryCopy rows do not fit the shape's {height}",
            rows.len()
        );
        let trace_size = height * NUM_MEMORY_COPY_COLS;
        let code = input.program.code();

        let stream = &CudaStream::create_with_flags(CudaStreamCreateFlags::NON_BLOCKING).unwrap();
        let sync_mem_pool = get_global_mem_pool(device_id);
        let mem_pool = &sync_mem_pool.0;
        let mut d_trace =
            DevicePoolAllocation::<KoalaBear>::alloc_from_pool_async(trace_size, mem_pool, stream)
                .unwrap();
        // At least one element each, so an empty chunk still has pointers to pass.
        let mut d_calls = DevicePoolAllocation::<FfiMemoryCopyCall>::alloc_from_pool_async(
            calls.len().max(1),
            mem_pool,
            stream,
        )
        .unwrap();
        let mut d_rows = DevicePoolAllocation::<FfiMemoryCopyRow>::alloc_from_pool_async(
            rows.len().max(1),
            mem_pool,
            stream,
        )
        .unwrap();
        if !rows.is_empty() {
            let copy = device::start(stream);
            unsafe {
                let _ = cudaMemcpyAsync(
                    d_calls.as_mut_c_void_ptr(),
                    calls.as_c_void_ptr(),
                    std::mem::size_of_val(calls.as_slice()),
                    CudaMemoryCopyKind::HostToDevice,
                    stream.into(),
                );
                let _ = cudaMemcpyAsync(
                    d_rows.as_mut_c_void_ptr(),
                    rows.as_c_void_ptr(),
                    std::mem::size_of_val(rows.as_slice()),
                    CudaMemoryCopyKind::HostToDevice,
                    stream.into(),
                );
            }
            device::copied(copy, stream, "memory_copy_rows", None);
        }
        let d_byte_trace = preallocated_gpu_memory.d_byte_trace.as_mut().unwrap();
        unsafe {
            let kernels = device::start(stream);
            let err = cuda_memory_copy_generate_main(
                NUM_MEMORY_COPY_COLS,
                calls.len(),
                rows.len(),
                trace_size,
                d_calls.as_ptr() as *const _,
                d_rows.as_ptr() as *const _,
                code.start,
                code.end,
                d_trace.as_mut_ptr() as *mut _,
                d_byte_trace.as_mut_ptr() as *mut _,
                stream.into(),
            );
            device::launched(kernels, stream);
            assert_eq!(
                err.code, 0,
                "cuda_memory_copy_generate_main failed (CUDA/Rust column-width mismatch?)"
            );
        }
        let main_stream = &get_global_stream_pool(device_id).0;
        device::wait(stream).unwrap();
        drop((d_calls, d_rows));
        let d_trace = d_trace.swap_stream(main_stream);
        device::wait(main_stream).unwrap();
        TraceData::Gpu(NUM_MEMORY_COPY_COLS, d_trace)
    }
}

impl<F> EventCapture for MemoryCopyChip<F> {}

/// The byte lookups of a `MemoryCopy` trace, counted in place: every one the chip raises is a
/// U8Range pair, a U16Range value or a BitRange of a few widths, each a two-byte key, so a table
/// per kind takes the place of an event per lookup and a hash map to fold them.
pub(crate) struct DenseByteLookups {
    u8_pairs: Vec<u32>,
    u16s: Vec<u32>,
    /// Per bit width, allocated at the first lookup of that width.
    bits: [Option<Vec<u32>>; 17],
}

impl DenseByteLookups {
    pub(crate) fn new() -> Self {
        Self {
            u8_pairs: vec![0; 1 << 16],
            u16s: vec![0; 1 << 16],
            bits: Default::default(),
        }
    }

    fn merge(&mut self, other: Self) {
        let add = |a: &mut Vec<u32>, b: &[u32]| a.iter_mut().zip(b).for_each(|(x, y)| *x += y);
        add(&mut self.u8_pairs, &other.u8_pairs);
        add(&mut self.u16s, &other.u16s);
        for (mine, theirs) in self.bits.iter_mut().zip(other.bits) {
            match (mine.as_mut(), theirs) {
                (Some(a), Some(b)) => add(a, &b),
                (None, Some(b)) => *mine = Some(b),
                _ => {}
            }
        }
    }

    /// Every lookup counted, with its count.
    pub(crate) fn into_events(self) -> impl Iterator<Item = (ByteLookupEvent, usize)> {
        let table = |opcode: ByteOpcode, a2: u8, counts: Vec<u32>| {
            counts
                .into_iter()
                .enumerate()
                .filter(|(_, n)| *n > 0)
                .map(move |(i, n)| {
                    (
                        ByteLookupEvent::new(opcode, 0, a2, (i >> 8) as u8, i as u8),
                        n as usize,
                    )
                })
        };
        let bits: Vec<_> = self
            .bits
            .into_iter()
            .enumerate()
            .filter_map(|(w, counts)| counts.map(|c| table(ByteOpcode::BitRange, w as u8, c)))
            .collect();
        table(ByteOpcode::U8Range, 0, self.u8_pairs)
            .chain(table(ByteOpcode::U16Range, 0, self.u16s))
            .chain(bits.into_iter().flatten())
    }
}

impl ByteRecordBehavior for DenseByteLookups {
    #[inline]
    fn add_byte_lookup_event(&mut self, event: ByteLookupEvent) {
        debug_assert_eq!(event.a1, 0);
        let key = (event.b as usize) << 8 | event.c as usize;
        match event.opcode {
            ByteOpcode::U8Range => self.u8_pairs[key] += 1,
            ByteOpcode::U16Range => self.u16s[key] += 1,
            ByteOpcode::BitRange => {
                self.bits[event.a2 as usize].get_or_insert_with(|| vec![0; 1 << 16])[key] += 1;
            }
            opcode => panic!("MemoryCopy raises no {opcode:?} lookup"),
        }
    }
}

impl<F: Field> MemoryCopyChip<F> {
    /// The trace of `input`'s calls, padded to the shape's height, and, when `count`, its byte
    /// lookups: one pass over the calls, in groups of about equal rows that fill in parallel, each
    /// counting into its own table.
    pub(crate) fn trace(
        &self,
        input: &EmulationRecord,
        count: bool,
    ) -> (RowMajorMatrix<F>, DenseByteLookups) {
        let events = &input.memory_copy_events;
        let used: usize = events.iter().map(MemoryCopyEvent::rows).sum();
        let rows = match input.shape_chip_size("MemoryCopy") {
            Some(log2_rows) => 1 << log2_rows,
            None => next_power_of_two(used, None),
        };
        assert!(
            used <= rows,
            "{used} MemoryCopy rows do not fit the shape's {rows}"
        );
        let code = input.program.code();
        let mut values = zeroed_host_trace(rows * NUM_MEMORY_COPY_COLS);
        // Groups of consecutive calls, each its own slice of the trace.
        let target = used.div_ceil(crate::iter::current_num_threads()).max(1);
        let mut groups: Vec<(&[MemoryCopyEvent], &mut [F])> = Vec::new();
        let mut rest = &mut values[..used * NUM_MEMORY_COPY_COLS];
        let mut start = 0;
        while start < events.len() {
            let mut end = start;
            let mut group_rows = 0;
            while end < events.len() && (group_rows < target || end == start) {
                group_rows += events[end].rows();
                end += 1;
            }
            let (head, tail) = rest.split_at_mut(group_rows * NUM_MEMORY_COPY_COLS);
            groups.push((&events[start..end], head));
            rest = tail;
            start = end;
        }
        let counted: Vec<Option<DenseByteLookups>> = groups
            .into_pico_iter()
            .map(|(calls, mut slice)| {
                let mut lookups = count.then(DenseByteLookups::new);
                for event in calls {
                    let (head, tail) = slice.split_at_mut(event.rows() * NUM_MEMORY_COPY_COLS);
                    match lookups.as_mut() {
                        Some(lookups) => self.event_to_rows(event, &code, head, lookups),
                        None => self.event_to_rows(event, &code, head, &mut ()),
                    }
                    slice = tail;
                }
                lookups
            })
            .collect();
        let mut lookups = DenseByteLookups::new();
        for part in counted.into_iter().flatten() {
            lookups.merge(part);
        }
        (RowMajorMatrix::new(values, NUM_MEMORY_COPY_COLS), lookups)
    }

    /// The rows of one call, its control row first, into `rows`
    /// (`event.rows() * NUM_MEMORY_COPY_COLS` values), with the byte lookups its checks raise.
    pub(crate) fn event_to_rows(
        &self,
        event: &MemoryCopyEvent,
        code: &core::ops::Range<u64>,
        rows: &mut [F],
        blu: &mut impl ByteRecordBehavior,
    ) {
        let len = event.len();
        let g = event.geometry();
        let dst_dwords = g.dst_dwords as usize;
        assert_eq!(
            event.writes.len(),
            dst_dwords,
            "a write per destination dword"
        );
        if event.is_copy {
            assert_eq!(event.reads.len(), dst_dwords + 1, "a read slot per row");
        }
        let fill = if event.is_copy { 0 } else { event.arg2 as u8 };
        let dst_offset = (event.dst & 7) as usize;
        let mut remaining = len;
        // The previous row's source dword: the low half of the next row's window.
        let mut prev_src = 0u64;

        for (r, row) in rows
            .as_chunks_mut::<NUM_MEMORY_COPY_COLS>()
            .0
            .iter_mut()
            .enumerate()
        {
            let cols: &mut MemoryCopyCols<F> = row.as_mut_slice().borrow_mut();
            // The call's own columns.
            cols.chunk = F::from_u32(event.chunk);
            cols.clk = F::from_u32(event.clk);
            cols.is_copy = F::from_bool(event.is_copy);
            if event.is_copy {
                cols.shift[g.shift as usize] = F::ONE;
            }
            cols.fill = F::from_u8(fill);

            // The source dword the row stands for: `src_dword + 8 r` on a MEMCPY call, `8 r`
            // (unread, carry-free) on a MEMSET one, whose rows the address step still binds.
            let src_addr = if event.is_copy {
                g.src_dword.wrapping_add(8 * r as u64)
            } else {
                8 * r as u64
            };
            cols.src_addr = limbs(src_addr);
            if event.is_copy {
                let (c, inv) = carry(src_addr as u16);
                cols.src_carry = c;
                cols.src_carry_inv = inv;
            }
            let read = if event.is_copy { event.reads[r] } else { None };
            assert_eq!(
                read.is_some(),
                event.is_copy && g.reads(r as u64),
                "row {r} reads its source dword exactly when a source byte lies in it"
            );
            cols.reads = F::from_bool(read.is_some());
            let src_value = match read {
                Some(record) => {
                    cols.src.populate(record, blu);
                    cols.src_bytes.populate_u16_to_u8_safe(blu, record.value);
                    record.value
                }
                None => 0,
            };
            if r > 0 {
                cols.lo = crate::compiler::word::Word::<F>::from(prev_src).0;
                cols.lo_bytes.populate_u16_to_u8_unsafe(prev_src);
            }
            prev_src = src_value;

            if r == 0 {
                // The control row.
                cols.is_ctrl = F::ONE;
                cols.ctrl_copy = F::from_bool(event.is_copy);
                cols.dst = limbs(event.dst);
                let dst_hi = (event.dst >> 16) as u16;
                cols.dst_inv = inverse_or_zero(F::from_u16(dst_hi));
                blu.add_u16_range_check(dst_hi.wrapping_add(1));
                if event.is_copy {
                    let [lo, hi] = limbs(event.arg2);
                    cols.arg2 = [lo, hi, F::ZERO];
                    let src_hi = (event.arg2 >> 16) as u16;
                    cols.src_inv = inverse_or_zero(F::from_u16(src_hi));
                    blu.add_u16_range_check(src_hi.wrapping_add(1));
                    // `src_addr = src - offset - shift`, borrowing from limb 1.
                    let low = i64::from(event.arg2 as u16) - dst_offset as i64 - g.shift as i64;
                    cols.src_borrow = F::from_bool(low < 0);
                    blu.add_bit_range_check((g.src_dword as u16) / 8, 13);
                } else {
                    let a1 = event.arg2;
                    assert!(
                        a1 < 1 << 48,
                        "MEMSET's a1 0x{a1:x} is past the syscall bus's 48 bits"
                    );
                    cols.arg2 = [
                        F::from_u16(a1 as u16),
                        F::from_u16((a1 >> 16) as u16),
                        F::from_u16((a1 >> 32) as u16),
                    ];
                    let fill_hi = (a1 >> 8) as u8;
                    cols.fill_hi = F::from_u8(fill_hi);
                    blu.add_u8_range_check(fill, fill_hi);
                }
                cols.access.populate_read(event.len_record, blu);
                cols.addr = [F::from_u8(Register::X12 as u8), F::ZERO];
                blu.add_bit_range_check((len - 1) as u16, super::event::MEMORY_COPY_LEN_BITS as u8);
                cols.code_range.populate(event.dst, len, code, blu);
                cols.start[dst_offset] = F::ONE;
                blu.add_bit_range_check((g.dst_dword as u16) / 8, 13);
                cols.old_bytes
                    .populate_u16_to_u8_unsafe(event.len_record.value);
                continue;
            }

            // A data row: destination dword `r - 1`.
            let i = r - 1;
            cols.is_data = F::ONE;
            cols.is_first = F::from_bool(i == 0);
            cols.is_last = F::from_bool(i + 1 == dst_dwords);
            let dword = g.dst_dword + 8 * i as u64;
            cols.addr = limbs(dword);
            let (c, inv) = carry(dword as u16);
            cols.addr_carry = c;
            cols.addr_carry_inv = inv;
            let write = event.writes[i];
            cols.access.populate_write(write, blu);
            cols.old_bytes
                .populate_u16_to_u8_safe(blu, write.prev_value);
            let mask = CopyGeometry::mask(event.dst, len, dword);
            let first = mask.trailing_zeros() as usize;
            let last = 7 - mask.leading_zeros() as usize;
            cols.start[first] = F::ONE;
            cols.end[last] = F::ONE;
            for j in 0..8 {
                cols.mask[j] = F::from_bool(mask >> j & 1 == 1);
            }
            cols.remaining = F::from_u64(remaining);
            remaining -= u64::from(mask.count_ones());
        }
        assert_eq!(remaining, 0, "the data rows write every byte of the call");
    }
}
