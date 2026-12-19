//! The chip's AIR against a byte-by-byte account of MEMCPY and MEMSET.
//!
//! Each case runs calls on a sparse memory as the emulator's semantics say (every read, then every
//! write, at the clk and the clk after), turns their events into a trace, and evaluates the AIR on
//! every pair of adjacent rows with [`DebugConstraintFolder`]. A trace that satisfies every
//! constraint says the circuit writes the bytes the account does; one with a column changed has to
//! fail.
//!
//! What they do not cover: the folder ignores lookups, so the byte and range checks and the memory
//! and syscall buses are the end-to-end proof's job (`sdk/prover`, `memory_functions`).

use super::{
    columns::{MemoryCopyCols, NUM_MEMORY_COPY_COLS},
    event::{CopyGeometry, MemoryCopyEvent},
    MemoryCopyChip,
};
use crate::{
    chips::chips::riscv_memory::event::{MemoryReadRecord, MemoryWriteRecord},
    machine::debug_folder::DebugConstraintFolder,
};
use p3_air::{Air, RowWindow};
use p3_field::{extension::QuinticTrinomialExtensionField, PrimeCharacteristicRing};
use p3_koala_bear::KoalaBear;
use std::{
    borrow::{Borrow, BorrowMut},
    collections::BTreeMap,
};

type F = KoalaBear;
type EF = QuinticTrinomialExtensionField<KoalaBear>;

const CHUNK: u32 = 3;
/// The program's code, far from the data the calls touch.
const CODE: core::ops::Range<u64> = 0x20_0800..0x20_1000;

/// A sparse memory of dwords, each with the timestamp of its last access.
#[derive(Default)]
struct Memory(BTreeMap<u64, (u64, u32)>);

impl Memory {
    fn dword(&self, addr: u64) -> u64 {
        // Unwritten dwords hold a pattern of their address, so every byte is distinguishable.
        self.0
            .get(&addr)
            .map_or(addr.wrapping_mul(0x9e37_79b9_7f4a_7c15), |e| e.0)
    }

    fn read(&mut self, addr: u64, ts: u32) -> MemoryReadRecord {
        let value = self.dword(addr);
        let prev_ts = self.0.get(&addr).map_or(0, |e| e.1);
        self.0.insert(addr, (value, ts));
        MemoryReadRecord {
            value,
            chunk: CHUNK,
            timestamp: ts,
            prev_chunk: CHUNK,
            prev_timestamp: prev_ts,
        }
    }

    fn write(&mut self, addr: u64, value: u64, ts: u32) -> MemoryWriteRecord {
        let prev_value = self.dword(addr);
        let prev_ts = self.0.get(&addr).map_or(0, |e| e.1);
        self.0.insert(addr, (value, ts));
        MemoryWriteRecord {
            value,
            chunk: CHUNK,
            timestamp: ts,
            prev_value,
            prev_chunk: CHUNK,
            prev_timestamp: prev_ts,
        }
    }

    fn byte(&self, addr: u64) -> u8 {
        self.dword(addr & !7).to_le_bytes()[(addr & 7) as usize]
    }
}

/// One call at `clk`, as the account says: the source bytes as they were before the call, then
/// every destination byte.
fn call(
    mem: &mut Memory,
    clk: u32,
    is_copy: bool,
    dst: u64,
    arg2: u64,
    len: u64,
) -> MemoryCopyEvent {
    let expected: Vec<u8> = (0..len)
        .map(|t| {
            if is_copy {
                mem.byte(arg2 + t)
            } else {
                arg2 as u8
            }
        })
        .collect();
    let len_record = MemoryReadRecord {
        value: len,
        chunk: CHUNK,
        timestamp: clk,
        prev_chunk: CHUNK,
        prev_timestamp: clk.saturating_sub(7),
    };
    let g = CopyGeometry::new(dst, arg2, len);
    let reads = if is_copy {
        (0..=g.dst_dwords)
            .map(|r| g.reads(r).then(|| mem.read(g.src_dword + 8 * r, clk)))
            .collect()
    } else {
        Vec::new()
    };
    let mut writes = Vec::new();
    for i in 0..g.dst_dwords {
        let dword = g.dst_dword + 8 * i;
        let mut bytes = mem.dword(dword).to_le_bytes();
        for (j, byte) in bytes.iter_mut().enumerate() {
            let addr = dword + j as u64;
            if (dst..dst + len).contains(&addr) {
                *byte = expected[(addr - dst) as usize];
            }
        }
        writes.push(mem.write(dword, u64::from_le_bytes(bytes), clk + 1));
    }
    for (t, &b) in expected.iter().enumerate() {
        assert_eq!(mem.byte(dst + t as u64), b, "the account itself");
    }
    MemoryCopyEvent {
        chunk: CHUNK,
        clk,
        is_copy,
        dst,
        arg2,
        len_record,
        reads,
        writes,
    }
}

/// The calls' rows, padded with zero rows to a power of two (at least two).
fn trace(events: &[MemoryCopyEvent]) -> Vec<Vec<F>> {
    let chip = MemoryCopyChip::<F>::default();
    let mut rows = Vec::new();
    for event in events {
        let mut values = vec![F::ZERO; event.rows() * NUM_MEMORY_COPY_COLS];
        chip.event_to_rows(event, &CODE, &mut values, &mut Vec::new());
        rows.extend(values.chunks(NUM_MEMORY_COPY_COLS).map(<[F]>::to_vec));
    }
    let height = rows.len().next_power_of_two().max(2);
    rows.resize(height, vec![F::ZERO; NUM_MEMORY_COPY_COLS]);
    rows
}

/// The constraints the AIR reports violated, on every pair of adjacent rows.
fn failures(rows: &[Vec<F>]) -> Vec<String> {
    let dummy = [F::ZERO];
    let mut out = Vec::new();
    for i in 0..rows.len() {
        let next = &rows[(i + 1) % rows.len()];
        let mut folder = DebugConstraintFolder::<F, EF> {
            preprocessed: RowWindow::from_two_rows(&dummy, &dummy),
            main: RowWindow::from_two_rows(&rows[i], next),
            is_first_row: F::from_bool(i == 0),
            is_last_row: F::from_bool(i + 1 == rows.len()),
            is_transition: F::from_bool(i + 1 != rows.len()),
            public_values: &[],
            failures: Vec::new(),
            scopes: Vec::new(),
            constraint_count: 0,
        };
        MemoryCopyChip::<F>::default().eval(&mut folder);
        out.extend(
            folder
                .failures
                .iter()
                .map(|(scopes, failure)| format!("row {i}: {scopes:?} {failure:?}")),
        );
    }
    out
}

fn cols(row: &mut [F]) -> &mut MemoryCopyCols<F> {
    row.borrow_mut()
}

fn read_cols(row: &[F]) -> &MemoryCopyCols<F> {
    row.borrow()
}

const DST: u64 = 0x4_0000;
const SRC: u64 = 0x5_fff0;

/// Every destination and source offset, at lengths from one byte to past a few dwords, and a
/// source that crosses into the next 64 KiB: MEMCPY and MEMSET each.
#[test]
fn every_offset_and_length_satisfies_the_air() {
    for dst_off in 0..8 {
        for src_off in 0..8 {
            let mut mem = Memory::default();
            let mut events = Vec::new();
            let mut clk = 100;
            for len in (1..=40).chain([63, 64, 65, 200]) {
                events.push(call(&mut mem, clk, true, DST + dst_off, SRC + src_off, len));
                clk += 4;
                events.push(call(
                    &mut mem,
                    clk,
                    false,
                    DST + 0x1000 + dst_off,
                    0xa5,
                    len,
                ));
                clk += 4;
            }
            let f = failures(&trace(&events));
            assert!(f.is_empty(), "dst +{dst_off} src +{src_off}: {f:#?}");
        }
    }
}

/// The longest call, and a destination dword that carries into the next 64 KiB.
#[test]
fn the_longest_call_and_a_carry_satisfy_the_air() {
    let mut mem = Memory::default();
    let events = vec![
        call(&mut mem, 40, true, 0x6_fff3, 0x8_0005, 2048),
        call(&mut mem, 44, false, 0x7_fff9, 0, 2048),
    ];
    let f = failures(&trace(&events));
    assert!(f.is_empty(), "{f:#?}");
}

/// Overlapping ranges, both ways: every read comes first, so the result is `memmove`'s.
#[test]
fn overlapping_ranges_copy_as_memmove() {
    let mut mem = Memory::default();
    let before: Vec<u8> = (0..300).map(|t| mem.byte(DST + t)).collect();
    let forward = call(&mut mem, 20, true, DST + 13, DST + 2, 250);
    for t in 0..250 {
        assert_eq!(mem.byte(DST + 13 + t), before[2 + t as usize]);
    }
    let backward = call(&mut mem, 24, true, DST + 1, DST + 40, 100);
    let f = failures(&trace(&[forward, backward]));
    assert!(f.is_empty(), "{f:#?}");
}

/// A trace that lies about one thing fails the AIR: each case changes one column (or a few that
/// travel together) of an honest trace.
#[test]
fn a_trace_that_lies_fails_the_air() {
    let mut mem = Memory::default();
    let events = vec![
        call(&mut mem, 60, true, DST + 3, SRC + 6, 37),
        call(&mut mem, 64, false, DST + 0x200 + 5, 0x3c, 21),
    ];
    let honest = trace(&events);
    assert!(failures(&honest).is_empty());
    let copy_rows = events[0].rows();

    type Lie = (&'static str, Box<dyn Fn(&mut Vec<Vec<F>>)>);
    let lies: Vec<Lie> = vec![
        (
            "a written byte",
            Box::new(|t| {
                cols(&mut t[2]).access.access.value[1] += F::ONE;
            }),
        ),
        (
            "a byte outside the range",
            Box::new(|t| {
                // The first data row's byte 0 lies before `dst + 3`: it keeps its value.
                let c = cols(&mut t[1]);
                c.access.access.value[0] = c.access.prev_value[0] + F::ONE;
            }),
        ),
        (
            "the mask",
            Box::new(|t| {
                cols(&mut t[1]).mask[2] = F::ONE;
            }),
        ),
        (
            "the start of the first data row",
            Box::new(|t| {
                let c = cols(&mut t[1]);
                c.start[3] = F::ZERO;
                c.start[2] = F::ONE;
            }),
        ),
        (
            "the shift",
            Box::new(move |t| {
                for r in t.iter_mut().take(copy_rows) {
                    let c = cols(r);
                    c.shift[3] = F::ZERO;
                    c.shift[4] = F::ONE;
                }
            }),
        ),
        (
            "the bytes remaining",
            Box::new(|t| {
                cols(&mut t[2]).remaining += F::ONE;
            }),
        ),
        (
            "an early end",
            Box::new(|t| {
                cols(&mut t[2]).is_last = F::ONE;
            }),
        ),
        (
            "a skipped read",
            Box::new(|t| {
                cols(&mut t[3]).reads = F::ZERO;
            }),
        ),
        (
            "the source address",
            Box::new(|t| {
                cols(&mut t[0]).src_addr[0] += F::from_u8(8);
            }),
        ),
        (
            "the destination dword",
            Box::new(|t| {
                cols(&mut t[3]).addr[0] += F::from_u8(8);
            }),
        ),
        (
            "the fill byte",
            Box::new(move |t| {
                for r in t.iter_mut().skip(copy_rows).take(4) {
                    cols(r).fill += F::ONE;
                }
            }),
        ),
        (
            "the window's low half",
            Box::new(|t| {
                cols(&mut t[2]).lo[0] += F::ONE;
            }),
        ),
        (
            "MEMCPY told as MEMSET",
            Box::new(move |t| {
                for r in t.iter_mut().take(copy_rows) {
                    let c = cols(r);
                    c.is_copy = F::ZERO;
                    c.shift = [F::ZERO; 8];
                }
                cols(&mut t[0]).ctrl_copy = F::ZERO;
            }),
        ),
        (
            "a data row with no control row",
            Box::new(|t| {
                let c = cols(&mut t[0]);
                c.is_ctrl = F::ZERO;
            }),
        ),
        (
            "the length in a2's upper limb",
            Box::new(|t| {
                cols(&mut t[0]).access.prev_value[1] = F::ONE;
            }),
        ),
    ];
    for (name, lie) in lies {
        let mut t = honest.clone();
        lie(&mut t);
        assert!(
            !failures(&t).is_empty(),
            "{name}: the lie satisfies the AIR"
        );
    }
    // The flags of the honest trace, for the record.
    assert_eq!(read_cols(&honest[0]).is_ctrl, F::ONE);
    assert_eq!(read_cols(&honest[1]).is_first, F::ONE);
}

/// Pins the chip's constraint degree at the machine's 3, and prints its width and interaction
/// count for the cost model.
#[test]
fn the_air_stays_at_degree_three() {
    use crate::primitives::consts::MAX_NUM_PVS;
    use p3_air::BaseAir;
    use pico_mle_core::{
        air::symbolic::get_symbolic_builder_with_public_values, keygen::types::TraceWidth,
    };
    let chip = MemoryCopyChip::<F>::default();
    let common_main = BaseAir::<F>::width(&chip);
    let width = TraceWidth {
        preprocessed: None,
        cached_mains: vec![],
        common_main,
    };
    let builder = get_symbolic_builder_with_public_values::<F, _>(&chip, &width, MAX_NUM_PVS);
    let constraints = builder.constraints();
    assert_eq!(constraints.max_constraint_degree(), 3);
    println!(
        "MemoryCopy: {common_main} columns, {} interactions",
        constraints.interactions.len()
    );
}

/// `expr` on a row, with `next` its successor.
fn evaluate(
    expr: &pico_mle_core::air::symbolic::symbolic_expression::SymbolicExpression<F>,
    local: &[F],
    next: &[F],
) -> F {
    use pico_mle_core::air::symbolic::{
        symbolic_expression::SymbolicExpression, symbolic_variable::Entry,
    };
    let eval = |e: &SymbolicExpression<F>| evaluate(e, local, next);
    match expr {
        SymbolicExpression::Variable(v) => match v.entry {
            Entry::Main { offset: 0, .. } => local[v.index],
            Entry::Main { .. } => next[v.index],
            _ => F::ZERO,
        },
        SymbolicExpression::Constant(c) => *c,
        SymbolicExpression::IsFirstRow
        | SymbolicExpression::IsLastRow
        | SymbolicExpression::IsTransition => F::ZERO,
        SymbolicExpression::Add { x, y, .. } => eval(x) + eval(y),
        SymbolicExpression::Sub { x, y, .. } => eval(x) - eval(y),
        SymbolicExpression::Neg { x, .. } => -eval(x),
        SymbolicExpression::Mul { x, y, .. } => eval(x) * eval(y),
    }
}

/// The byte-table lookups the rows send that no row of the table serves: a U8Range pair past a
/// byte, a U16Range value past 2^16, a BitRange value past its bits. The AIR's other buses are the
/// end-to-end proof's.
fn unserved(rows: &[Vec<F>]) -> Vec<String> {
    use crate::{
        compiler::riscv::opcode::ByteOpcode, machine::lookup::LookupType,
        primitives::consts::MAX_NUM_PVS,
    };
    use p3_air::BaseAir;
    use p3_field::PrimeField64;
    use pico_mle_core::{
        air::symbolic::get_symbolic_builder_with_public_values, keygen::types::TraceWidth,
    };
    let chip = MemoryCopyChip::<F>::default();
    let width = TraceWidth {
        preprocessed: None,
        cached_mains: vec![],
        common_main: BaseAir::<F>::width(&chip),
    };
    let constraints =
        get_symbolic_builder_with_public_values(&chip, &width, MAX_NUM_PVS).constraints();
    let mut out = Vec::new();
    for (r, local) in rows.iter().enumerate() {
        let next = &rows[(r + 1) % rows.len()];
        for i in constraints
            .interactions
            .iter()
            .filter(|i| matches!(i.kind, LookupType::Byte))
        {
            if evaluate(&i.count, local, next) == F::ZERO {
                continue;
            }
            let m: Vec<u64> = i
                .message
                .iter()
                .map(|e| evaluate(e, local, next).as_canonical_u64())
                .collect();
            let served = match m[0] {
                op if op == ByteOpcode::U8Range as u64 => m[3] < 256 && m[4] < 256,
                op if op == ByteOpcode::U16Range as u64 => m[1] < 1 << 16,
                op if op == ByteOpcode::BitRange as u64 => m[3] <= 16 && m[1] < 1 << m[3],
                _ => true,
            };
            if !served {
                out.push(format!("row {r}: {m:?}"));
            }
        }
    }
    out
}

/// The honest traces' lookups are all served: the checks below are the ones that object.
#[test]
fn an_honest_trace_sends_only_served_lookups() {
    let mut mem = Memory::default();
    let events = vec![
        call(&mut mem, 60, true, DST + 3, SRC + 6, 37),
        call(&mut mem, 64, false, DST + 0x200 + 5, 0xff, 2048),
        call(&mut mem, 68, true, 0x6_fffd, 0x7_fff1, 2048),
    ];
    let t = trace(&events);
    assert!(failures(&t).is_empty());
    let u = unserved(&t);
    assert!(u.is_empty(), "{u:#?}");
}

/// A call of more than `MEMORY_COPY_MAX_BYTES` bytes satisfies the AIR, row for row, but its
/// length check names a value the BitRange(11) table does not hold.
#[test]
fn a_call_past_the_most_bytes_is_not_served() {
    let mut mem = Memory::default();
    let t = trace(&[call(&mut mem, 60, true, DST + 1, SRC, 2049)]);
    assert!(failures(&t).is_empty());
    assert!(!unserved(&t).is_empty(), "a 2049-byte call is served");
}

/// A control row with no data row after it: a call of no bytes.
#[test]
fn a_call_of_no_bytes_fails_the_air() {
    let mut mem = Memory::default();
    let mut t = trace(&[call(&mut mem, 60, false, DST, 7, 16)]);
    for row in t.iter_mut().skip(1) {
        row.fill(F::ZERO);
    }
    let c = cols(&mut t[0]);
    c.access.prev_value[0] = F::ZERO;
    c.access.access.value[0] = F::ZERO;
    assert!(!failures(&t).is_empty() || !unserved(&t).is_empty());
    assert!(
        !failures(&t).is_empty(),
        "a call of no bytes satisfies the AIR"
    );
}

/// MEMSET's fill is a byte: a wider `a1` written through every row consistently is refused by the
/// fill's U8 check alone.
#[test]
fn a_memset_of_more_than_a_byte_is_not_served() {
    let mut mem = Memory::default();
    let event = call(&mut mem, 60, false, DST, 0x55, 24);
    let mut t = trace(&[event]);
    let wide = F::from_u16(0x155);
    let rows = t
        .iter()
        .take_while(|r| read_cols(r).is_ctrl + read_cols(r).is_data == F::ONE)
        .count();
    for row in t.iter_mut().take(rows) {
        let c = cols(row);
        c.fill = wide;
        if c.is_ctrl == F::ONE {
            c.arg2[0] = wide;
            continue;
        }
        // The written limbs as the AIR computes them with the wider fill.
        for l in 0..4 {
            c.access.access.value[l] = wide + wide * F::from_u16(256);
        }
    }
    assert!(failures(&t).is_empty(), "{:#?}", failures(&t));
    assert!(!unserved(&t).is_empty(), "a fill of 0x155 is served");
}

/// A call whose range meets the code fails, at either end; one that ends at the code's start or
/// starts at its end does not.
#[test]
fn a_call_into_the_code_fails_the_air() {
    let off = [
        (CODE.start - 40, 40),
        (CODE.end, 30),
        (CODE.start - 2048, 2048),
    ];
    for (dst, len) in off {
        let mut mem = Memory::default();
        let t = trace(&[call(&mut mem, 60, true, dst, SRC, len)]);
        let f = failures(&t);
        assert!(
            f.is_empty() && unserved(&t).is_empty(),
            "0x{dst:x}+{len}: {f:#?}"
        );
    }
    let into = [
        (CODE.start - 4, 16),
        (CODE.start + 8, 16),
        (CODE.end - 1, 16),
        (CODE.start - 100, 2048),
    ];
    for (dst, len) in into {
        let mut mem = Memory::default();
        let t = trace(&[call(&mut mem, 60, false, dst, 1, len)]);
        assert!(
            !failures(&t).is_empty() || !unserved(&t).is_empty(),
            "a call at 0x{dst:x}+{len} into the code is accepted"
        );
    }
}
