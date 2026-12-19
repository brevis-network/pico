//! MEMCPY and MEMSET: the guest's `memcpy` / `memset` of 16 bytes or more, proven in the chunk
//! that runs them.
//!
//! A call is one ECALL, whose message the Ecall chip sends to the syscall table as it does every
//! precompile's. This chip takes it in the same chunk, rather than `SyscallRiscv` passing it on to
//! a precompile chunk, so the call's memory accesses are the chunk's own: no window of the chunk
//! closes for it, and no cross-chunk event carries it. `MemoryUnaligned` is the same kind of chip,
//! fed by the Cpu chip's memory dispatch.
//!
//! A call is a control row and one data row per destination dword:
//! - the control row takes the syscall message, reads the byte count from `a2` (register 12) at
//!   `clk`, checks the bounds, and checks once that the written range misses the code;
//! - data row `i` writes the destination dword `i` at `clk + 1`, its bytes inside the range from
//!   the source (MEMCPY) or the fill byte (MEMSET), its bytes outside kept;
//! - every row of a MEMCPY call stands for one source dword, which it reads at `clk` when a source
//!   byte lies in it. A destination dword's bytes come from the sixteen of the previous row's
//!   source dword and this row's, at an offset (`shift`) fixed for the call.
//!
//! Every read comes before every write, so overlapping ranges copy as `memmove` does, and each
//! address is read at most once and written at most once, so the timestamps on each are strictly
//! increasing. The call's accesses and the ECALL's own (`a0`, `a1`, `t0`, at `clk + 1..=3`) touch
//! different addresses: registers 10, 11 and 5 against register 12 and dwords at or above `2^16`.

use std::marker::PhantomData;

pub mod columns;
pub mod constraints;
pub mod event;
pub mod traces;

#[cfg(test)]
mod tests;

/// The chip for MEMCPY and MEMSET calls.
#[derive(Default)]
pub struct MemoryCopyChip<F>(PhantomData<F>);
