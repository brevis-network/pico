//! The crate's own gates.
//!
//! In-crate rather than under `tests/` on purpose: the comparison against the direct machine path
//! needs the payload a [`crate::Proof`] deliberately does not expose, and the environment contract
//! is a claim about private fields.

mod act4;
#[cfg(feature = "aot")]
mod aot;
#[cfg(feature = "aot-build")]
mod aot_library;
mod assembled;
mod chain;
mod chunks;
mod committed;
mod compress;
mod coprocessor;
mod cost;
mod deferred;
mod emulation_abort;
mod environment;
#[cfg(feature = "multi-field-transcript")]
mod evm;
mod execute;
mod exit_code;
mod export;
mod fixture;
#[cfg(feature = "cuda")]
mod gpu;
mod heap;
mod math_functions;
mod memory_functions;
mod options;
mod pipeline;
mod poseidon2;
mod precompiles;
mod program_id;
mod pure;
mod scratch;
mod standard_io;
mod whitelist;
