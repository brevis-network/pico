//! AOT Emulator Implementation
//!
//! This module provides the core AotEmulatorCore struct for executing AOT-compiled
//! RISC-V programs. It combines AOT-compiled blocks with an interpreter fallback
//! for dynamic code paths.
//!
//! # Usage Pattern
//!
//! AOT dispatch logic is generated into a separate crate which provides
//! extension traits for execution (e.g. `run()` and `next_state_batch()`).

mod chunk;
mod constants;
mod instructions_base;
mod instructions_no_count;
mod memory;
mod memory_copy;
mod recorder;
mod registers;
mod replay;
mod sink;
mod snapshot;
mod state;
mod types;
mod unconstrained;

pub use recorder::Recorder;
pub(crate) use recorder::RecordingRun;
pub use sink::{AotSink, EmittedChunk, RecordingAotSink};
pub use state::AotEmulatorCore;
