//! RISCV / recursion machines built on the MLE/WHIR backend.
//!
//! The `ChipBuilder` trait stack is implemented natively by the backend builders
//! (`SymbolicRapBuilder` in `air/symbolic`, `DebugConstraintBuilder` in `air/debug`).

/// AIR-trait wiring (preprocessed wrapper, `BaseAirWithPublicValues`, `PartitionedBaseAir`).
pub mod air;
pub mod apex;
#[cfg(not(target_os = "zkvm"))]
pub mod background;
pub mod combine;
// Compress prover: re-proves a complete combine root under the inner config at the compress
// preset — the final compression layer, the proof that is handed out.
pub mod compress;
pub mod convert;
pub mod deferred;
// Embed prover: re-proves the compress proof under the outer BN254-hashed config.
#[cfg(feature = "multi-field-transcript")]
pub mod embed;
pub mod exe;
pub mod global_logup;
// How a chunk's Global table is kept between its proof and its group proof.
pub mod global_logup_nodes;
mod packed_rows;
pub mod recursion;
pub mod riscv;
pub mod shape;
// The fixed oracle: a chunk's device traces held to the host's under one per-air table.
pub mod trace_oracle;
// Needs `pico-verifier/codec`, which a guest build leaves out.
#[cfg(not(target_os = "zkvm"))]
pub mod vk_bundle;
pub mod vk_map;

/// The run the recursion pk caches (convert and combine, every card) tag the device keys they add
/// with. A run a card ran out of memory in drops the keys it added, so its drain should leave the
/// cards' pools where the run found them. Keys of earlier runs that the run's LRU evicted are not
/// credited back, so they can mask that much of a leak.
pub static PK_CACHE_RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
// Wrap artifact builder: embed proof -> gnark constraints + witness.
#[cfg(feature = "multi-field-transcript")]
pub mod wrap;
