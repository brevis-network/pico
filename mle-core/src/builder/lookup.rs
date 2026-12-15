//! Lookup message-builder traits.
//!
//! `LookupBuilder` is a supertrait of `ChipBuilder`. Builders that only check constraints,
//! such as the VM's debug constraint folder, opt out of collecting lookup messages through
//! `EmptyLookupBuilder`. The blanket implementation and the implementation for Plonky3's
//! `FilteredAirBuilder` live here to satisfy Rust's orphan rules.

use p3_air::{AirBuilder, FilteredAirBuilder};

/// message builder for the chips.
pub trait LookupBuilder<M> {
    fn looking(&mut self, message: M);

    fn looked(&mut self, message: M);
}

/// A message builder for which sending and receiving messages is a no-op.
pub trait EmptyLookupBuilder: AirBuilder {}

impl<AB: EmptyLookupBuilder, M> LookupBuilder<M> for AB {
    fn looking(&mut self, _message: M) {}

    fn looked(&mut self, _message: M) {}
}

impl<AB: AirBuilder> EmptyLookupBuilder for FilteredAirBuilder<'_, AB> {}
