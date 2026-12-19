//! The guest heap allocator takes freed blocks back: the heap guest
//! (`vm/examples/patch-testing/guests/heap`) allocates more than the heap holds, freeing as it
//! goes, and runs out of heap on an allocator that never reuses a block. Emulated as proving does,
//! so its checks run under the same memory rules.

use super::fixture::HEAP_ELF;
use crate::{Prover, Stdin};

#[test]
fn a_guest_that_frees_as_it_goes_allocates_more_than_the_heap() {
    let execution = Prover::builder(HEAP_ELF)
        .execute_chunked(Stdin::default())
        .unwrap_or_else(|e| panic!("the heap guest did not run to a successful halt: {e}"));
    assert!(!execution.committed_bytes.is_empty());
}
