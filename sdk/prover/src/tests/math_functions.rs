//! The C math functions that return a second value through a pointer, `frexp`, `modf`, `sincos`,
//! `remquo`, `lgamma_r` and their `f32` forms, run in the emulator. The guest
//! (`vm/examples/patch-testing/guests/math-functions`) calls each through its libc prototype and
//! exits with the number of the first one whose returned or written value is wrong, which the
//! emulator reports as an abnormal termination.

use super::fixture::{MATH_FUNCTIONS_ELF, SMALL_LOG_STACKED_HEIGHT};
use crate::{Prover, Stdin};

#[test]
fn math_functions_write_their_second_result_through_the_pointer() {
    let prover = Prover::builder(MATH_FUNCTIONS_ELF)
        .log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
        .build()
        .expect("prover");
    let execution = prover
        .execute(Stdin::new())
        .unwrap_or_else(|e| panic!("a math function fails: {e}"));
    assert!(execution.committed_bytes.is_empty());
}
