//! `estimate_cost`: per-AIR rows from an emulation, split into the three components; and
//! `execute_with_cost`, which reports it with `execute_chunked`'s run from one emulation.

use pico_vm::mle::machine::riscv::air_name;

use super::fixture::{
    assert_same_run, small_builder, FIB_ELF, N, POSEIDON2_ELF, SMALL_CHUNK,
    SMALL_LOG_STACKED_HEIGHT,
};
use crate::{CostComponent, ProveError, Prover, Stdin};

/// Calls the BN254 base-field precompiles.
const BN254_FP_ELF: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../perf/bench_data/rv64/bn254-fp-elf"
));

#[test]
fn fib_costs_the_instruction_set_and_the_system_tables() {
    let builder = small_builder().chunk_size(SMALL_CHUNK);
    let cost = builder.estimate_cost(Stdin::from(&N)).expect("estimate");
    let execution = builder.execute_chunked(Stdin::from(&N)).expect("execute");
    assert_eq!(cost.cycles, execution.cycles);
    assert!(cost.records > 1, "{} record(s)", cost.records);

    let rows = |name: &str| cost.chips.iter().find(|c| c.name == name).map(|c| c.rows);
    // The byte table is full in every record, the program table one row per instruction in each.
    assert_eq!(rows("Byte"), Some(cost.records as u64 * (1 << 17)));
    assert!(rows("Cpu").is_some_and(|n| n > 0));

    assert!(cost.cells(CostComponent::Rv64) > 0);
    assert!(cost.cells(CostComponent::System) > 0);
    assert_eq!(
        cost.total_cells(),
        [
            CostComponent::Rv64,
            CostComponent::Precompile,
            CostComponent::System
        ]
        .map(|c| cost.cells(c))
        .iter()
        .sum::<u64>()
    );
    for chip in &cost.chips {
        assert!(chip.width > 0, "{}: zero width", chip.name);
        assert_ne!(
            chip.component,
            CostComponent::Precompile,
            "fib calls no precompile, yet {} has {} rows",
            chip.name,
            chip.rows
        );
    }
}

#[test]
fn every_air_has_its_component() {
    use CostComponent::{Precompile, Rv64, System};
    let expected = [
        ("Add", Rv64),
        ("Sub", Rv64),
        ("Mul", Rv64),
        ("Bitwise", Rv64),
        ("LessThan", Rv64),
        ("ShiftLeft", Rv64),
        ("ShiftRight", Rv64),
        ("DivRem", Rv64),
        ("Addw", Rv64),
        ("Subw", Rv64),
        ("Cpu", Rv64),
        ("MemoryLocal", System),
        ("MemoryReadWrite", Rv64),
        ("SyscallRiscv", Precompile),
        ("Byte", System),
        ("Program", System),
        ("MemoryInitialize", System),
        ("MemoryFinalize", System),
        ("Global", System),
        ("KeccakPermute", Precompile),
        ("ShaExtend", Precompile),
        ("ShaExtendControl", Precompile),
        ("ShaCompress", Precompile),
        ("ShaCompressControl", Precompile),
        ("Uint256MulMod", Precompile),
        ("Secp256k1AddAssign", Precompile),
        ("Secp256k1DoubleAssign", Precompile),
        ("Secp256k1Decompress", Precompile),
        ("Secp256r1AddAssign", Precompile),
        ("Secp256r1DoubleAssign", Precompile),
        ("Secp256r1Decompress", Precompile),
        ("Bn254AddAssign", Precompile),
        ("Bn254DoubleAssign", Precompile),
        ("Bls12381AddAssign", Precompile),
        ("Bls12381DoubleAssign", Precompile),
        ("Bls12381Decompress", Precompile),
        ("Bn254FpOp", Precompile),
        ("Bn254Fp2AddSub", Precompile),
        ("Bn254Fp2Mul", Precompile),
        ("Bls381FpOp", Precompile),
        ("Bls381Fp2AddSub", Precompile),
        ("Bls381Fp2Mul", Precompile),
        ("Secp256k1FpOp", Precompile),
        ("SyscallPrecompile", Precompile),
        ("Ecall", Rv64),
        ("KeccakControl", Precompile),
        ("Poseidon2Permute", Precompile),
        ("EdAddAssign", Precompile),
        ("EdDecompress", Precompile),
        ("MemoryUnaligned", Rv64),
        ("KeccakTables", Precompile),
        ("Bls12381G2AddAssign", Precompile),
        ("Bls12381G2DoubleAssign", Precompile),
        ("Blake2bControl", Precompile),
        ("Blake2bRound", Precompile),
        ("MemoryCopy", Rv64),
    ];
    let actual: Vec<_> = (0..)
        .map_while(|id| Some((air_name(id)?, CostComponent::of_air(id))))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn a_precompile_guest_costs_its_precompile() {
    let cost = Prover::builder(POSEIDON2_ELF)
        .log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
        .estimate_cost(Stdin::from(&1u32))
        .expect("estimate");
    let permute = cost
        .chips
        .iter()
        .find(|c| c.name == "Poseidon2Permute")
        .expect("the Poseidon2 precompile is filled");
    assert_eq!(permute.component, CostComponent::Precompile);
    assert!(permute.rows > 0);
    assert!(cost.cells(CostComponent::Precompile) >= permute.cells());
}

/// `execute_with_cost` reports what `execute_chunked` and `estimate_cost` each report for the
/// same run, on the snapshot pipeline and on the serial path, for a guest that calls no precompile
/// and one that calls many; and the built prover's reports what the builder's does.
#[test]
fn execute_with_cost_reports_the_two_calls_from_one_emulation() {
    // bn254-fp still takes more than one chunk at the larger size, and runs in a fraction of the
    // time it takes at fib's, where each of many small records has its rows counted three times.
    for (guest, elf, stdin, chunk) in [
        ("fib", FIB_ELF, Stdin::from(&N), SMALL_CHUNK),
        (
            "bn254-fp",
            BN254_FP_ELF,
            Stdin::new(),
            1 << SMALL_LOG_STACKED_HEIGHT,
        ),
    ] {
        for serial in [false, true] {
            let at = format!("{guest}, serial {serial}");
            let builder = Prover::builder(elf)
                .log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
                .chunk_size(chunk);
            let builder = if serial {
                builder.serial_emulation()
            } else {
                builder
            };
            let (execution, cost) = builder
                .execute_with_cost(stdin.clone())
                .unwrap_or_else(|e| panic!("{at}: execute_with_cost: {e}"));
            assert!(execution.chunks > 1, "{at}: one chunk compares no boundary");
            assert_eq!(
                guest == "fib",
                execution.precompile_calls.is_empty(),
                "{at}: {:?}",
                execution.precompile_calls
            );
            let chunked = builder.execute_chunked(stdin.clone()).expect("execute");
            assert_same_run(&execution, &chunked);
            assert_eq!(
                execution.misaligned_accesses, chunked.misaligned_accesses,
                "{at}"
            );
            assert_eq!(
                cost,
                builder.estimate_cost(stdin.clone()).expect("estimate"),
                "{at}"
            );

            // The built prover runs the same code on its own options; once is enough, as keygen
            // is most of this test's time.
            if !serial {
                let prover = builder.build().expect("prover");
                let (from_prover, prover_cost) = prover
                    .execute_with_cost(stdin.clone())
                    .unwrap_or_else(|e| panic!("{at}: the prover's execute_with_cost: {e}"));
                assert_same_run(&from_prover, &execution);
                assert_eq!(prover_cost, cost, "{at}");
            }
        }
    }
}

/// An input element the caller's `Serialize` refused stops `execute_with_cost` before anything
/// is emulated, as it stops `execute_chunked`.
#[test]
fn execute_with_cost_reports_an_input_element_that_would_not_serialize() {
    struct Unserializable;

    impl serde::Serialize for Unserializable {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("this type cannot be encoded"))
        }
    }

    let mut stdin = Stdin::new();
    stdin.write(&Unserializable);
    let err = small_builder()
        .execute_with_cost(stdin)
        .expect_err("an unserializable element must stop the run");
    assert!(
        matches!(err, ProveError::InvalidInput { index: 0, .. }),
        "got {err}"
    );
}
