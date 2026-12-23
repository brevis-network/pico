//! Shared emulation, constraint counting and CUDA stream helpers for chip tests.

#[cfg(feature = "cuda")]
use crate::cuda_adaptor::resource_pool::{
    mem_pool::create_ctx,
    stream_pool::{create_stream, get_global_stream_pool},
};
use crate::{
    compiler::riscv::{
        compiler::{Compiler, SourceType},
        program::Program,
    },
    configs::stark_config::KoalaBearPoseidon2,
    emulator::{
        opts::{EmulatorOpts, ReplayWorkers, SnapshotMainMode},
        riscv::{
            emulator::RiscvEmulator, public_values::RecordFinalPvsState, record::EmulationRecord,
            record_slots::hold_records_unbounded,
        },
        stdin::EmulatorStdin,
    },
};
#[cfg(feature = "cuda")]
use cudart::stream::CudaStream;
use p3_koala_bear::KoalaBear;
use std::sync::Arc;

/// Run emulation and return all records.
pub(crate) fn test_rv64_emulate(
    program: Arc<Program>,
    stdin: EmulatorStdin,
) -> Vec<crate::emulator::riscv::record::EmulationRecord> {
    test_rv64_emulate_with_opts(program, stdin, EmulatorOpts::default())
}

/// Run emulation with custom opts and return all records.
pub(crate) fn test_rv64_emulate_with_opts(
    program: Arc<Program>,
    stdin: EmulatorStdin,
    opts: EmulatorOpts,
) -> Vec<crate::emulator::riscv::record::EmulationRecord> {
    println!("Setting up emulator (chunk_size={})", opts.chunk_size);
    let final_pvs_state = Arc::new(RecordFinalPvsState::default());
    let mut emulator =
        RiscvEmulator::new_single::<KoalaBear>(program.clone(), final_pvs_state, opts);

    emulator.write_stdin(&stdin);

    println!("Emulating");
    let mut all_records = vec![];
    loop {
        let report = emulator
            .emulate_batch(&mut |record| {
                all_records.push(record);
            })
            .unwrap();
        if report.done {
            break;
        }
    }

    all_records
}

/// Every record of the fib guest's run on `n = 10` in 2048-cycle chunks, in emission order: a few
/// CPU chunks with branches, loads, stores and the ECALLs a guest makes to commit and halt.
pub(crate) fn fib_records() -> Vec<EmulationRecord> {
    const FIB_ELF: &[u8] = include_bytes!("../compiler/test_elf/fib-elf");
    let program = Compiler::new(SourceType::RISCV, FIB_ELF)
        .expect("parse the fib ELF")
        .compile();
    let mut stdin = EmulatorStdin::new_builder::<KoalaBearPoseidon2>();
    stdin.write(&10u32);
    let opts = EmulatorOpts {
        chunk_size: 2048,
        chunk_batch_size: 1,
        max_cycles: Some(1 << 32),
        cycle_tracker: false,
        cost_estimator: false,
        snapshot_main: SnapshotMainMode::Interpreter,
        replay_workers: ReplayWorkers::Interpreter,
        ladder_fit: false,
    };
    hold_records_unbounded();
    let final_pvs_state = Arc::new(RecordFinalPvsState::default());
    let mut emulator = RiscvEmulator::new_single::<KoalaBear>(program, final_pvs_state, opts);
    emulator.write_stdin(&stdin.finalize());
    let mut records = Vec::new();
    while !emulator
        .emulate_batch(&mut |record| records.push(record))
        .expect("fib")
        .done
    {}
    records
}

#[cfg(feature = "cuda")]
pub(crate) fn init_test_stream() -> &'static CudaStream {
    create_ctx(0);
    create_stream(0);
    let sync_stream = get_global_stream_pool(0);
    &sync_stream.0
}

/// Number of constraint-DAG nodes reachable from an AIR's constraint roots. This is the zerocheck
/// rule count the MLE keygen derives: one rule per node in the sub-edge closure of
/// `constraint_idx`, leaves (variables, constants, selectors) included, interaction-only nodes
/// excluded. Pinning it in a unit test localises any change in constraint expression shape.
// Its one user proves on the CPU engine and is compiled out under `cuda`.
#[cfg_attr(feature = "cuda", allow(dead_code))]
pub(crate) fn reachable_constraint_nodes<F: p3_field::Field>(
    dag: &pico_mle_core::air::symbolic::SymbolicExpressionDag<F>,
) -> usize {
    use pico_mle_core::air::symbolic::SymbolicExpressionNode;

    let mut seen = vec![false; dag.nodes.len()];
    let mut stack = dag.constraint_idx.clone();
    let mut count = 0;
    while let Some(idx) = stack.pop() {
        if seen[idx] {
            continue;
        }
        seen[idx] = true;
        count += 1;
        match &dag.nodes[idx] {
            SymbolicExpressionNode::Add {
                left_idx,
                right_idx,
                ..
            }
            | SymbolicExpressionNode::Sub {
                left_idx,
                right_idx,
                ..
            }
            | SymbolicExpressionNode::Mul {
                left_idx,
                right_idx,
                ..
            } => {
                stack.push(*left_idx);
                stack.push(*right_idx);
            }
            SymbolicExpressionNode::Neg { idx: child, .. } => stack.push(*child),
            SymbolicExpressionNode::Variable(_)
            | SymbolicExpressionNode::IsFirstRow
            | SymbolicExpressionNode::IsLastRow
            | SymbolicExpressionNode::IsTransition
            | SymbolicExpressionNode::Constant(_) => {}
        }
    }
    count
}
