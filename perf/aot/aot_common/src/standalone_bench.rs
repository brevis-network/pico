//! Shared driver for the standalone AOT benchmarks.

use crate::{bench, AotRun};
use pico_aot_dispatch::AotEmulatorCore;
use pico_vm::{compiler::riscv::program::Program, emulator::opts::EmulatorOpts};
use std::{sync::Arc, time::Instant};

pub fn run_counts() -> (usize, usize) {
    bench::run_counts("AOT_ONLY_BENCH_WARMUP_RUNS", "AOT_ONLY_BENCH_RUNS")
}

pub fn print_program(program: &Program) {
    println!("Loaded program:");
    println!("  Entry point: {:#x}", program.pc_start);
    println!("  Instructions: {}", program.instructions.len());
    println!("  Memory size: {} words\n", program.memory_image.len());
}

pub fn run(
    target: &str,
    program: Arc<Program>,
    input_stream: &[Vec<u8>],
    warmup_runs: usize,
    bench_runs: usize,
) {
    let opts = EmulatorOpts::bench_riscv_ops();
    // Standalone timings include copying the inputs, constructing the emulator and dropping it.
    // The pipeline comparison times only the batch loop.
    measure(target, warmup_runs, bench_runs, || {
        let mut emu = AotEmulatorCore::new(program.clone(), input_stream.to_vec());
        let batch_count = bench::run_batches(|| emu.next_state_batch(opts));
        (emu.insn_count, batch_count)
    });
}

fn measure(
    target: &str,
    warmup_runs: usize,
    bench_runs: usize,
    mut run_once: impl FnMut() -> (u64, u32),
) {
    assert!(
        bench_runs > 0,
        "AOT_ONLY_BENCH_RUNS must be greater than zero"
    );
    if warmup_runs > 0 {
        println!("Warming up ({} run)...", warmup_runs);
    }
    for _ in 0..warmup_runs {
        run_once();
    }

    println!("\nRunning benchmarks...");
    let mut results = Vec::with_capacity(bench_runs);
    for i in 0..bench_runs {
        let start = Instant::now();
        let (insn_count, batch_count) = run_once();
        let duration = start.elapsed();
        results.push((insn_count, duration, batch_count));
        println!(
            "  Run {}: {} instructions, {} batches in {:?}",
            i + 1,
            insn_count,
            batch_count,
            duration
        );
        println!(
            "AOT_ONLY_BENCH target={target} run={} secs={:.6} cycles={} batches={} throughput_mcyc={:.2}",
            i + 1,
            duration.as_secs_f64(),
            insn_count,
            batch_count,
            insn_count as f64 / duration.as_secs_f64() / 1_000_000.0,
        );
    }

    // Assert consistency across runs
    let (first_insns, _, first_batches) = results[0];
    for (i, (insns, _, batches)) in results.iter().enumerate().skip(1) {
        assert_eq!(
            *insns,
            first_insns,
            "Instruction count mismatch in run {}: expected {}, got {}",
            i + 1,
            first_insns,
            insns
        );
        assert_eq!(
            *batches,
            first_batches,
            "Batch count mismatch in run {}: expected {}, got {}",
            i + 1,
            first_batches,
            batches
        );
    }

    // Calculate averages
    let avg_time = results.iter().map(|(_, t, _)| t.as_secs_f64()).sum::<f64>() / bench_runs as f64;
    let avg_throughput = first_insns as f64 / avg_time / 1_000_000.0;

    println!("\n✓ Execution completed successfully");
    println!("  Instructions: {}", first_insns);
    println!("  Batches: {}", first_batches);
    println!("  Avg Wall time: {:.3}s", avg_time);
    println!("  Avg Throughput: {:.2}M insn/s", avg_throughput);
    println!(
        "AOT_ONLY_SUMMARY target={target} avg_secs={:.6} cycles={} batches={} avg_throughput_mcyc={:.2}",
        avg_time,
        first_insns,
        first_batches,
        avg_throughput,
    );
}

#[cfg(test)]
mod tests {
    use super::measure;

    #[test]
    fn warmup_results_do_not_enter_the_consistency_check() {
        let mut runs = [(3, 1), (15, 2), (15, 2)].into_iter();
        measure("test", 1, 2, || runs.next().unwrap());
        assert!(runs.next().is_none());
    }

    #[test]
    #[should_panic(expected = "Instruction count mismatch in run 2: expected 15, got 16")]
    fn detects_instruction_count_changes() {
        let mut runs = [(15, 2), (16, 2)].into_iter();
        measure("test", 0, 2, || runs.next().unwrap());
    }

    #[test]
    #[should_panic(expected = "Batch count mismatch in run 2: expected 2, got 3")]
    fn detects_batch_count_changes() {
        let mut runs = [(15, 2), (15, 3)].into_iter();
        measure("test", 0, 2, || runs.next().unwrap());
    }
}
