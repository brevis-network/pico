//! Benchmark the full snapshot pipeline with the AOT snapshot-main enabled.

#[cfg(not(feature = "aot"))]
compile_error!(
    "This binary requires the 'aot' feature. Build with: cargo run --features aot --bin pipeline_bench"
);

use reth_aot::{
    aot_snapshot_opts, build_witness, load_block_input, load_reth_elf, parse_block_arg,
    register_aot, run_aot_only_benchmark, run_pipeline_benchmark, validate_block,
};

use aot_common::pipeline_bench::{self, AOT_ONLY_LABEL, PIPELINE_LABEL};

const TARGET: &str = "reth";

fn main() {
    let block_number = parse_block_arg();
    let (warmup_runs, bench_runs) = pipeline_bench::run_counts();

    println!("Reth Snapshot Pipeline Benchmark");
    println!("===============================\n");
    println!("Mode: AOT snapshot-main");
    println!("Block number: {}", block_number);
    println!("Warmup runs: {}", warmup_runs);
    println!("Benchmark runs: {}", bench_runs);

    if let Err(err) = validate_block(block_number) {
        eprintln!("Error: {}", err);
        std::process::exit(1);
    }

    let elf_bytes = load_reth_elf().expect("Failed to load reth ELF");
    let block_input = load_block_input(block_number).expect("Failed to load block input");
    let opts = aot_snapshot_opts();
    println!(
        "Opts: chunk_size={}, chunk_batch_size={}, num_threads={}",
        opts.chunk_size,
        opts.chunk_batch_size,
        std::env::var("NUM_THREADS").unwrap_or_else(|_| "1".to_string()),
    );
    println!("Block input size: {} bytes", block_input.len());

    let witness = build_witness(&elf_bytes, opts, &block_input);
    let program = witness
        .program
        .as_ref()
        .expect("witness.program not set")
        .clone();
    let input_stream = witness
        .stdin
        .as_ref()
        .expect("witness.stdin not set")
        .inputs
        .to_vec();
    if let Err(err) = register_aot() {
        panic!("register the generated AOT program: {err}");
    }

    println!("\nAOT-only timed runs:");
    let aot_only_results = run_aot_only_benchmark(
        AOT_ONLY_LABEL,
        program,
        &input_stream,
        opts,
        warmup_runs,
        bench_runs,
    );
    pipeline_bench::print_aot_only_runs(TARGET, &aot_only_results);

    println!("\nFull pipeline timed runs:");
    let results = run_pipeline_benchmark(PIPELINE_LABEL, &witness, warmup_runs, bench_runs);
    pipeline_bench::report_pipeline(TARGET, &aot_only_results, &results);
}
