//! Run the Fibonacci program using AOT emulation (next_state_batch).

#[cfg(not(feature = "aot"))]
compile_error!(
    "This binary requires the 'aot' feature. Build with: cargo run --features aot --bin run"
);

#[cfg(feature = "aot")]
fn main() {
    use aot::{build_stdin, load_elf_bytes, Compiler, SourceType, INPUT_VALUE};
    use aot_common::standalone_bench;

    let (warmup_runs, bench_runs) = standalone_bench::run_counts();

    println!("Fibonacci AOT Emulator");
    println!("=====================\n");

    let elf_bytes = load_elf_bytes();
    let compiler =
        Compiler::new(SourceType::RISCV, &elf_bytes).expect("Failed to create RISC-V compiler");
    let program = compiler.compile();

    standalone_bench::print_program(&program);
    println!("Input: n = {}", INPUT_VALUE);
    println!("Warmup runs: {}", warmup_runs);
    println!("Benchmark runs: {}\n", bench_runs);

    let stdin = build_stdin(INPUT_VALUE);
    standalone_bench::run("fibonacci", program, &stdin.inputs, warmup_runs, bench_runs);
}
