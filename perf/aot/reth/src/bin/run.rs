//! Run the Reth program using AOT emulation (next_state_batch).

#[cfg(not(feature = "aot"))]
compile_error!(
    "This binary requires the 'aot' feature. Build with: cargo run --features aot --bin run"
);

#[cfg(feature = "aot")]
fn main() {
    use aot_common::standalone_bench;
    use reth_aot::{
        create_stdin, load_block_input, load_reth_elf, parse_block_arg, validate_block, Compiler,
        RiscvKBSC, SourceType,
    };

    let block_number = parse_block_arg();
    let (warmup_runs, bench_runs) = standalone_bench::run_counts();

    println!("Reth AOT Emulator");
    println!("=================\n");
    println!("Block number: {}\n", block_number);

    // Validate block input exists
    if let Err(e) = validate_block(block_number) {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }

    // Load ELF binary
    let elf_bytes = match load_reth_elf() {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("Error loading ELF: {}", e);
            std::process::exit(1);
        }
    };

    let compiler = Compiler::new(SourceType::RISCV, &elf_bytes).expect("Failed to create compiler");
    let program = compiler.compile();

    standalone_bench::print_program(&program);

    // Load block input
    let block_input = match load_block_input(block_number) {
        Ok(input) => input,
        Err(e) => {
            eprintln!("Error loading block input: {}", e);
            std::process::exit(1);
        }
    };

    println!("Block input size: {} bytes", block_input.len());
    println!("Warmup runs: {}", warmup_runs);
    println!("Benchmark runs: {}\n", bench_runs);

    let stdin = create_stdin::<RiscvKBSC>(&block_input).expect("Failed to create stdin");
    standalone_bench::run("reth", program, &stdin.inputs, warmup_runs, bench_runs);
}
