//! The `cuda` build's whitelist-mode runs through the GPU pipeline.
//!
//! Run on a GPU host with `cargo test --release -p pico-prover --features cuda -- --ignored
//! --test-threads=1 --nocapture tests::gpu`.

use super::fixture::{
    assert_is_fib_output, run_child, run_child_within, shipped_whitelist, AGGREGATOR_ELF, FIB_ELF,
    N, OTHER_ELF, POSEIDON2_ELF,
};
use crate::{prover::WHITELIST_LOG_STACKED_HEIGHT, Phase, ProveError, Prover, Stdin};

const CHILD_VAR: &str = "PICO_PROVER_GPU_POISON_CHILD";
const POISON_MARKER: &str = "[gpu] the prove after a failed one was refused as poisoned";

/// The poseidon2 guest reads its round count.
const POSEIDON2_ROUNDS: u32 = 1;

fn whitelist_prover(elf: &[u8]) -> Prover {
    let (map, root) = shipped_whitelist();
    Prover::builder(elf)
        .log_stacked_height(WHITELIST_LOG_STACKED_HEIGHT)
        .verify_keys(true)
        .vk_map(map)
        .trusted_vk_root(root)
        .build()
        .expect("whitelist prover")
}

/// Bytes in use on card 0, pool reservations included.
fn card0_used() -> usize {
    use pico_vm::mle::cuda_mle::runtime::{context::set_device, memory_manager::device_mem_info};
    set_device(0).expect("bind card 0");
    let (free, total) = device_mem_info();
    total - free
}

#[test]
#[ignore = "needs a GPU"]
fn the_gpu_root_verifies_and_binds_the_output() {
    let mut prover = whitelist_prover(FIB_ELF);
    let proof = prover.prove(Stdin::from(&N)).expect("GPU combine");
    assert!(matches!(proof.phase(), Phase::Combine));
    assert!(proof.binds_complete_execution());
    assert_eq!(proof.program_id(), prover.program_id());
    assert_is_fib_output(proof.committed().as_bytes(), N);
}

/// Full `2^23`-instruction chunks, the size a history slot is laid out for, prove with `CHUNK_SIZE`
/// unset, as a library caller has it. A reth block, because fib's chunks outgrow the whitelist's
/// `Add` shapes long before that.
#[test]
#[ignore = "needs a GPU"]
fn full_chunks_prove_with_chunk_size_unset() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../perf/bench_data/rv64");
    let elf = std::fs::read(format!("{dir}/reth-elf")).expect("reth ELF");
    let input = std::fs::read(format!("{dir}/reth-18884864.bin")).expect("reth block");
    let mut stdin = Stdin::new();
    stdin.write_bytes(&input);
    assert!(
        std::env::var_os("CHUNK_SIZE").is_none(),
        "CHUNK_SIZE would set the chunk size"
    );
    let mut prover = whitelist_prover(&elf);
    assert!(prover.chunk_size() > 1 << 22);
    let executed = prover.execute_chunked(stdin.clone()).expect("execute");
    assert!(executed.chunks > 1, "{} chunk(s)", executed.chunks);
    let proof = prover.prove(stdin).expect("GPU combine");
    assert!(proof.binds_complete_execution());
    assert_eq!(proof.committed().as_bytes(), executed.committed_bytes);
    // The proof reports the run the emulator reports. Its chunk proofs outnumber the execution
    // chunks by the deferred records.
    let chunk_proofs = proof.chunk_count().expect("a proved run counts its chunks");
    assert!(chunk_proofs > executed.chunks as usize);
    assert!(executed.misaligned_accesses > 0, "the count shows nothing");
    assert_eq!(
        proof.misaligned_accesses(),
        Some(executed.misaligned_accesses)
    );
}

/// `prove_to` past Compress takes the root from the pipeline too: the embed proof verifies, and
/// carries the run's output and its counts, as the compress proof of a run that stops there does.
/// Named to sort after the child-process tests: its prover keeps card memory in this process.
#[cfg(feature = "multi-field-transcript")]
#[test]
#[ignore = "needs a GPU"]
fn the_embed_proof_is_proved_from_the_pipelines_compress_proof() {
    let mut prover = whitelist_prover(FIB_ELF);
    let mut run = prover
        .prove_to_keeping_earlier(Stdin::from(&N), Phase::Embed)
        .expect("fib to embed");
    assert_eq!((prover.pipeline_runs(), prover.runs_proved()), (1, 0));
    let embed = run.pop().expect("the run's own proof is its last");
    let root = run.pop().expect("a run to embed goes past combine");
    assert!(run.is_empty(), "the pipeline hands back no RISC-V proof");
    assert_eq!(
        (root.phase(), embed.phase()),
        (Phase::Combine, Phase::Embed)
    );
    let compress = prover
        .prove_to(Stdin::from(&N), Phase::Compress)
        .expect("fib to compress");
    assert_eq!((prover.pipeline_runs(), prover.runs_proved()), (2, 0));
    for proof in [&root, &embed, &compress] {
        assert_is_fib_output(proof.committed().as_bytes(), N);
        // One execution chunk and the record of its memory events.
        assert_eq!(proof.chunk_count(), Some(2));
        assert_eq!(proof.misaligned_accesses(), Some(0));
    }
}

/// The interpreted AOT runtime, which a `cuda` build emulates with by default, runs the run the
/// VM's interpreter runs. On guests covering the runtime's precompile backends (BN254 and
/// BLS12-381 field and curve ops, secp256k1, keccak, SHA-256, poseidon2): the same execution
/// (bytes, cycles, chunks, precompile calls) and cost estimate. On three of them, both GPU roots
/// verify and bind the same bytes.
#[test]
#[ignore = "needs a GPU"]
fn the_interpreted_aot_runtime_matches_the_interpreter() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../perf/bench_data/rv64");
    let hello = || Stdin::from(&"hello world".to_string());
    let guests: [(&str, fn() -> Stdin, bool); 8] = [
        ("bn254-fp-elf", Stdin::new, true),
        ("bls12381-fp-elf", Stdin::new, true),
        ("k256-elf", Stdin::new, true),
        ("bn254-elf-ws-add-double", Stdin::new, false),
        ("bls12381-elf-ws-add-double-decompress", Stdin::new, false),
        ("tiny-keccak-elf", hello, false),
        ("sha2-elf", hello, false),
        ("coprocessor-elf", Stdin::new, false),
    ];
    for (guest, stdin, prove) in guests {
        let elf = std::fs::read(format!("{dir}/{guest}")).expect("guest ELF");
        let builder = |aot_runtime: bool| {
            let (map, root) = shipped_whitelist();
            Prover::builder(&elf)
                .log_stacked_height(WHITELIST_LOG_STACKED_HEIGHT)
                .verify_keys(true)
                .vk_map(map)
                .trusted_vk_root(root)
                .interpreted_aot_runtime(aot_runtime)
        };
        let (aot, plain) = (builder(true), builder(false));

        let executed = aot.execute_chunked(stdin()).expect("execute");
        let expected = plain.execute_chunked(stdin()).expect("execute");
        assert!(
            !executed.precompile_calls.is_empty(),
            "{guest}: no precompile"
        );
        assert_eq!(
            executed.committed_bytes, expected.committed_bytes,
            "{guest}"
        );
        assert_eq!(executed.cycles, expected.cycles, "{guest}");
        assert_eq!(executed.chunks, expected.chunks, "{guest}");
        assert_eq!(
            executed.precompile_calls, expected.precompile_calls,
            "{guest}"
        );
        assert_eq!(
            aot.estimate_cost(stdin()).expect("cost"),
            plain.estimate_cost(stdin()).expect("cost"),
            "{guest}"
        );
        println!("[gpu] {guest}: {:?}", executed.precompile_calls);
        if !prove {
            continue;
        }

        let proved = aot
            .build()
            .expect("whitelist prover")
            .prove(stdin())
            .expect("GPU combine, AOT runtime");
        let reference = plain
            .build()
            .expect("whitelist prover")
            .prove(stdin())
            .expect("GPU combine, interpreter");
        assert!(proved.binds_complete_execution());
        assert_eq!(
            proved.committed().as_bytes(),
            reference.committed().as_bytes()
        );
        assert_eq!(proved.committed().as_bytes(), executed.committed_bytes);
    }
}

/// History slots that would pin more than half the host, or a count other than the one this
/// process pinned, are refused before anything runs, so the process can still prove. Named to sort after the
/// child-process tests: its prover keeps card memory in this process.
#[test]
#[ignore = "needs a GPU"]
fn pinning_past_half_the_host_is_refused_up_front() {
    use std::num::NonZeroUsize;

    let (map, root) = shipped_whitelist();
    let mut prover = Prover::builder(FIB_ELF)
        .log_stacked_height(WHITELIST_LOG_STACKED_HEIGHT)
        .verify_keys(true)
        .vk_map(map)
        .trusted_vk_root(root)
        .gpu_event_pool_size(NonZeroUsize::new(1 << 20).unwrap())
        .build()
        .expect("whitelist prover");
    for _ in 0..2 {
        let err = prover
            .prove(Stdin::from(&N))
            .expect_err("a pool past half the host");
        assert!(
            matches!(&err, ProveError::Gpu(m) if m.contains("would pin")),
            "got {err}"
        );
    }

    // Once a prove has pinned the slots, a prover asking for another count is refused the same
    // way, and the process can still prove at the pinned count.
    let build = |slots: Option<NonZeroUsize>| {
        let (map, root) = shipped_whitelist();
        let builder = Prover::builder(FIB_ELF)
            .log_stacked_height(WHITELIST_LOG_STACKED_HEIGHT)
            .verify_keys(true)
            .vk_map(map)
            .trusted_vk_root(root);
        match slots {
            Some(n) => builder.gpu_event_pool_size(n),
            None => builder,
        }
        .build()
        .expect("whitelist prover")
    };
    let pinned = match pico_vm::emulator::riscv::record_slots::bound_in_force() {
        Ok(Some(pinned)) => pinned,
        _ => {
            let n = distributed_vm::mle::embed::default_event_pool_size();
            build(Some(n))
                .prove(Stdin::from(&N))
                .expect("a prove at the default count");
            n
        }
    };
    let other = pinned.checked_add(1).unwrap();
    for _ in 0..2 {
        let err = build(Some(other))
            .prove(Stdin::from(&N))
            .expect_err("another count than the pinned one");
        assert!(
            matches!(&err, ProveError::Gpu(m) if m.contains("already pinned")),
            "got {err}"
        );
    }
    build(Some(pinned))
        .prove(Stdin::from(&N))
        .expect("a prove at the pinned count");
}

/// A whitelist prover latches its cards' memory tier at build, so an execute before its first
/// prove splits records for that tier rather than locking in the default.
#[test]
#[ignore = "needs a GPU"]
fn build_latches_the_cards_memory_tier_before_any_execute() {
    use pico_vm::emulator::riscv::record::{get_prover_hardware_config, gpu_memory_tier_from_env};

    let prover = whitelist_prover(FIB_ELF);
    prover.execute_chunked(Stdin::from(&N)).expect("execute");
    let cards = distributed_vm::mle::embed::gpu_resources().expect("cards");
    let expected = gpu_memory_tier_from_env().unwrap_or(cards.memory_tier());
    println!("[gpu] {cards:?}: tier {expected:?}");
    assert_eq!(get_prover_hardware_config().tier(), expected);
}

const ESTIMATE_FIRST_VAR: &str = "PICO_PROVER_GPU_ESTIMATE_FIRST_CHILD";
const ESTIMATE_FIRST_MARKER: &str = "[gpu] estimate before build latched the cards' tier";

/// A builder's `estimate_cost` before `build` latches the cards' tier, not the default, and the
/// prover built after it proves. In a child process, so nothing earlier has latched a tier.
///
/// Named to sort before every in-process GPU test: a parent that has built a prover keeps its card
/// memory pool, and the child would run out of memory.
#[test]
#[ignore = "needs a GPU"]
fn an_estimate_before_build_latches_the_cards_tier() {
    use pico_vm::emulator::riscv::record::{get_prover_hardware_config, gpu_memory_tier_from_env};

    if std::env::var(ESTIMATE_FIRST_VAR).is_err() {
        run_child(
            "tests::gpu::an_estimate_before_build_latches_the_cards_tier",
            ESTIMATE_FIRST_MARKER,
            &[(ESTIMATE_FIRST_VAR, "1".to_string())],
        );
        return;
    }

    let (map, root) = shipped_whitelist();
    let builder = Prover::builder(FIB_ELF)
        .log_stacked_height(WHITELIST_LOG_STACKED_HEIGHT)
        .verify_keys(true)
        .vk_map(map)
        .trusted_vk_root(root);
    builder.estimate_cost(Stdin::from(&N)).expect("estimate");

    let cards = distributed_vm::mle::embed::gpu_resources().expect("cards");
    let expected = gpu_memory_tier_from_env().unwrap_or(cards.memory_tier());
    println!("[gpu] {cards:?}: tier {expected:?}");
    assert_eq!(get_prover_hardware_config().tier(), expected);

    let mut prover = builder.build().expect("whitelist prover");
    let proof = prover.prove(Stdin::from(&N)).expect("GPU combine");
    assert!(proof.binds_complete_execution());
    assert_is_fib_output(proof.committed().as_bytes(), N);
    println!("{ESTIMATE_FIRST_MARKER}");
}

const EXECUTE_FIRST_VAR: &str = "PICO_PROVER_GPU_EXECUTE_FIRST_CHILD";
const EXECUTE_FIRST_MARKER: &str = "[gpu] an execute before a GPU prove left its slots bounded";

/// Peak resident memory of this process, from `/proc/self/status`.
fn peak_rss_gib() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    let kib: f64 = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("VmHWM");
    kib / (1u64 << 20) as f64
}

/// An `execute`, whose emulation lifts the bound on records held only while it runs, does not
/// leave a later GPU prove in the same process unbounded: the prove pins its option's history
/// slots, and an execute after it leaves them bounding the next prove. In a child process, so no
/// earlier prove has pinned the slots.
#[test]
#[ignore = "needs a GPU"]
fn an_execute_before_a_gpu_prove_leaves_its_slots_bounded() {
    use std::num::NonZeroUsize;

    use pico_vm::emulator::riscv::record_slots::{bound_in_force, slots_outstanding};

    if std::env::var(EXECUTE_FIRST_VAR).is_err() {
        run_child(
            "tests::gpu::an_execute_before_a_gpu_prove_leaves_its_slots_bounded",
            EXECUTE_FIRST_MARKER,
            &[(EXECUTE_FIRST_VAR, "1".to_string())],
        );
        return;
    }

    const POOL: usize = 8;
    let (map, root) = shipped_whitelist();
    let builder = Prover::builder(FIB_ELF)
        .log_stacked_height(WHITELIST_LOG_STACKED_HEIGHT)
        .verify_keys(true)
        .vk_map(map)
        .trusted_vk_root(root)
        .gpu_event_pool_size(NonZeroUsize::new(POOL).unwrap());
    builder.execute_chunked(Stdin::from(&N)).expect("execute");
    // The emulation pinned nothing.
    assert_eq!(slots_outstanding(), None);

    let mut prover = builder.build().expect("whitelist prover");
    let proof = prover.prove(Stdin::from(&N)).expect("GPU combine");
    assert_is_fib_output(proof.committed().as_bytes(), N);
    assert_eq!(bound_in_force(), Ok(NonZeroUsize::new(POOL)));

    // The execute after the prove lifts the bound only while it runs.
    prover
        .execute_chunked(Stdin::from(&N))
        .expect("execute after the prove");
    assert_eq!(bound_in_force(), Ok(NonZeroUsize::new(POOL)));
    let again = prover.prove(Stdin::from(&N)).expect("second GPU combine");
    assert_is_fib_output(again.committed().as_bytes(), N);
    assert_eq!(slots_outstanding(), Some(0));

    let rss = peak_rss_gib();
    println!("[gpu] peak RSS {rss:.1} GiB with {POOL} history slots");
    assert!(rss < 64.0, "peak RSS {rss:.1} GiB");
    println!("{EXECUTE_FIRST_MARKER}");
}

/// One process proves A, then B, then A again: each root is for its own program, and the third
/// run does not hold more device memory than the first.
#[test]
#[ignore = "needs a GPU"]
fn switching_programs_rebuilds_the_machines_without_growing() {
    let mut a = whitelist_prover(FIB_ELF);
    let mut b = whitelist_prover(POSEIDON2_ELF);
    assert_ne!(a.program_id(), b.program_id());

    let first = a.prove(Stdin::from(&N)).expect("A");
    assert_eq!(first.program_id(), a.program_id());
    let after_first = card0_used();

    let second = b.prove(Stdin::from(&POSEIDON2_ROUNDS)).expect("B");
    assert_eq!(second.program_id(), b.program_id());
    let after_second = card0_used();

    let third = a.prove(Stdin::from(&N)).expect("A again");
    assert_eq!(third.program_id(), a.program_id());
    let after_third = card0_used();

    let mib = |b: usize| b >> 20;
    println!(
        "[gpu] card 0 used after A {} MiB, B {} MiB, A {} MiB",
        mib(after_first),
        mib(after_second),
        mib(after_third)
    );
    assert!(
        after_third <= after_first + (1 << 30),
        "card 0 grew by {} MiB over one switch and back",
        mib(after_third.saturating_sub(after_first))
    );
}

/// Card 0 proves with the riscv keys `build` made: the same program twice, another program with a
/// failing run in between (its keys still evicted and remade correctly), back to the first, a
/// batch `Phase::Riscv` prove on the shared machine before a GPU one, and a second prover of the
/// first program. Every proof verifies, and each run's card 0 proves on its prover's machine.
#[test]
#[ignore = "needs a GPU"]
fn the_gpu_run_reuses_the_provers_riscv_keys() {
    let mut fib = whitelist_prover(FIB_ELF);
    for _ in 0..2 {
        let proof = fib.prove(Stdin::from(&N)).expect("fib");
        assert_is_fib_output(proof.committed().as_bytes(), N);
        assert!(
            fib.card0_proves_on_own_riscv(),
            "card 0 adopts fib's machine"
        );
    }

    let mut poseidon2 = whitelist_prover(POSEIDON2_ELF);
    poseidon2
        .prove(Stdin::new())
        .expect_err("poseidon2 without its input");
    let proof = poseidon2
        .prove(Stdin::from(&POSEIDON2_ROUNDS))
        .expect("poseidon2 after a failing run");
    assert_eq!(proof.program_id(), poseidon2.program_id());
    assert!(poseidon2.card0_proves_on_own_riscv());

    let proof = fib.prove(Stdin::from(&N)).expect("fib again");
    assert_is_fib_output(proof.committed().as_bytes(), N);

    fib.prove_to(Stdin::from(&N), Phase::Riscv)
        .expect("a batch riscv prove on the shared machine");
    let proof = fib.prove(Stdin::from(&N)).expect("fib after a batch prove");
    assert_is_fib_output(proof.committed().as_bytes(), N);
    assert!(fib.card0_proves_on_own_riscv());

    // A second prover of the same program swaps card 0's machine for its own, and back.
    let mut fib_again = whitelist_prover(FIB_ELF);
    let proof = fib_again
        .prove(Stdin::from(&N))
        .expect("fib on a second prover");
    assert_is_fib_output(proof.committed().as_bytes(), N);
    assert!(fib_again.card0_proves_on_own_riscv());
    let proof = fib
        .prove(Stdin::from(&N))
        .expect("fib on the first prover again");
    assert_is_fib_output(proof.committed().as_bytes(), N);
    assert!(fib.card0_proves_on_own_riscv());
}

/// A pipeline failure that is not the guest's poisons the process: the next prove is refused with
/// a clear error rather than hanging or panicking on the leftover pipeline state. The failure is
/// `CORRUPT_MEMORY`'s tampered record, which no proof can close. Runs in a child process, since the
/// poisoning outlives the test.
#[test]
#[ignore = "needs a GPU"]
fn a_failed_gpu_prove_poisons_later_proves() {
    if std::env::var(CHILD_VAR).is_err() {
        run_child(
            "tests::gpu::a_failed_gpu_prove_poisons_later_proves",
            POISON_MARKER,
            &[
                (CHILD_VAR, "1".to_string()),
                ("CORRUPT_MEMORY", "1".to_string()),
            ],
        );
        return;
    }

    let mut aggregator = whitelist_prover(AGGREGATOR_ELF);
    let mut fib = whitelist_prover(FIB_ELF);
    let first = fib.prove(Stdin::from(&N)).expect_err("a tampered run");
    assert!(matches!(first, ProveError::Gpu(_)), "got {first}");

    let second = fib.prove(Stdin::from(&N)).expect_err("a poisoned process");
    assert!(matches!(second, ProveError::GpuPoisoned), "got {second}");

    // The aggregator is emulated ahead of the pipeline, and given no input that emulation fails:
    // the process is refused before it.
    let err = aggregator
        .prove_to(Stdin::new(), Phase::Compress)
        .expect_err("a poisoned process");
    assert!(matches!(err, ProveError::GpuPoisoned), "got {err}");
    #[cfg(feature = "multi-field-transcript")]
    {
        let err = aggregator
            .prove_evm(Stdin::new())
            .expect_err("a poisoned process");
        assert!(matches!(err, ProveError::GpuPoisoned), "got {err}");
    }
    assert_eq!(aggregator.pipeline_runs(), 0);
    println!("{POISON_MARKER}");
}

const GUEST_CHILD_VAR: &str = "PICO_PROVER_GPU_GUEST_FAILURE_CHILD";
const GUEST_MARKER: &str = "[gpu] a failing guest left the process able to prove";

/// A guest whose emulation fails is an ordinary error on the GPU path too: the run drains, every
/// history slot and pooled emulator memory comes back, and the next prove in the process works.
/// The same program on bad input, as a caller retrying with fixed input would see it, so the
/// resident machines and their per-run state carry over; then another program's failure. In a
/// child process, so no earlier test's slots or poisoning are in the way.
#[test]
#[ignore = "needs a GPU"]
fn a_failing_guest_leaves_the_process_able_to_prove() {
    use pico_vm::{
        emulator::riscv::{
            emulator::EmulationError, memory::memory_pool_free, record_slots::slots_outstanding,
        },
        mle::machine::riscv::EmulateError,
    };

    if std::env::var(GUEST_CHILD_VAR).is_err() {
        run_child(
            "tests::gpu::a_failing_guest_leaves_the_process_able_to_prove",
            GUEST_MARKER,
            &[(GUEST_CHILD_VAR, "1".to_string())],
        );
        return;
    }

    // Free emulator memories once the recyclers have put back what a run used: unchanged for a
    // second, and at least `at_least`.
    let settled_memory_pool = |at_least: usize| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut last = memory_pool_free();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            let now = memory_pool_free();
            if (now == last && now >= at_least) || std::time::Instant::now() > deadline {
                return now;
            }
            last = now;
        }
    };
    let assert_drained = |baseline: usize| {
        assert!(
            matches!(slots_outstanding(), None | Some(0)),
            "{:?} history slots still held",
            slots_outstanding()
        );
        let free = settled_memory_pool(baseline);
        assert!(free >= baseline, "{free} memories free, {baseline} before");
    };
    let mut fib = whitelist_prover(FIB_ELF);
    let proof = fib.prove(Stdin::from(&N)).expect("fib");
    assert_is_fib_output(proof.committed().as_bytes(), N);
    let baseline = settled_memory_pool(0);

    for _ in 0..2 {
        // Fib reads its input, and there is none.
        let err = fib.prove(Stdin::new()).expect_err("fib without its input");
        assert!(
            matches!(err, ProveError::Emulate(EmulateError::Emulation(_))),
            "got {err}"
        );
        assert_drained(baseline);
        let proof = fib.prove(Stdin::from(&N)).expect("fib after a failing run");
        assert_is_fib_output(proof.committed().as_bytes(), N);
    }

    // Another program, which halts with exit code 1 on fib's input.
    let mut failing = whitelist_prover(OTHER_ELF);
    let err = failing.prove(Stdin::from(&N)).expect_err("a failing guest");
    assert!(
        matches!(
            err,
            ProveError::Emulate(EmulateError::Emulation(
                EmulationError::AbnormalTermination(_)
            ))
        ),
        "got {err}"
    );
    assert_drained(baseline);
    let proof = fib
        .prove(Stdin::from(&N))
        .expect("fib after another guest failed");
    assert_is_fib_output(proof.committed().as_bytes(), N);
    println!("{GUEST_MARKER}");
}

const COMMIT_CHILD_VAR: &str = "PICO_PROVER_GPU_COMMIT_CHILD";
const COMMIT_MARKER: &str =
    "[gpu] a guest whose commits cannot be proved left the process able to prove";

/// A guest that commits a deferred digest no sub-proof backs, with nothing in its program to tell
/// before the pipeline starts, that commits a digest in part, or that commits an output digest of
/// zeros after another one, is stopped at the chunk that shows it: an ordinary error, no history
/// slot held, and the process proves again. A deferred digest whose words only reduce to zero is
/// one no sub-proof backs. The commit comes in the run's first chunk, and at the end of a run
/// several times as long as the history slots hold. Each case in a child process, to Compress and
/// to Wrap in turn.
#[cfg(feature = "multi-field-transcript")]
#[test]
#[ignore = "needs a GPU"]
fn a_guest_whose_commits_cannot_be_proved_leaves_the_process_able_to_prove() {
    use std::num::NonZeroUsize;

    use pico_vm::emulator::riscv::record_slots::slots_outstanding;

    use super::{
        assembled::{guest, whole, Step},
        fixture::{shipped_whitelist_builder, SMALL_CHUNK},
    };

    const SLOTS: usize = 4;
    let Ok(case) = std::env::var(COMMIT_CHILD_VAR) else {
        for case in [
            "whole short wrap",
            "whole long compress",
            "part short compress",
            "part long wrap",
            "unreduced short compress",
            "zeros long compress",
        ] {
            run_child_within(
                "tests::gpu::a_guest_whose_commits_cannot_be_proved_leaves_the_process_able_to_prove",
                COMMIT_MARKER,
                &[(COMMIT_CHILD_VAR, case.to_string())],
                std::time::Duration::from_secs(600),
            );
        }
        return;
    };

    let slots = NonZeroUsize::new(SLOTS).unwrap();
    // The field's order.
    const P: u32 = 0x7f00_0001;
    let digest = if case.contains("unreduced") {
        [P, 0, 0, 0, 0, 0, 0, 0]
    } else {
        [1, 2, 3, 4, 5, 6, 7, 8]
    };
    let (words, zeros) = (whole(digest), whole([0; 8]));
    let long = case.contains("long");
    let spin = Step::Spin(10 * SLOTS as u32 * SMALL_CHUNK);
    let steps = if case.contains("zeros") {
        vec![Step::CommitOutput(&words), spin, Step::CommitOutput(&zeros)]
    } else {
        let commit = Step::CommitDeferred(if case.contains("part") {
            &words[..5]
        } else {
            &words
        });
        if long {
            vec![spin, commit]
        } else {
            vec![commit, Step::Spin(1)]
        }
    };
    let elf = guest(&steps);
    let builder = Prover::builder(&elf)
        .shipped_whitelist()
        .chunk_size(SMALL_CHUNK)
        .gpu_event_pool_size(slots);
    let chunks = builder
        .execute_chunked(Stdin::new())
        .expect("the guest halts with exit code 0")
        .chunks as usize;
    assert_eq!(long, chunks > 5 * SLOTS, "{chunks} chunks");
    let mut prover = builder.build().expect("prover of the assembled guest");
    let err = if case.contains("wrap") {
        prover
            .prove_evm(Stdin::new())
            .expect_err("it cannot be proved")
    } else {
        prover
            .prove_to(Stdin::new(), Phase::Compress)
            .expect_err("it cannot be proved")
    };
    // A digest no sub-proof backs is named as the host path names it; the others have no name
    // there.
    let named = match &err {
        ProveError::SubProofsMissing { committed } => {
            *committed == digest && (case.contains("whole") || case.contains("unreduced"))
        }
        ProveError::UnprovableCommits(reason) => {
            (case.contains("part") && reason.contains("commits a digest in part"))
                || (case.contains("zeros") && reason.contains("a digest of zeros after"))
        }
        _ => false,
    };
    assert!(named, "{case}: got {err}");
    assert_eq!(prover.pipeline_runs(), 1, "nothing refuses it before");
    assert!(
        matches!(slots_outstanding(), None | Some(0)),
        "{:?} history slots still held",
        slots_outstanding()
    );

    let mut fib = shipped_whitelist_builder()
        .gpu_event_pool_size(slots)
        .build()
        .expect("fib prover");
    for _ in 0..3 {
        let proof = fib.prove(Stdin::from(&N)).expect("fib after the refusal");
        assert_is_fib_output(proof.committed().as_bytes(), N);
    }
    println!("{COMMIT_MARKER}");
}

const OUTPUTS_CHILD_VAR: &str = "PICO_PROVER_GPU_OUTPUTS_CHILD";
const OUTPUTS_MARKER: &str = "[gpu] a guest with two outputs left the process able to prove";

/// A guest that commits two output digests other than zero, each in a chunk of its own, is not
/// stopped: its chunks prove, and the root adds the two up, byte by byte. If a byte of the sum
/// passes 255, as it all but always does for two hashes, the root is refused; if none does, no
/// output bytes hash to the sum, and the run ends as one whose output is not bound to its proof.
/// Both to Compress and to Wrap, and the process proves again. In a child process.
#[cfg(feature = "multi-field-transcript")]
#[test]
#[ignore = "needs a GPU"]
fn a_guest_that_commits_two_outputs_is_refused_and_leaves_the_process_able_to_prove() {
    use super::{
        assembled::{guest, whole, Step},
        fixture::{shipped_whitelist_builder, SMALL_CHUNK},
    };

    if std::env::var(OUTPUTS_CHILD_VAR).is_err() {
        run_child_within(
            "tests::gpu::a_guest_that_commits_two_outputs_is_refused_and_leaves_the_process_able_to_\
             prove",
            OUTPUTS_MARKER,
            &[(OUTPUTS_CHILD_VAR, "1".to_string())],
            std::time::Duration::from_secs(600),
        );
        return;
    }

    for (first, second, past_a_byte) in [
        ([1, 2, 3, 4, 5, 6, 7, 8], [9; 8], false),
        ([0x7fff_f7ff; 8], [0x7fff_f7fe; 8], true),
    ] {
        let elf = guest(&[
            Step::CommitOutput(&whole(first)),
            Step::Spin(2 * SMALL_CHUNK),
            Step::CommitOutput(&whole(second)),
        ]);
        let mut prover = Prover::builder(&elf)
            .shipped_whitelist()
            .chunk_size(SMALL_CHUNK)
            .build()
            .expect("prover of the assembled guest");
        let refused = [
            prover
                .prove_to(Stdin::new(), Phase::Compress)
                .expect_err("to compress"),
            prover.prove_evm(Stdin::new()).expect_err("to wrap"),
        ];
        for err in refused {
            let expected = if past_a_byte {
                matches!(&err, ProveError::Verification { message, .. }
                    if message.contains("not a byte"))
            } else {
                matches!(err, ProveError::CommittedValuesUnbound)
            };
            assert!(expected, "a byte past 255: {past_a_byte}, got {err}");
        }
        assert_eq!(prover.pipeline_runs(), 2, "nothing refuses it before");
    }

    let mut fib = shipped_whitelist_builder().build().expect("fib prover");
    for _ in 0..3 {
        let proof = fib.prove(Stdin::from(&N)).expect("fib after the refusal");
        assert_is_fib_output(proof.committed().as_bytes(), N);
    }
    println!("{OUTPUTS_MARKER}");
}

const GROUPS_CHILD_VAR: &str = "PICO_PROVER_GPU_GROUPS_CHILD";
const GROUPS_MARKER: &str = "[gpu] sub-proofs proved behind an odd and an even number of groups";

/// The tree's prefix with a run's deferred nodes in it, over an odd and an even number of the global
/// LogUp's groups: each chunk is a group of its own, and the two shapes the groups' reduction takes
/// both come before the deferred nodes. The standalone verifier accepts both proofs. In a child
/// process, for the group length.
#[test]
#[ignore = "needs a GPU"]
fn a_run_with_sub_proofs_proves_behind_an_odd_and_an_even_number_of_groups() {
    use super::{
        assembled::{guest, whole, Step},
        deferred::{chain_of, claim, closed_on, fold, verify_compress_standalone},
        fixture::SMALL_CHUNK,
    };

    if std::env::var(GROUPS_CHILD_VAR).is_err() {
        run_child(
            "tests::gpu::a_run_with_sub_proofs_proves_behind_an_odd_and_an_even_number_of_groups",
            GROUPS_MARKER,
            &[
                (GROUPS_CHILD_VAR, "1".to_string()),
                ("MLE_GLOBAL_LOGUP_GROUP_LEN", "1".to_string()),
            ],
        );
        return;
    }

    let leaf = whitelist_prover(FIB_ELF)
        .prove(Stdin::from(&N))
        .expect("fib's root");
    let claims = [claim(&leaf), claim(&leaf)];
    let digest = whole(fold(&claims));
    let mut counts = Vec::new();
    for spins in [4, 5] {
        let elf = guest(&[
            Step::Spin(spins * SMALL_CHUNK),
            Step::CommitDeferred(&digest),
        ]);
        let mut prover = Prover::builder(&elf)
            .shipped_whitelist()
            .chunk_size(SMALL_CHUNK)
            .build()
            .expect("prover of the assembled guest");
        let proof = prover
            .prove_to_with_sub_proofs(Stdin::new(), Phase::Compress, [&leaf, &leaf])
            .expect("a guest that commits the digest of its two sub-proofs");
        assert_eq!(chain_of(&proof), closed_on(&claims));
        verify_compress_standalone(&prover, &proof).expect("the standalone verifier accepts it");
        counts.push(proof.chunk_count().expect("a proved run counts its chunks"));
    }
    println!("[gpu] groups of one chunk, chunk proofs: {counts:?}");
    assert!(counts.iter().all(|&count| count >= 4), "{counts:?}");
    assert_ne!(counts[0] % 2, counts[1] % 2, "{counts:?}");
    println!("{GROUPS_MARKER}");
}

const DEFERRED_KEY_CHILD_VAR: &str = "PICO_PROVER_GPU_DEFERRED_KEY_CHILD";
const DEFERRED_KEY_MARKER: &str =
    "[gpu] a card makes the whitelist's deferred key and proves with it";

/// The deferred node's key made on a card is the one made on the host and the whitelist's leaf. A
/// node proved with it verifies under the host's key. Once dropped, the key leaves nothing on the
/// card. Then the memory of both on the card, printed: the key's, and what a node's proof adds to
/// it at its peak. In child processes: one with the device's key and trace held to the host's
/// (`MLE_KEYGEN_CROSSCHECK`, `MLE_RECURSION_TRACE_COMPARE`), and one without, for the readings: the
/// comparison itself takes card memory.
#[test]
#[ignore = "needs a GPU"]
fn a_card_makes_the_whitelists_deferred_key() {
    use std::time::Instant;

    use pico_vm::mle::{
        cuda_mle::runtime::{
            memory_manager::{pool_bytes_for, reset_pool_high_water},
            stream::device_synchronize,
        },
        machine::{
            deferred::{chain_ends, chain_starts, DeferredMachine},
            recursion::extract_recursion_vk_layout,
            vk_map::{vk_identity, MleVkMap},
        },
        recursion_params_with_128_bits_security,
    };

    if std::env::var(DEFERRED_KEY_CHILD_VAR).is_err() {
        for compare in [true, false] {
            let compare = if compare { "1" } else { "0" }.to_string();
            let out = run_child(
                "tests::gpu::a_card_makes_the_whitelists_deferred_key",
                DEFERRED_KEY_MARKER,
                &[
                    (DEFERRED_KEY_CHILD_VAR, "1".to_string()),
                    ("MLE_KEYGEN_CROSSCHECK", compare.clone()),
                    ("MLE_RECURSION_TRACE_COMPARE", compare.clone()),
                ],
            );
            for line in out.lines().filter(|line| line.contains("[gpu] deferred")) {
                println!("{line} (compared to the host: {compare})");
            }
        }
        return;
    }

    let mut fib = whitelist_prover(FIB_ELF);
    let leaf = fib.prove(Stdin::from(&N)).expect("fib's root");
    let crate::proof::Payload::Combine(root) = &leaf.payload else {
        panic!("a Phase::Combine proof carries the root");
    };
    let sub_proofs = [(**root).clone(), (**root).clone()];
    let layout = extract_recursion_vk_layout(&root.1, Some(&root.0));
    let (path, _) = shipped_whitelist();
    let map = std::sync::Arc::new(MleVkMap::load_bin(&path));
    let machine = || {
        let mut machine = DeferredMachine::new(
            recursion_params_with_128_bits_security(),
            fib.riscv_vm_vk().clone(),
            true,
        );
        machine.set_vk_map(std::sync::Arc::clone(&map));
        machine
    };
    let mut on_host = machine();
    let host = vk_identity(&on_host.preregister(&layout).expect("host keygen"));

    let used = || {
        device_synchronize().expect("synchronize card 0");
        pool_bytes_for(0).used_total()
    };
    let mib = |bytes: u64| bytes as f64 / (1 << 20) as f64;
    let starts = chain_starts(&sub_proofs).expect("the roots' public values");
    // The second round is the readings': the first also fills caches the process keeps.
    for round in 1..=2 {
        let mut on_card = machine();
        on_card.use_device();
        let before = used();
        reset_pool_high_water(0);
        let t = Instant::now();
        let card = vk_identity(&on_card.preregister(&layout).expect("device keygen"));
        let keygen = t.elapsed();
        let keyed = used();
        let keygen_high = pool_bytes_for(0).used_high_total();
        assert_eq!(card, host, "the card's key is not the host's");
        let leaf = map.find(&card).expect("the card's key is a whitelist leaf");
        println!("[gpu] deferred key, round {round}: leaf {leaf} of the whitelist");
        for (sub_proof, start) in sub_proofs.iter().zip(&starts) {
            reset_pool_high_water(0);
            let t = Instant::now();
            let node = on_card.prove_node(sub_proof, *start).expect("a node");
            let proved = t.elapsed();
            let high = pool_bytes_for(0).used_high_total();
            assert_eq!(chain_ends(&node).expect("the node's values")[0], *start);
            on_host.verify(&node).expect("the host's key verifies it");
            println!(
                "[gpu] deferred node, round {round}: {:.3}s, {:.0} MiB at its peak over the key",
                proved.as_secs_f64(),
                mib(high.saturating_sub(keyed)),
            );
        }
        drop(on_card);
        let left = used().saturating_sub(before);
        println!(
            "[gpu] deferred key, round {round}: {:.3}s, {:.0} MiB, {:.0} MiB at the keygen's peak; \
             {:.0} MiB left once dropped",
            keygen.as_secs_f64(),
            mib(keyed - before),
            mib(keygen_high.saturating_sub(before)),
            mib(left),
        );
        assert!(left <= POOL_ROUNDING, "{left} bytes left on the card");
    }
    println!("{DEFERRED_KEY_MARKER}");
}

const DEFERRED_OOM_CHILD_VAR: &str = "PICO_PROVER_GPU_DEFERRED_OOM_CHILD";
const DEFERRED_OOM_LEAF_VAR: &str = "PICO_PROVER_GPU_DEFERRED_OOM_LEAF";
const DEFERRED_OOM_MARKER: &str =
    "[gpu] deferred nodes that ran out of device memory left the process able to prove";

/// A card that runs out of memory proving a run's deferred nodes ends the run with
/// [`ProveError::GpuOutOfMemory`] and leaves the process able to prove, with sub-proofs and
/// without: injected, which no allocator sees, at the first node and at a node after others are
/// proved, both in the process's first run, and for real, with the card filled. The injected cases
/// say where the memory ran out; the real one, where any stage of the run would fail, that the
/// allocator's own failure is told apart and the process recovers from it. Each in a child process,
/// on the sub-proof a first one writes to a file.
#[test]
#[ignore = "needs a GPU"]
fn a_run_whose_deferred_nodes_run_out_of_device_memory_leaves_the_process_able_to_prove() {
    use pico_vm::{
        emulator::riscv::record_slots::slots_outstanding,
        mle::cuda_mle::runtime::{
            d_buffer::DeviceBuffer,
            memory_manager::take_device_oom_raised,
            stream::{device_synchronize, take_last_error},
        },
    };

    use super::deferred::{aggregator_stdin, claim};

    let Ok(case) = std::env::var(DEFERRED_OOM_CHILD_VAR) else {
        let leaf = std::env::temp_dir().join(format!("deferred-oom-leaf-{}", std::process::id()));
        for (case, plan) in [
            ("leaf", None),
            ("first", Some("oom:deferred:1")),
            ("later", Some("oom:deferred:5")),
            ("real", None),
        ] {
            let mut envs = vec![
                (DEFERRED_OOM_CHILD_VAR, case.to_string()),
                (DEFERRED_OOM_LEAF_VAR, leaf.display().to_string()),
            ];
            envs.extend(plan.map(|plan| ("MLE_INJECT_FAILURE", plan.to_string())));
            run_child(
                "tests::gpu::a_run_whose_deferred_nodes_run_out_of_device_memory_leaves_the_process_\
                 able_to_prove",
                DEFERRED_OOM_MARKER,
                &envs,
            );
        }
        std::fs::remove_file(leaf).expect("remove the sub-proof");
        return;
    };

    let path = std::env::var(DEFERRED_OOM_LEAF_VAR).expect("the sub-proof's path");
    if case == "leaf" {
        whitelist_prover(FIB_ELF)
            .prove(Stdin::from(&N))
            .and_then(|root| root.write(&path))
            .expect("fib's root in a file");
        println!("{DEFERRED_OOM_MARKER}");
        return;
    }
    const SUB_PROOFS: usize = 8;
    let mut prover = whitelist_prover(AGGREGATOR_ELF);
    let leaf = prover
        .verify_sub_proof(crate::ProofArtifact::read(&path).expect("the sub-proof's file"))
        .expect("fib's root from the file");
    let claims = vec![claim(&leaf); SUB_PROOFS];
    let with_sub_proofs = |prover: &mut Prover| {
        prover.prove_to_with_sub_proofs(
            aggregator_stdin(&claims),
            Phase::Compress,
            [&leaf; SUB_PROOFS],
        )
    };
    let mut filling: Vec<DeviceBuffer<u8>> = Vec::new();
    if case == "real" {
        // The machines a program's runs share are built, so that what runs out is the nodes'.
        with_sub_proofs(&mut prover).expect("a run with the card to itself");
        // Filled until an allocation fails, then opened up by less than the deferred key's keygen
        // takes at its peak.
        const BLOCK: usize = 64 << 20;
        const BLOCKS_LEFT: usize = 4;
        let block = || DeviceBuffer::with_capacity(BLOCK);
        while let Ok(filled) = std::panic::catch_unwind(block) {
            filling.push(filled);
        }
        filling.truncate(filling.len() - BLOCKS_LEFT);
        // The failure this thread just had is not the run's.
        take_device_oom_raised();
        let _ = take_last_error();
        device_synchronize().expect("synchronize card 0");
    }
    let err = with_sub_proofs(&mut prover).expect_err("no memory for the deferred nodes");
    assert!(matches!(err, ProveError::GpuOutOfMemory(_)), "got {err}");
    println!("[gpu] {case}: {err}");
    drop(filling);
    assert!(
        matches!(slots_outstanding(), None | Some(0)),
        "{:?} history slots still held",
        slots_outstanding()
    );
    with_sub_proofs(&mut prover).expect("with sub-proofs after running out of memory");
    prover
        .prove_to(aggregator_stdin(&[]), Phase::Compress)
        .expect("without sub-proofs after running out of memory");
    with_sub_proofs(&mut prover).expect("with sub-proofs again");
    println!("{DEFERRED_OOM_MARKER}");
}

const TWO_MACHINE_CHILD_VAR: &str = "PICO_PROVER_GPU_TWO_MACHINE_CHILD";
const TWO_MACHINE_MARKER: &str = "[gpu] sub-proofs on two machines were refused and nothing broke";

/// `MLE_TWO_MACHINE` asks for a run on two machines, which takes no sub-proof: refused before any
/// device is touched, so the process proves again. In a child process, for the variable.
#[test]
#[ignore = "needs a GPU"]
fn a_run_with_sub_proofs_is_refused_on_two_machines() {
    use super::deferred::{aggregator_stdin, claim};

    if std::env::var(TWO_MACHINE_CHILD_VAR).is_err() {
        run_child(
            "tests::gpu::a_run_with_sub_proofs_is_refused_on_two_machines",
            TWO_MACHINE_MARKER,
            &[(TWO_MACHINE_CHILD_VAR, "1".to_string())],
        );
        return;
    }

    let leaf = whitelist_prover(FIB_ELF)
        .prove(Stdin::from(&N))
        .expect("fib's root");
    let claims = [claim(&leaf)];
    let mut prover = whitelist_prover(AGGREGATOR_ELF);
    // Set and unset between runs, when no thread of the pipeline is alive to read it.
    std::env::set_var("MLE_TWO_MACHINE", "1");
    let err = prover
        .prove_to_with_sub_proofs(aggregator_stdin(&claims), Phase::Compress, [&leaf])
        .expect_err("two machines take no sub-proof");
    std::env::remove_var("MLE_TWO_MACHINE");
    assert!(
        matches!(&err, ProveError::Gpu(message) if message.contains("MLE_TWO_MACHINE")),
        "got {err}"
    );
    prover
        .prove_to_with_sub_proofs(aggregator_stdin(&claims), Phase::Compress, [&leaf])
        .expect("the same run on one machine");
    println!("{TWO_MACHINE_MARKER}");
}

const OOM_CHILD_VAR: &str = "PICO_PROVER_GPU_OOM_CHILD";
const OOM_MARKER: &str = "[gpu] a run that ran out of device memory left the process able to prove";

/// A card running out of memory in any stage drains the run and leaves the process able to prove:
/// no history slot held, and the next prove works. The failure is injected
/// (`MLE_INJECT_FAILURE`), once per stage and once more by message alone, each in a child
/// process; `keygen` fails a recursion
/// pk-cache miss inside the cache's lock. A panicking emulation is the guest's own failure, as
/// before. Then several proves in a row. Named to sort before the tests
/// that hold the card's memory in this process, which the children would run out of for real.
#[test]
#[ignore = "needs a GPU"]
fn a_run_that_runs_out_of_device_memory_leaves_the_process_able_to_prove() {
    use pico_vm::emulator::riscv::record_slots::slots_outstanding;

    let Ok(stage) = std::env::var(OOM_CHILD_VAR) else {
        // `oom` is told apart by the allocator's mark on the thread; `oom-text`, the allocator's
        // message without the mark, exercises the classifier's fallback once.
        let plans = ["prove", "convert", "combine", "keygen", "emulate"]
            .map(|stage| (stage, format!("oom:{stage}:1")))
            .into_iter()
            .chain([("prove", "oom-text:prove:1".to_string())]);
        for (stage, plan) in plans {
            run_child(
                "tests::gpu::a_run_that_runs_out_of_device_memory_leaves_the_process_able_to_prove",
                OOM_MARKER,
                &[
                    (OOM_CHILD_VAR, stage.to_string()),
                    ("MLE_INJECT_FAILURE", plan),
                ],
            );
        }
        return;
    };

    let pools = || pico_vm::mle::cuda_mle::runtime::memory_manager::pool_bytes_for(0).used_total();
    let before = pools();
    let mut fib = whitelist_prover(FIB_ELF);
    let err = fib
        .prove(Stdin::from(&N))
        .expect_err("an injected out-of-memory");
    // The first prove built the resident machines, which outlive the failed run: more than the
    // drain's margin, so a drain held to the cards as they were before them would poison.
    let resident = pools().saturating_sub(before);
    assert!(
        resident > 256 << 20,
        "the resident machines hold only {resident} bytes; this guest no longer shows a drain \
         held to before them"
    );
    if stage == "emulate" {
        assert!(matches!(err, ProveError::EmulationAborted(_)), "got {err}");
    } else {
        assert!(matches!(err, ProveError::GpuOutOfMemory(_)), "got {err}");
    }
    assert!(
        matches!(slots_outstanding(), None | Some(0)),
        "{:?} history slots still held",
        slots_outstanding()
    );
    // Several in a row: whatever the failed run left would show on a later one.
    for _ in 0..3 {
        let proof = fib
            .prove(Stdin::from(&N))
            .expect("fib after running out of memory");
        assert_is_fib_output(proof.committed().as_bytes(), N);
    }
    println!("{OOM_MARKER}");
}

const STAGE_PANIC_CHILD_VAR: &str = "PICO_PROVER_GPU_STAGE_PANIC_CHILD";
const STAGE_PANIC_LEAF_VAR: &str = "PICO_PROVER_GPU_STAGE_PANIC_LEAF";
const STAGE_PANIC_MARKER: &str = "[gpu] a stage's own panic poisoned the process";

/// A stage that panics other than by running out of memory poisons the process: the run drains and
/// fails, and the next prove is refused. In the window, and before it, where a run's deferred nodes
/// are proved on threads of their own. Each in a child process, on the sub-proof a first one writes
/// to a file.
#[test]
#[ignore = "needs a GPU"]
fn a_stage_panic_still_poisons_the_process() {
    use super::deferred::{aggregator_stdin, claim};

    let Ok(case) = std::env::var(STAGE_PANIC_CHILD_VAR) else {
        let leaf = std::env::temp_dir().join(format!("stage-panic-leaf-{}", std::process::id()));
        for (case, plan) in [
            ("leaf", None),
            ("window", Some("panic:prove:1")),
            ("deferred", Some("panic:deferred:1")),
        ] {
            let mut envs = vec![
                (STAGE_PANIC_CHILD_VAR, case.to_string()),
                (STAGE_PANIC_LEAF_VAR, leaf.display().to_string()),
            ];
            envs.extend(plan.map(|plan| ("MLE_INJECT_FAILURE", plan.to_string())));
            run_child_within(
                "tests::gpu::a_stage_panic_still_poisons_the_process",
                STAGE_PANIC_MARKER,
                &envs,
                std::time::Duration::from_secs(600),
            );
        }
        std::fs::remove_file(leaf).expect("remove the sub-proof");
        return;
    };

    let path = std::env::var(STAGE_PANIC_LEAF_VAR).expect("the sub-proof's path");
    let mut fib = whitelist_prover(FIB_ELF);
    if case == "leaf" {
        fib.prove(Stdin::from(&N))
            .and_then(|root| root.write(&path))
            .expect("fib's root in a file");
        println!("{STAGE_PANIC_MARKER}");
        return;
    }
    let first = if case == "deferred" {
        let mut prover = whitelist_prover(AGGREGATOR_ELF);
        let leaf = prover
            .verify_sub_proof(crate::ProofArtifact::read(&path).expect("the sub-proof's file"))
            .expect("fib's root from the file");
        let claims = [claim(&leaf), claim(&leaf)];
        prover.prove_to_with_sub_proofs(aggregator_stdin(&claims), Phase::Compress, [&leaf; 2])
    } else {
        fib.prove(Stdin::from(&N))
    };
    let first = first.expect_err("an injected panic");
    assert!(matches!(first, ProveError::Gpu(_)), "got {first}");
    println!("[gpu] {case}: {first}");
    let second = fib.prove(Stdin::from(&N)).expect_err("a poisoned process");
    assert!(matches!(second, ProveError::GpuPoisoned), "got {second}");
    println!("{STAGE_PANIC_MARKER}");
}

const LATE_REFUSAL_CHILD_VAR: &str = "PICO_PROVER_GPU_LATE_REFUSAL_CHILD";
const LATE_REFUSAL_MARKER: &str = "[gpu] a late refusal drained with its history slots full";

/// A chunk refused late in a long run, with every history slot held by prepared chunks, drains
/// rather than hangs, and the next prove works. Few slots and small chunks, so the slots fill.
#[test]
#[ignore = "needs a GPU"]
fn a_late_refusal_drains_with_its_slots_full() {
    use std::num::NonZeroUsize;

    use pico_vm::emulator::riscv::record_slots::slots_outstanding;

    use super::fixture::SMALL_CHUNK;

    const SLOTS: usize = 4;
    // Long enough for several times the slots in chunks, and the refused one late among them.
    const LONG_N: u32 = 20_000;
    const REFUSED: u32 = 3 * SLOTS as u32;
    let builder = || {
        let (map, root) = shipped_whitelist();
        Prover::builder(FIB_ELF)
            .log_stacked_height(WHITELIST_LOG_STACKED_HEIGHT)
            .verify_keys(true)
            .vk_map(map)
            .trusted_vk_root(root)
            .chunk_size(SMALL_CHUNK)
            .gpu_event_pool_size(NonZeroUsize::new(SLOTS).unwrap())
    };
    // Nothing on the card in this process: the children after it need all of it.
    if std::env::var(LATE_REFUSAL_CHILD_VAR).is_err() {
        run_child_within(
            "tests::gpu::a_late_refusal_drains_with_its_slots_full",
            LATE_REFUSAL_MARKER,
            &[
                (LATE_REFUSAL_CHILD_VAR, "1".to_string()),
                ("MLE_INJECT_FAILURE", format!("refuse:{REFUSED}")),
            ],
            std::time::Duration::from_secs(600),
        );
        return;
    }

    let chunks = builder()
        .execute_chunked(Stdin::from(&LONG_N))
        .expect("execute")
        .chunks;
    assert!(
        chunks > REFUSED,
        "{chunks} chunks end before the refused one"
    );
    let mut fib = builder().build().expect("whitelist prover");
    let err = fib
        .prove(Stdin::from(&LONG_N))
        .expect_err("a refused chunk");
    assert!(matches!(err, ProveError::CatchAllShape(_)), "got {err}");
    assert!(
        matches!(slots_outstanding(), None | Some(0)),
        "{:?} history slots still held",
        slots_outstanding()
    );
    let proof = fib
        .prove(Stdin::from(&LONG_N))
        .expect("fib after a late refusal");
    assert_is_fib_output(proof.committed().as_bytes(), LONG_N);
    println!("{LATE_REFUSAL_MARKER}");
}

const SLOW_FINALIZE_CHILD_VAR: &str = "PICO_PROVER_GPU_SLOW_FINALIZE_CHILD";
const SLOW_FINALIZE_MARKER: &str = "[gpu] a late emulation finalize still proved the root";

/// The tree can collapse before the emulation is finalized, when its teardown is slow (a large
/// guest's memory): the node over every chunk waits for the finalize and is proved as the root,
/// rather than as an inner node that leaves the run without one.
#[test]
#[ignore = "needs a GPU"]
fn a_late_emulation_finalize_still_proves_the_root() {
    if std::env::var(SLOW_FINALIZE_CHILD_VAR).is_err() {
        run_child(
            "tests::gpu::a_late_emulation_finalize_still_proves_the_root",
            SLOW_FINALIZE_MARKER,
            &[
                (SLOW_FINALIZE_CHILD_VAR, "1".to_string()),
                ("MLE_INJECT_FAILURE", "slow-finalize:10000".to_string()),
            ],
        );
        return;
    }

    // Small chunks, so the tree has execution chunks to collapse over.
    let builder = || {
        let (map, root) = shipped_whitelist();
        Prover::builder(FIB_ELF)
            .log_stacked_height(WHITELIST_LOG_STACKED_HEIGHT)
            .verify_keys(true)
            .vk_map(map)
            .trusted_vk_root(root)
            .chunk_size(super::fixture::SMALL_CHUNK)
    };
    let chunks = builder()
        .execute_chunked(Stdin::from(&N))
        .expect("execute")
        .chunks;
    assert!(chunks >= 2, "{chunks} chunk(s): no combine node to hold");
    let mut fib = builder().build().expect("whitelist prover");
    for _ in 0..2 {
        let proof = fib.prove(Stdin::from(&N)).expect("fib");
        assert_is_fib_output(proof.committed().as_bytes(), N);
    }
    println!("{SLOW_FINALIZE_MARKER}");
}

const DEFERRED_CHILD_VAR: &str = "PICO_PROVER_GPU_DEFERRED_CHILD";
const DEFERRED_MARKER: &str = "[gpu] the emulation parked on the deferred bound and still proved";
/// Rounds enough for the guest's deferred records to outrun a bound of one, in chunks of
/// [`DEFERRED_CHUNK`] cycles, small enough for whitelist shapes.
const DEFERRED_ROUNDS: u32 = 500;
const DEFERRED_CHUNK: u32 = 1 << 20;

/// With the deferred-record bound at one, the emulation parks on it and the run still proves; and
/// a run that fails while it is parked drains instead of hanging, and the next prove works.
/// Named to sort before the tests that hold the card's memory in this process.
#[test]
#[ignore = "needs a GPU"]
fn a_deferred_bound_of_one_parks_the_emulation_and_still_proves() {
    if std::env::var(DEFERRED_CHILD_VAR).is_err() {
        for (child, failure) in [("prove", None), ("fail", Some("oom:prove:2"))] {
            let mut envs = vec![
                (DEFERRED_CHILD_VAR, child.to_string()),
                ("MLE_DEFERRED_RECORDS", "1".to_string()),
            ];
            if let Some(plan) = failure {
                envs.push(("MLE_INJECT_FAILURE", plan.to_string()));
            }
            run_child_within(
                "tests::gpu::a_deferred_bound_of_one_parks_the_emulation_and_still_proves",
                DEFERRED_MARKER,
                &envs,
                std::time::Duration::from_secs(900),
            );
        }
        return;
    }

    let (map, root) = shipped_whitelist();
    let mut guest = Prover::builder(POSEIDON2_ELF)
        .log_stacked_height(WHITELIST_LOG_STACKED_HEIGHT)
        .verify_keys(true)
        .vk_map(map)
        .trusted_vk_root(root)
        .chunk_size(DEFERRED_CHUNK)
        .build()
        .expect("whitelist prover");
    if std::env::var(DEFERRED_CHILD_VAR).as_deref() == Ok("fail") {
        let err = guest
            .prove(Stdin::from(&DEFERRED_ROUNDS))
            .expect_err("an injected out-of-memory");
        assert!(matches!(err, ProveError::GpuOutOfMemory(_)), "got {err}");
    }
    guest
        .prove(Stdin::from(&DEFERRED_ROUNDS))
        .expect("poseidon2 under a deferred bound of one");
    let (peak, parked) = distributed_vm::mle::last_run_deferred_records();
    println!("[gpu] deferred records: at most {peak} waiting, parked {parked:?}");
    assert!(
        peak == 1 && !parked.is_zero(),
        "the emulation never parked: {peak} waiting, parked {parked:?}"
    );
    println!("{DEFERRED_MARKER}");
}

/// What an allocator may round a card's pools by, far below the deferred key.
const POOL_ROUNDING: u64 = 16 << 20;

/// The deferred nodes leave nothing on the cards. In every run with sub-proofs, the first among
/// them, the pools hold what they held before the nodes once the nodes' machines are dropped,
/// where only a deferred key could be left.
///
/// And no run with sub-proofs ends with more on a card each time. A card caches the key of a
/// recursion shape when it first proves one, and on several cards which card proves what differs by
/// run, so either kind of run can still add a key, of the deferred key's size: what is asked for is
/// one pair of runs, of ten, that ends with the same pools.
#[test]
#[ignore = "needs a GPU"]
fn sub_proofs_leave_the_cards_pools_as_they_were() {
    use pico_vm::mle::cuda_mle::runtime::{
        context::set_device, memory_manager::pool_bytes_for, stream::device_synchronize,
    };

    use super::deferred::{aggregator_stdin, claim};

    let leaf = whitelist_prover(FIB_ELF)
        .prove(Stdin::from(&N))
        .expect("fib's root");
    let claims = [claim(&leaf), claim(&leaf), claim(&leaf)];
    let mut prover = whitelist_prover(AGGREGATOR_ELF);
    let cards = distributed_vm::mle::embed::gpu_resources()
        .expect("the visible cards")
        .cards;
    let mut pools_after = |given: usize| -> Vec<u64> {
        prover
            .prove_to_with_sub_proofs(
                aggregator_stdin(&claims[..given]),
                Phase::Compress,
                std::iter::repeat_n(&leaf, given),
            )
            .expect("a guest given the sub-proofs it claims");
        if given > 0 {
            let left = distributed_vm::mle::left_by_last_deferred_nodes();
            println!("[gpu] bytes left by the deferred nodes: {left:?}");
            assert_eq!(left.len(), cards.min(given));
            assert!(
                left.iter().all(|&left| left <= POOL_ROUNDING),
                "the deferred nodes left {left:?} bytes on their cards"
            );
        }
        let used = (0..cards)
            .map(|card| {
                set_device(card as i32).expect("bind a card");
                device_synchronize().expect("synchronize it");
                pool_bytes_for(card).used_total()
            })
            .collect();
        set_device(0).expect("bind card 0");
        used
    };
    const PAIRS: usize = 10;
    pools_after(3);
    let settled = (0..PAIRS).any(|pair| {
        let without = pools_after(0);
        let with = pools_after(3);
        println!(
            "[gpu] pair {pair}: pools in bytes after a run without sub-proofs {without:?}, with \
             {with:?}"
        );
        without
            .iter()
            .zip(&with)
            .all(|(without, with)| with.abs_diff(*without) <= POOL_ROUNDING)
    });
    assert!(
        settled,
        "in none of {PAIRS} pairs did a run with sub-proofs end with the pools of the run before it"
    );
}
