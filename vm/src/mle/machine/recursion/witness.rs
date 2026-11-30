//! WHIR query-index derivation, the proof → witness-stream serializer, and the convert, combine
//! and deferred setup drivers.
//!
//! [`push_proof_to_witness_stream`] serializes a RISCV proof into the block stream the verify
//! program reads via `Hint` instructions, in the exact order the program consumes them.
//! [`derive_whir_query_indices`] replays the RISCV verifier's Fiat-Shamir transcript to recover
//! the WHIR query indices that serializer needs, and [`setup_for_convert`] /
//! [`setup_for_convert_with_program`] / [`setup_for_combine_with_program`] /
//! [`setup_for_deferred_with_program`] build + execute the recursion program end to end.
//!
//! The RISCV proof and the recursion circuit share a single KoalaBear field, so the values flow
//! into the witness stream directly (no cross-field conversion).
//!
//! The WHIR query indices are recovered by the transcript-only verifier pass, rather than by a
//! full native verify whose verdict is thrown away. The two derive the same indices — the full
//! verify is kept as [`derive_whir_query_indices_with`]'s other arm so `MLE_WALKER_XCHECK=1` can
//! assert it per proof, and `mle-core`'s `verifier::tests::replay_matches_verify_*` pin the two
//! transcripts against each other.
//!
//! Three measurement knobs, all default-OFF and all `"1"`-valued; none changes a witnessed value:
//! `MLE_WITNESS_HASH` digests the finished witness stream, `MLE_TRANSCRIPT_PROF` prices the sponge
//! work inside the derive, and `MLE_WALKER_XCHECK` cross-checks the two derive paths.
//!
//! A fourth selects a shipped path rather than measuring: `MLE_REC_PARALLEL_CHILDREN` interprets
//! a combine node's two children concurrently (`Runtime::run_split`). Unlike the three above it is
//! **on** unless set to `0`. It is echoed as `split`. `MLE_REC_WAVEFRONT`, also on unless `0`,
//! runs convert emulations and split combine children by a per-program plan with their Poseidon2
//! permutations batched (`mod wavefront`); it is echoed as `wave`.
//!
//! A fifth is a negative-test hook and the only one that DOES change a witnessed value:
//! `N11_TAMPER_PACKED_LANE` (default OFF, `"1"`-valued) sets the padding lane of the first packed
//! opened-row block of every WHIR round-0 (query, commit) pair to one, so the proof it is used in
//! must fail (`vm/examples/test_mle_e2e.rs`). It logs once when it fires, at info level because
//! the forest logger (`RUST_LOGGER=forest`, `machine/logger.rs`) prints only INFO events.
//!
//! The interpreter these drivers hand off to has its own knobs, documented with it in
//! `emulator/recursion/emulator/profile.rs`: `MLE_REC_EMULATE_PROFILE` prices `Runtime::run()` by
//! instruction kind, and `MLE_REC_EMULATE_DUMP` writes the emulation's whole input for replay off
//! the box. The dump is called from here, outside the `emulate_ms` bracket, because `F` is
//! concrete at this layer and generic below it, so only the profile inflates `emulate_ms`; rule 1
//! applies to it and the timing line carries `probes`, non-zero on any arm whose `emulate_ms` is
//! not comparable with a shipped run's.
//!
//! Two rules the arms depend on:
//!
//! 1. Every knob that can move a number is echoed on the `convert_timing setup:` /
//!    `combine_timing setup:` / `deferred_timing setup:` line it moves, so a cell that set
//!    nothing, a cell that misspelled a variable, and a cell whose binary predates the knob do
//!    not all print what a live arm prints.
//! 2. Both cross-checks run OUTSIDE every timing bracket, and compare against the SAME proof.
//!    Outside, because each performs more derives than the shipped path and `derive_us` is the
//!    verdict. Same proof, because streams and derived indices are comparable only within one run:
//!    the prover's PoW witness comes from a `find_any` over a parallel iterator
//!    (`mle-core/src/transcript/traits.rs`) and is observed into the transcript, so two runs of one
//!    block sample different challenges and land on different query indices whether or not the code
//!    is correct.

use std::{borrow::Borrow, collections::VecDeque, sync::Arc};

use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};

use crate::{
    compiler::{
        recursion::{instruction::Instruction, ir::Block, program::RecursionProgram},
        word::Word,
    },
    emulator::{
        recursion::{
            emulator::{dump_emulation, profile as emulator_profile, RecursionRecord, Runtime},
            public_values::RECURSION_PUBLIC_VALUES_COL_MAP,
        },
        riscv::public_values::PublicValues as RiscvPublicValues,
    },
    mle::{
        compiler::recursion::{ConvertProgramInput, ConvertVerifierCircuit, RecursionVkLayout},
        machine::{
            exe::RiscvVmVk,
            riscv::air_id,
            vk_map::{vk_identity, MleVkMap},
        },
    },
    primitives::consts::{
        DIGEST_BLOCKS, DIGEST_SIZE, EXTENSION_DEGREE, KOALABEAR_S_BOX_DEGREE, MAX_NUM_PVS,
        PACK_LANES, RECURSION_NUM_PVS, RISCV_NUM_PVS,
    },
};
use pico_mle_core::{
    config::koala_bear_poseidon2::{
        default_koalabear_poseidon2_16, DuplexSponge, KoalaBearPoseidon2Config, EF,
    },
    global_logup,
    keygen::types::MultiStarkVerifyingKey,
    protocol::proof::Proof,
    verifier::{
        replay_transcript, replay_transcript_with_external_logup, verify,
        verify_with_external_logup,
    },
    FiatShamirTranscript, StarkProtocolConfig,
};

use super::{layout::extract_recursion_vk_layout, Kb, Sc};

/// The knobs, each read once. `std::env::var` takes a process-wide lock and allocates a
/// `String`; these are consulted per child proof on the derive path.
///
/// The first three are measurement knobs, default OFF, enabled with `"1"`.
mod flags {
    use std::sync::LazyLock;

    /// Off unless explicitly enabled. Only `"1"` counts, so a stray value cannot turn a
    /// measurement arm on and have it scored as the default.
    fn set(name: &str) -> bool {
        std::env::var(name).is_ok_and(|v| v == "1")
    }

    /// On unless explicitly disabled. Only `"0"` counts, so a typo or an unrecognised value leaves
    /// the shipped path in place instead of silently reverting it.
    fn set_unless_off(name: &str) -> bool {
        std::env::var(name).map_or(true, |v| v != "0")
    }

    macro_rules! flag {
        ($ident:ident, $var:literal) => {
            pub(super) static $ident: LazyLock<bool> = LazyLock::new(|| set($var));
        };
    }

    macro_rules! flag_on_by_default {
        ($ident:ident, $var:literal) => {
            pub(super) static $ident: LazyLock<bool> = LazyLock::new(|| set_unless_off($var));
        };
    }

    flag!(WITNESS_HASH, "MLE_WITNESS_HASH");
    flag!(TRANSCRIPT_PROF, "MLE_TRANSCRIPT_PROF");
    flag!(WALKER_XCHECK, "MLE_WALKER_XCHECK");
    // Negative-test hook (see the module header): corrupts the padding lane of packed opened-row
    // blocks so that the memory bus of the proof using this witness cannot balance.
    flag!(TAMPER_PACKED_LANE, "N11_TAMPER_PACKED_LANE");

    // `MLE_REC_PARALLEL_CHILDREN` interprets a combine node's two children concurrently
    // (`Runtime::run_split`). **On by default**, `=0` puts the node back on one thread. The
    // record is the same either way — that is the gate the change is held to, and
    // `rec-emulate-replay` checks it by digest on a dumped node. A shipped path, not a
    // measurement: the module header's count of three does not include it.
    flag_on_by_default!(REC_PARALLEL_CHILDREN, "MLE_REC_PARALLEL_CHILDREN");

    // `MLE_REC_WAVEFRONT` runs convert emulations, and split combine children, by a per-program
    // plan with their Poseidon2 permutations batched (`mod wavefront`). **On by default**, `=0`
    // runs them in order. The record is the same either way, checked the same way as the split.
    // Echoed as `wave`.
    flag_on_by_default!(REC_WAVEFRONT, "MLE_REC_WAVEFRONT");
}

/// Every recursion knob and its resolved value — the one that selects a shipped path included, so a
/// layer above can state its whole environment contract from this one table.
///
/// Each is a `LazyLock`: the value here is the one this process uses for the rest of its life, so
/// no layer above can offer a setter for it.
#[doc(hidden)]
pub fn witness_flags() -> [(&'static str, bool); 6] {
    [
        ("MLE_WITNESS_HASH", *flags::WITNESS_HASH),
        ("MLE_TRANSCRIPT_PROF", *flags::TRANSCRIPT_PROF),
        ("MLE_WALKER_XCHECK", *flags::WALKER_XCHECK),
        ("MLE_REC_PARALLEL_CHILDREN", *flags::REC_PARALLEL_CHILDREN),
        ("MLE_REC_WAVEFRONT", *flags::REC_WAVEFRONT),
        ("N11_TAMPER_PACKED_LANE", *flags::TAMPER_PACKED_LANE),
    ]
}

/// How many of the interpreter's probes are on.
///
/// Rule 1 of the module header, applied to knobs that live a layer down: this inflates
/// `emulate_ms`, so an arm that set it is not comparable with a shipped run, and the timing line
/// has to say so. A count rather than a flag because there used to be three and may be again.
/// `MLE_REC_EMULATE_DUMP` is excluded — it runs outside the bracket and so cannot move the
/// number.
fn interpreter_probes() -> u8 {
    u8::from(*emulator_profile::PROFILE)
}

// ─── Witness packing ──────────────────────────────────────────────────────────

pub(crate) use pico_verifier::hash::digest_to_u32s;

/// Every `Hint` output consumes exactly one witness block — one instruction may carry several
/// (batched hints), so this counts outputs, not instructions. A mismatch means the program and the
/// stream disagree about the order or the shape of something, and it is far cheaper to catch here
/// than inside the interpreter.
fn assert_hint_count(kind: &str, program: &RecursionProgram<Kb>, stream: &VecDeque<Block<Kb>>) {
    let hint_count: usize = program
        .instructions
        .iter()
        .map(|i| match i {
            Instruction::Hint(h) => h.output_addrs_mults.len(),
            _ => 0,
        })
        .sum();
    assert_eq!(
        hint_count,
        stream.len(),
        "{kind} program expects {hint_count} hint blocks but witness_stream has {} blocks",
        stream.len()
    );
}

/// Pack one base-field element into a witness [`Block`].
fn kb_to_block(f: Kb) -> Block<Kb> {
    Block::from(f)
}

/// Pack one extension-field element into a witness [`Block`] (all `EXTENSION_DEGREE` coefficients).
fn ef_to_block(ef: EF) -> Block<Kb> {
    Block::from(ef.as_basis_coefficients_slice())
}
const _: () = assert!(
    EXTENSION_DEGREE == <EF as BasedVectorSpace<Kb>>::DIMENSION,
    "a Block holds exactly the coefficients of one EF element"
);

/// The global LogUp's fields of a recursion public-value vector: the fractional sum `(p, q)`
/// and the real-row count.
pub(crate) fn global_sum_and_row_count(pvs: &[Kb]) -> ((EF, EF), Kb) {
    let col = RECURSION_PUBLIC_VALUES_COL_MAP;
    let coeffs = |at: usize| -> EF {
        let coeffs: [Kb; EXTENSION_DEGREE] = std::array::from_fn(|j| pvs[col.global_sum[at + j]]);
        EF::from_basis_coefficients_slice(&coeffs).expect("five coefficients make an element")
    };
    (
        (coeffs(0), coeffs(EXTENSION_DEGREE)),
        pvs[col.global_row_count],
    )
}

/// Tests only: whether a tree that ends at chunk cursor 1 (an empty execution) is let through
/// to the circuit. See [`let_empty_executions_reach_the_circuit_for_testing`].
static EMPTY_EXECUTIONS_REACH_THE_CIRCUIT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Tests only, for the process: witness generation stops, with a sentence, on a complete root
/// or a deferred child whose chunk cursor ends at 1, an execution of no chunk, before anything
/// is proved. After this call it hints a zero where the circuit asks for the inverse of
/// `next_chunk − 1` instead, which no circuit accepts, so that a negative test sees the circuit
/// refuse such a tree and not the host.
#[doc(hidden)]
pub fn let_empty_executions_reach_the_circuit_for_testing() {
    EMPTY_EXECUTIONS_REACH_THE_CIRCUIT.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The hint a completeness block takes for `next_chunk != 1`: the inverse of `next_chunk − 1`.
/// `what` names the node in the refusal of an empty execution.
fn inverse_past_cursor_one(next_chunk: Kb, what: &str) -> Kb {
    let diff = next_chunk - Kb::ONE;
    if diff == Kb::ZERO
        && EMPTY_EXECUTIONS_REACH_THE_CIRCUIT.load(std::sync::atomic::Ordering::Relaxed)
    {
        return Kb::ZERO;
    }
    assert!(
        diff != Kb::ZERO,
        "{what} with next_chunk == 1 (empty execution)"
    );
    diff.inverse()
}

/// The hints of the global LogUp's part of a completeness block (the circuit's
/// `assert_global_logup_closed`), for a node whose public values carry the sum `(_, q)` and the count
/// `count`: the inverse of `q` ([`EXTENSION_DEGREE`] elements), then the 21 bits of
/// `max_count − count`, low bit first.
///
/// `max_count` is the limit the program was built with: `MAX_COUNT`, or a test's lower one.
///
/// A zero `q` or a count over the limit has no valid hints; zeros are pushed and the circuit
/// refuses them.
fn push_global_logup_closure_hints(
    stream: &mut VecDeque<Block<Kb>>,
    q: EF,
    count: Kb,
    max_count: u64,
) {
    let q_inv = q.try_inverse().unwrap_or(EF::ZERO);
    for &coeff in q_inv.as_basis_coefficients_slice() {
        stream.push_back(kb_to_block(coeff));
    }
    let slack = max_count.saturating_sub(count.as_canonical_u32() as u64);
    for i in 0..21 {
        stream.push_back(kb_to_block(Kb::from_u32(((slack >> i) & 1) as u32)));
    }
}

/// FNV-1a-64 over every limb of every block, in stream order. Order-sensitive by construction:
/// two streams holding the same blocks in a different order hash differently, which is what makes
/// it usable as an `MLE_WITNESS_HASH` fingerprint of the stream a node actually built.
///
/// Comparable only WITHIN one run (module header, rule 2).
fn fnv1a_witness_stream(stream: &VecDeque<Block<Kb>>) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for block in stream {
        for limb in block.0 {
            for byte in limb.as_canonical_u32().to_le_bytes() {
                h = (h ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
    }
    h
}

// ─── WHIR query-index extraction via transcript replay ───────────────────────

/// One transcript operation as executed by the native verifier. `sample_bits` and `check_witness`
/// are trait default impls routed through `sample`/`observe`, so these four variants cover every
/// sponge operation a verify performs.
#[derive(Clone)]
enum TOp {
    Obs(<Sc as StarkProtocolConfig>::F),
    ObsCommit(<Sc as StarkProtocolConfig>::Digest),
    Sample,
    SampleBits(usize),
}

/// A [`DuplexSponge`] transcript that records every `sample_bits(bits) -> value`,
/// used to replay the RISCV verifier's Fiat-Shamir transcript and recover the WHIR
/// query indices the recursion circuit must witness.
#[derive(Clone)]
struct QueryExtractor {
    inner: DuplexSponge,
    recorded: Vec<(usize, u64)>,
    /// `MLE_TRANSCRIPT_PROF`: record the full op sequence for a timed replay. Off ⇒ `ops` stays
    /// empty and is never reserved.
    profile: bool,
    ops: Vec<TOp>,
    /// Op tally by kind, accumulated as `ops` is filled. The profile block below therefore walks
    /// `ops` once (to replay it) rather than twice.
    n_obs: usize,
    n_obs_commit: usize,
    n_sample: usize,
    n_sample_bits: usize,
}

impl QueryExtractor {
    fn new(profile: bool) -> Self {
        Self {
            inner: DuplexSponge::from(default_koalabear_poseidon2_16()),
            recorded: Vec::new(),
            profile,
            ops: Vec::new(),
            n_obs: 0,
            n_obs_commit: 0,
            n_sample: 0,
            n_sample_bits: 0,
        }
    }
}

impl FiatShamirTranscript<Sc> for QueryExtractor {
    fn observe(&mut self, value: <Sc as StarkProtocolConfig>::F) {
        FiatShamirTranscript::<Sc>::observe(&mut self.inner, value);
        if self.profile {
            self.ops.push(TOp::Obs(value));
            self.n_obs += 1;
        }
    }
    fn sample(&mut self) -> <Sc as StarkProtocolConfig>::F {
        let result = FiatShamirTranscript::<Sc>::sample(&mut self.inner);
        if self.profile {
            self.ops.push(TOp::Sample);
            self.n_sample += 1;
        }
        result
    }
    fn observe_commit(&mut self, digest: <Sc as StarkProtocolConfig>::Digest) {
        FiatShamirTranscript::<Sc>::observe_commit(&mut self.inner, digest);
        if self.profile {
            self.ops.push(TOp::ObsCommit(digest));
            self.n_obs_commit += 1;
        }
    }
    fn sample_bits(&mut self, bits: usize) -> u64 {
        let result = FiatShamirTranscript::<Sc>::sample_bits(&mut self.inner, bits);
        self.recorded.push((bits, result));
        if self.profile {
            self.ops.push(TOp::SampleBits(bits));
            self.n_sample_bits += 1;
        }
        result
    }
}

/// Replay the RISCV proof's Fiat-Shamir transcript to recover the WHIR query indices.
/// Outer index = WHIR round, inner = query index within the round.
///
/// The recorded `sample_bits` calls follow the protocol order:
///   logup_pow (×1 if > 0), mu_pow (×1 if > 0), then per WHIR round:
///   folding_pow (×k_whir if > 0), query_phase_pow (×1 if > 0), query indices (×num_queries).
fn derive_whir_query_indices(
    riscv_vk: &MultiStarkVerifyingKey<Sc>,
    proof: &Proof<Sc>,
    vk_layout: &RecursionVkLayout,
) -> Vec<Vec<usize>> {
    // The check-free pass drives the transcript. The full verify's verdict is discarded either
    // way — only the sponge's final state is read — so the two paths differ solely in the
    // algebraic work performed alongside the walk; `walker_xcheck` holds them to the same indices.
    derive_whir_query_indices_with(riscv_vk, proof, vk_layout, true, None)
}

/// [`derive_whir_query_indices`] for a child in the external LogUp challenge mode, a group
/// proof of the global LogUp, under the challenges it was proved with.
fn derive_whir_query_indices_external(
    vk: &MultiStarkVerifyingKey<Sc>,
    proof: &Proof<Sc>,
    vk_layout: &RecursionVkLayout,
    challenges: (EF, EF),
) -> Vec<Vec<usize>> {
    derive_whir_query_indices_with(vk, proof, vk_layout, true, Some(challenges))
}

/// `MLE_WALKER_XCHECK`: assert the transcript-only walk and the full verify derive the same query
/// indices for this proof. No-op with the flag unset.
///
/// **Callers must invoke this before starting their timers** (module header, rule 2): it performs
/// two derives of its own, and the shipped path's one derive is what `derive_us` is for.
///
/// On disagreement it panics. A wrong query index would otherwise be caught only by the recursion
/// circuit's `assert_f_eq` against its in-circuit transcript sample
/// (`vm/src/mle/compiler/recursion/lowering.rs`), i.e. as a rejected proof much later.
fn walker_xcheck(
    riscv_vk: &MultiStarkVerifyingKey<Sc>,
    proof: &Proof<Sc>,
    vk_layout: &RecursionVkLayout,
    external: Option<(EF, EF)>,
) {
    if !*flags::WALKER_XCHECK {
        return;
    }
    let verified = derive_whir_query_indices_with(riscv_vk, proof, vk_layout, false, external);
    let walked = derive_whir_query_indices_with(riscv_vk, proof, vk_layout, true, external);
    assert_eq!(
        verified, walked,
        "MLE_WALKER_XCHECK: the transcript-only walk derived different query indices than the \
         full verify on this proof"
    );
    let indices: usize = verified.iter().map(|round| round.len()).sum();
    // Printed only past the assert, so the line is both the arm proof and the verdict.
    tracing::info!(
        target: "bench",
        "walker_xcheck: rounds = {}, indices = {indices}, agree = 1",
        verified.len()
    );
}

/// [`derive_whir_query_indices`] with the transcript driver chosen explicitly: `walker` selects
/// `replay_transcript` (transcript only, no verdict) over `verify`. Both drive the identical
/// observe/sample sequence, pinned by `verifier::tests::replay_matches_verify_*` in `mle-core`.
///
/// The trade `walker = true` accepts: the `verify` arm's verdict is thrown away, but reaching it at
/// all means the host rejected a bad child proof HERE. The walker arm does not, so a prover-side
/// defect first surfaces at the recursion circuit's in-circuit `assert_f_eq`, which is far harder
/// to localise. `MLE_VERIFY=1` (read in `distributed-vm`) restores a host-side verify of every
/// chunk proof and is the compensating check when one is wanted.
///
/// `external` carries the LogUp challenges of a child in the external challenge mode, which
/// absorbs them where an internal-mode child grinds and samples its own.
fn derive_whir_query_indices_with(
    riscv_vk: &MultiStarkVerifyingKey<Sc>,
    proof: &Proof<Sc>,
    vk_layout: &RecursionVkLayout,
    walker: bool,
    external: Option<(EF, EF)>,
) -> Vec<Vec<usize>> {
    assert_eq!(
        external.is_some(),
        vk_layout.external_logup,
        "the child's LogUp challenge mode and the replay's entry point disagree"
    );
    let params = &riscv_vk.inner.params;
    let config = KoalaBearPoseidon2Config::default_from_params(params.clone());

    let profile = *flags::TRANSCRIPT_PROF;
    let mut extractor = QueryExtractor::new(profile);
    let t_verify = std::time::Instant::now();
    match (walker, external) {
        (true, None) => {
            replay_transcript(&config, riscv_vk, proof, &mut extractor)
                .expect("transcript replay: the walk must complete to derive query indices");
        }
        (false, None) => {
            verify(&config, riscv_vk, proof, &mut extractor)
                .expect("transcript replay: proof must be valid to derive query indices");
        }
        (true, Some((alpha, beta))) => {
            replay_transcript_with_external_logup(
                &config,
                riscv_vk,
                proof,
                &mut extractor,
                alpha,
                beta,
            )
            .expect("transcript replay: the walk must complete to derive query indices");
        }
        (false, Some((alpha, beta))) => {
            // The sum is the caller's to read from the proof; here only the walk matters.
            let _sum =
                verify_with_external_logup(&config, riscv_vk, proof, &mut extractor, alpha, beta)
                    .expect("transcript replay: proof must be valid to derive query indices");
        }
    }
    let verify_us = t_verify.elapsed().as_micros();
    if profile {
        // Sponge-only lower bound on this derive: a transcript-walker that observes and samples
        // exactly what `verify` does, but performs none of the algebraic checks, cannot beat the
        // replay below. `verify_us` is INFLATED while this flag is on (the recording runs inside
        // it), so read the clean derive cost from a flag-off cell; `replay_us` is not inflated —
        // the recording completes before the replay timer starts and does nothing inside it.
        let mut sponge = DuplexSponge::from(default_koalabear_poseidon2_16());
        let t_replay = std::time::Instant::now();
        for op in &extractor.ops {
            match *op {
                TOp::Obs(v) => FiatShamirTranscript::<Sc>::observe(&mut sponge, v),
                TOp::ObsCommit(d) => FiatShamirTranscript::<Sc>::observe_commit(&mut sponge, d),
                TOp::Sample => {
                    // The sampled element is deliberately dropped: this loop only reproduces the
                    // sponge work. Plonky3 0.5 marks field elements `#[must_use]`.
                    let _ = FiatShamirTranscript::<Sc>::sample(&mut sponge);
                }
                TOp::SampleBits(bits) => {
                    FiatShamirTranscript::<Sc>::sample_bits(&mut sponge, bits);
                }
            }
        }
        let replay_us = t_replay.elapsed().as_micros();
        tracing::info!(
            target: "bench",
            "transcript_prof: walker = {}, verify_us = {verify_us}, replay_us = {replay_us}, \
             observe = {}, observe_commit = {}, sample = {}, sample_bits = {}",
            walker as u8,
            extractor.n_obs,
            extractor.n_obs_commit,
            extractor.n_sample,
            extractor.n_sample_bits
        );
    }
    let recorded = &extractor.recorded;

    let k_whir = params.k_whir();
    let num_whir_rounds = vk_layout.num_whir_rounds;
    let logup_pow_bits = params.logup.pow_bits;
    let mu_pow_bits = params.whir.mu_pow_bits;
    let folding_pow_bits = params.whir.folding_pow_bits;
    let query_phase_pow_bits = params.whir.query_phase_pow_bits;

    let mut pos = 0usize;
    // An external-mode child grinds nothing for its LogUp challenges, whatever the bit count
    // its parameters carry.
    if logup_pow_bits > 0 && external.is_none() {
        pos += 1;
    }
    if mu_pow_bits > 0 {
        pos += 1;
    }

    let mut query_indices = Vec::with_capacity(num_whir_rounds);
    let mut expected_pos = pos;
    for r in 0..num_whir_rounds {
        if folding_pow_bits > 0 {
            pos += k_whir;
        }
        if query_phase_pow_bits > 0 {
            pos += 1;
        }
        let num_q = vk_layout.num_queries_per_whir_round[r];
        let round_indices: Vec<usize> = (0..num_q)
            .map(|_| {
                let qi = recorded[pos].1 as usize;
                pos += 1;
                qi
            })
            .collect();
        expected_pos = pos;
        query_indices.push(round_indices);
    }
    // The position walk must consume exactly the recorded sample_bits calls. A mismatch means
    // the replayed Fiat-Shamir transcript order no longer matches the verifier (e.g. a changed
    // grind or sampling order) — fail loudly rather than silently reading query indices from
    // wrong offsets.
    assert_eq!(
        recorded.len(),
        expected_pos,
        "derive_whir_query_indices: recorded {} sample_bits calls but expected {} \
         (logup_pow={} mu_pow={} folding_pow={} query_pow={} k_whir={} rounds={} n_logup={})",
        recorded.len(),
        expected_pos,
        logup_pow_bits,
        mu_pow_bits,
        folding_pow_bits,
        query_phase_pow_bits,
        k_whir,
        num_whir_rounds,
        vk_layout.n_logup,
    );
    query_indices
}

// ─── push_proof_to_witness_stream ─────────────────────────────────────────────

/// Push all proof field values to `witness_stream` in the same order that the
/// verify program reads them via `Hint` instructions.
///
/// `query_indices[r][q]` must hold the Fiat-Shamir-derived query index for WHIR round `r`,
/// query `q`.  Compute it with `derive_whir_query_indices` before calling this function.
///
/// `pre_hash_baked`: the program verifies this child with its vk pre-hash a baked constant
/// (`verify_one_of_row`: a recursion child of a parent in whitelist mode), so the stream does
/// not carry it. An external-mode child's is baked whatever this says.
fn push_proof_to_witness_stream(
    witness_stream: &mut VecDeque<Block<Kb>>,
    vk: &RecursionVkLayout,
    riscv_vk: &MultiStarkVerifyingKey<Sc>,
    proof: &Proof<Sc>,
    query_indices: &[Vec<usize>],
    pre_hash_baked: bool,
) {
    let params = &riscv_vk.inner.params;
    let per_air_vk = &riscv_vk.inner.per_air;
    let num_airs = per_air_vk.len();
    // Merged-preprocessed child vks: the merged commit itself is WITNESSED (pushed below);
    // per-air mode witnesses the app-identity commit (program table) and bakes only
    // machine-fixed ones (byte table). Presence flags and log_heights are never streamed: the
    // circuit absorbs the layout's baked values (`verify_one`).
    let merged_prep = vk.merged_preprocessed_commit.is_some();

    // ── Phase 1: VK hash + common_main_commit ───────────────────────────────
    // Where the program reads the vk pre-hash from the stream, push the ACTUAL vk's pre_hash,
    // not `vk.vk_pre_hash` from the layout parameter. Where it bakes it (an external-mode child;
    // a recursion child in whitelist mode), it is not on the stream: a child whose key hashes
    // to something else than the baked value then fails in the circuit, at its transcript or at
    // its whitelist leaf.
    if !vk.external_logup && !pre_hash_baked {
        let vk_pre_hash = digest_to_u32s(&riscv_vk.pre_hash);
        for &h in &vk_pre_hash {
            witness_stream.push_back(kb_to_block(Kb::from_u32(h)));
        }
    }
    for f in proof.common_main_commit {
        witness_stream.push_back(kb_to_block(f));
    }
    // Merged-preprocessed commitment: witnessed by the circuit right after common_main_commit
    // (the child's program identity; see the witnessing note in `verify_one`).
    if let Some(commit) = riscv_vk.inner.merged_preprocessed_commit {
        for f in commit {
            witness_stream.push_back(kb_to_block(f));
        }
    }

    // ── Phase 2: per-AIR preamble ────────────────────────────────────────────
    // Matches the actual STARK verifier protocol, less what the circuit bakes:
    //   - is_air_present and log_height are layout constants in the circuit, never pushed.
    //   - Absent AIRs push nothing.
    //   - Present AIRs push cached_commits and PVs.
    // Machine-fixed preprocessed commits (byte) are baked as VK constants; app-identity ones
    // (program table) are pushed here (see the app_preprocessed branch below).
    for air_id in 0..num_airs {
        let avk = &per_air_vk[air_id];
        let vdata = proof.trace_vdata[air_id].as_ref();
        let is_present = vdata.is_some();

        if let Some(vd) = vdata {
            // Preprocessed handling, per the verify program's `verify_one`:
            //   - no per-air preprocessed, or merged mode → the circuit absorbs the baked
            //     log_height, push nothing;
            //   - app-identity preprocessed (RISC-V program table) → its commit is WITNESSED (the
            //     circuit `observe_digest_addrs` it); push the 8 commit elements here, matching
            //     the transcript position a baked const would occupy;
            //   - other per-air preprocessed (byte table) → commit is a baked VK constant, push
            //     nothing.
            if let Some(pdata) = avk
                .preprocessed_data
                .as_ref()
                .filter(|_| !merged_prep && vk.per_air[air_id].app_preprocessed)
            {
                for f in pdata.commit {
                    witness_stream.push_back(kb_to_block(f));
                }
            }
            // Cached commits.
            for &commit in &vd.cached_commitments {
                for f in commit {
                    witness_stream.push_back(kb_to_block(f));
                }
            }
            // Public values (actual, not padded).
            let pvs = proof
                .public_values
                .get(air_id)
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            for &pv in pvs {
                witness_stream.push_back(kb_to_block(pv));
            }
        }
        // Absent non-required AIRs: nothing pushed; no preamble.
        // Check for non-empty PVs in absent AIRs (would cause transcript mismatch).
        if !is_present {
            let absent_pvs = proof
                .public_values
                .get(air_id)
                .map(|v| v.len())
                .unwrap_or(0);
            if absent_pvs > 0 {
                tracing::warn!("ABSENT AIR {} has {} public values (non-empty!) — RISCV verifier absorbs these but circuit doesn't!",
                    air_id, absent_pvs);
            }
        }
    }

    // ── Phase 3: GKR ────────────────────────────────────────────────────────
    let gkr = &proof.gkr_proof;

    // check_witness(logup_pow_bits): observe pow_witness if bits > 0. An external-mode child
    // grinds nothing: its challenges are the caller's.
    if vk.logup_pow_bits > 0 && !vk.external_logup {
        witness_stream.push_back(kb_to_block(gkr.logup_pow_witness));
    }

    let total_gkr_rounds = vk.l_skip + vk.n_logup;
    if vk.n_logup > 0 {
        // An external-mode proof's numerator claim (1 EF block), ahead of q0_claim.
        if vk.external_logup {
            let p0_claim = gkr
                .p0_claim
                .expect("an external-mode proof carries its numerator claim");
            witness_stream.push_back(ef_to_block(p0_claim));
        }
        // q0_claim (1 EF block)
        witness_stream.push_back(ef_to_block(gkr.q0_claim));

        // layer_claims[0]: p_xi_0, q_xi_0, p_xi_1, q_xi_1
        let (p0, q0, p1, q1) = gkr
            .claims_per_layer
            .first()
            .map(|c| (c.p_xi_0, c.q_xi_0, c.p_xi_1, c.q_xi_1))
            .unwrap_or((EF::ZERO, EF::ZERO, EF::ZERO, EF::ZERO));
        witness_stream.push_back(ef_to_block(p0));
        witness_stream.push_back(ef_to_block(q0));
        witness_stream.push_back(ef_to_block(p1));
        witness_stream.push_back(ef_to_block(q1));

        for round in 1..total_gkr_rounds {
            // sumcheck polys for this round (round sub-rounds, each [s1, s2, s3])
            let polys = gkr.sumcheck_polys.get(round - 1);
            for sub in 0..round {
                let evals = polys
                    .and_then(|p| p.get(sub))
                    .copied()
                    .unwrap_or([EF::ZERO; 3]);
                witness_stream.push_back(ef_to_block(evals[0]));
                witness_stream.push_back(ef_to_block(evals[1]));
                witness_stream.push_back(ef_to_block(evals[2]));
            }
            // layer_claims[round]
            let (p0, q0, p1, q1) = gkr
                .claims_per_layer
                .get(round)
                .map(|c| (c.p_xi_0, c.q_xi_0, c.p_xi_1, c.q_xi_1))
                .unwrap_or((EF::ZERO, EF::ZERO, EF::ZERO, EF::ZERO));
            witness_stream.push_back(ef_to_block(p0));
            witness_stream.push_back(ef_to_block(q0));
            witness_stream.push_back(ef_to_block(p1));
            witness_stream.push_back(ef_to_block(q1));
        }
    }

    // ── Phase 4: BatchConstraint ─────────────────────────────────────────────
    let bc = &proof.batch_constraint_proof;

    // Num + denom terms: push only for PRESENT AIRs (matches RISCV verifier transcript).
    // bc.numerator_term_per_air is indexed by the proof's trace_id ordering
    // (prover sort-for-stacking order: height-descending for different heights,
    // or equivalently air_id order for equal heights as in RISCV chips within one chunk).
    for (&num, &den) in bc
        .numerator_term_per_air
        .iter()
        .zip(bc.denominator_term_per_air.iter())
    {
        witness_stream.push_back(ef_to_block(num));
        witness_stream.push_back(ef_to_block(den));
    }

    // univariate_round_coeffs
    for &c in &bc.univariate_round_coeffs {
        witness_stream.push_back(ef_to_block(c));
    }

    // sumcheck_round_polys: n_max rounds (use actual n_max from proof heights).
    let n_max = vk.n_max;
    let s_deg = vk.max_constraint_degree + 1;
    for round in 0..n_max {
        let evals = bc.sumcheck_round_polys.get(round);
        for col in 0..s_deg {
            let v = evals.and_then(|e| e.get(col)).copied().unwrap_or(EF::ZERO);
            witness_stream.push_back(ef_to_block(v));
        }
    }

    tracing::debug!(
        "push Phase4a start: stream_len={} bc_col_openings_len={} trace_ordering_len={}",
        witness_stream.len(),
        bc.column_openings.len(),
        vk.trace_ordering.len()
    );
    // Column openings: push in trace_id order (matching bc.column_openings layout).
    // Phase 4a: common main columns for each trace (trace_id order).
    // We iterate over ALL AIRs in vk.trace_ordering.
    // Absent AIRs are SKIPPED entirely — the circuit uses addr_zero for them without reading
    // from the stream, so we must not push anything for absent AIRs here.
    //
    // bc.column_openings is indexed by present-trace position (0..num_present), while
    // trace_ordering ranges over all AIRs in identity order; for present AIRs that don't start
    // at index 0 these differ, so use present_trace_idx as the column_openings index.
    let mut present_trace_idx_4a = 0usize;
    for &air_idx in vk.trace_ordering.iter() {
        if !vk.per_air[air_idx].is_present {
            continue; // absent AIR: circuit uses addr_zero, no stream reads
        }
        let air_openings = bc.column_openings.get(present_trace_idx_4a);
        present_trace_idx_4a += 1;
        let common_main = air_openings
            .and_then(|v| v.first())
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let n_cols = vk.per_air[air_idx].num_common_main_cols;
        let need_rot = vk.per_air[air_idx].need_rot;
        // The proof's opening slice must exactly cover the columns the layout expects. A
        // shorter slice was previously silently zero-padded, masking a VK-layout/proof width
        // mismatch that then desynced the whole witness stream far downstream — assert instead.
        let expected = if need_rot { n_cols * 2 } else { n_cols };
        assert_eq!(
            common_main.len(),
            expected,
            "Phase4a common-main opening width mismatch for air_id={air_idx}: got {} expected {} \
             (n_cols={n_cols}, need_rot={need_rot})",
            common_main.len(),
            expected,
        );
        if need_rot {
            for col in 0..n_cols {
                witness_stream.push_back(ef_to_block(common_main[col * 2]));
                witness_stream.push_back(ef_to_block(common_main[col * 2 + 1]));
            }
        } else {
            for col in 0..n_cols {
                witness_stream.push_back(ef_to_block(common_main[col]));
            }
        }
    }

    let phase4b_start_len = witness_stream.len();
    tracing::debug!("push Phase4b start: stream_len={}", phase4b_start_len);
    // Phase 4b: preprocessed + cached columns for each trace (trace_id order).
    // Same rule as Phase 4a: skip absent AIRs entirely (circuit uses addr_zero for them).
    // Same present_trace_idx indexing as Phase 4a.
    let mut present_trace_idx_4b = 0usize;
    for &air_idx in vk.trace_ordering.iter() {
        if !vk.per_air[air_idx].is_present {
            continue; // absent AIR: circuit uses addr_zero, no stream reads
        }
        let air_openings = bc.column_openings.get(present_trace_idx_4b);
        present_trace_idx_4b += 1;
        let avk = &per_air_vk[air_idx];
        let need_rot = avk.params.need_rot;
        let mut part_idx = 1usize;

        if avk.preprocessed_data.is_some() {
            let part = air_openings
                .and_then(|v| v.get(part_idx))
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            let n_cols = vk.per_air[air_idx].num_preprocessed_cols;
            let expected = if need_rot { n_cols * 2 } else { n_cols };
            assert_eq!(
                part.len(),
                expected,
                "Phase4b preprocessed opening width mismatch for air_id={air_idx}: got {} \
                 expected {} (n_cols={n_cols}, need_rot={need_rot})",
                part.len(),
                expected,
            );
            if need_rot {
                for col in 0..n_cols {
                    witness_stream.push_back(ef_to_block(part[col * 2]));
                    witness_stream.push_back(ef_to_block(part[col * 2 + 1]));
                }
            } else {
                for col in 0..n_cols {
                    witness_stream.push_back(ef_to_block(part[col]));
                }
            }
            part_idx += 1;
        }

        for (j, &w) in avk.params.width.cached_mains.iter().enumerate() {
            let part = air_openings
                .and_then(|v| v.get(part_idx + j))
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            let expected = if need_rot { w * 2 } else { w };
            assert_eq!(
                part.len(),
                expected,
                "Phase4b cached-main[{j}] opening width mismatch for air_id={air_idx}: got {} \
                 expected {} (w={w}, need_rot={need_rot})",
                part.len(),
                expected,
            );
            if need_rot {
                for col in 0..w {
                    witness_stream.push_back(ef_to_block(part[col * 2]));
                    witness_stream.push_back(ef_to_block(part[col * 2 + 1]));
                }
            } else {
                for col in 0..w {
                    witness_stream.push_back(ef_to_block(part[col]));
                }
            }
        }
    }

    // Compute expected vs actual for Phase4b (debug builds only).
    #[cfg(debug_assertions)]
    {
        let expected_4b: usize = vk
            .trace_ordering
            .iter()
            .map(|&air_id| {
                let air = &vk.per_air[air_id];
                let mult = if air.need_rot { 2 } else { 1 };
                let preproc = if air.has_preprocessed {
                    air.num_preprocessed_cols * mult
                } else {
                    0
                };
                let cached: usize = air.cached_main_widths.iter().map(|&w| w * mult).sum();
                preproc + cached
            })
            .sum();
        let actual_4b = witness_stream.len() - phase4b_start_len;
        tracing::debug!(
            "push Phase4b done: expected={} actual={} diff={}",
            expected_4b,
            actual_4b,
            expected_4b as isize - actual_4b as isize
        );
        // Log per-AIR breakdown for non-zero contributions
        for &air_id in &vk.trace_ordering {
            let air = &vk.per_air[air_id];
            let mult = if air.need_rot { 2 } else { 1 };
            let preproc = if air.has_preprocessed {
                air.num_preprocessed_cols * mult
            } else {
                0
            };
            let cached: usize = air.cached_main_widths.iter().map(|&w| w * mult).sum();
            if preproc + cached > 0 {
                let is_present = per_air_vk[air_id].preprocessed_data.is_some()
                    || !per_air_vk[air_id].params.width.cached_mains.is_empty();
                tracing::debug!(
                    "  Phase4b air_id={} preproc={} cached={} need_rot={} present_in_trace={}",
                    air_id,
                    preproc,
                    cached,
                    air.need_rot,
                    is_present
                );
            }
        }
    }
    let phase5_start_len = witness_stream.len();
    tracing::debug!("push Phase5 start: stream_len={}", phase5_start_len);
    // ── Phase 5: Stacking ────────────────────────────────────────────────────
    let stk = &proof.stacking_proof;

    // Diagnostic: compare computed stacking_widths with actual proof openings per commit
    // (debug builds only; the hard width invariant is enforced in the openings loop below).
    #[cfg(debug_assertions)]
    {
        let actual_widths: Vec<usize> = stk.stacking_openings.iter().map(|v| v.len()).collect();
        if actual_widths != vk.stacking_widths {
            tracing::warn!(
                "push_proof_to_witness_stream: stacking width MISMATCH — \
                 computed={:?} actual={:?} n_stack={} l_skip={} n_max={} n_logup={} \
                 trace_ordering={:?}",
                vk.stacking_widths,
                actual_widths,
                vk.n_stack,
                vk.l_skip,
                vk.n_max,
                vk.n_logup,
                vk.trace_ordering,
            );
        } else {
            tracing::debug!(
                "push_proof_to_witness_stream: stacking_widths match: {:?}",
                vk.stacking_widths
            );
        }
        if stk.stacking_openings.len() != vk.stacking_widths.len() {
            tracing::warn!(
                "push_proof_to_witness_stream: stacking num_commits MISMATCH — \
                 computed_commits={} actual_commits={}",
                vk.stacking_widths.len(),
                stk.stacking_openings.len(),
            );
        }
        if stk.sumcheck_round_polys.len() != vk.n_stack {
            tracing::warn!(
                "push_proof_to_witness_stream: stacking sumcheck rounds MISMATCH — \
                 computed_n_stack={} actual_rounds={}",
                vk.n_stack,
                stk.sumcheck_round_polys.len(),
            );
        }
        let gkr = &proof.gkr_proof;
        let total_gkr_rounds = vk.l_skip + vk.n_logup;
        let expected_sumcheck_polys = if total_gkr_rounds > 0 {
            total_gkr_rounds - 1
        } else {
            0
        };
        if gkr.sumcheck_polys.len() != expected_sumcheck_polys {
            tracing::warn!(
                "push_proof_to_witness_stream: GKR sumcheck polys MISMATCH — \
                 expected={} actual={} (n_logup={} l_skip={})",
                expected_sumcheck_polys,
                gkr.sumcheck_polys.len(),
                vk.n_logup,
                vk.l_skip,
            );
        }
        let bc = &proof.batch_constraint_proof;
        if bc.sumcheck_round_polys.len() != vk.n_max {
            tracing::warn!(
                "push_proof_to_witness_stream: BC sumcheck rounds MISMATCH — \
                 computed_n_max={} actual_rounds={}",
                vk.n_max,
                bc.sumcheck_round_polys.len(),
            );
        }
        tracing::info!(
            "push_proof_to_witness_stream: proof structure — n_logup={} n_max={} n_stack={} \
             l_skip={} stacking_commits={} stacking_widths={:?} \
             gkr_polys={} bc_polys={} stk_polys={}",
            vk.n_logup,
            vk.n_max,
            vk.n_stack,
            vk.l_skip,
            stk.stacking_openings.len(),
            vk.stacking_widths,
            gkr.sumcheck_polys.len(),
            bc.sumcheck_round_polys.len(),
            stk.sumcheck_round_polys.len(),
        );
    }

    // univariate_stk_coeffs
    for &c in &stk.univariate_round_coeffs {
        witness_stream.push_back(ef_to_block(c));
    }

    // sumcheck_round_polys (n_stack rounds)
    for round in 0..vk.n_stack {
        let evals = stk
            .sumcheck_round_polys
            .get(round)
            .copied()
            .unwrap_or([EF::ZERO; 2]);
        witness_stream.push_back(ef_to_block(evals[0])); // s_j_1
        witness_stream.push_back(ef_to_block(evals[1])); // s_j_2
    }

    // stacking_openings: per commit, per col. Use stacking_widths order.
    for (commit_idx, &width) in vk.stacking_widths.iter().enumerate() {
        let opening = stk
            .stacking_openings
            .get(commit_idx)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        // Same invariant as Phase 4: the computed stacking width must match the proof's
        // actual opening width (also catches a num-commits mismatch, where a missing commit
        // yields an empty slice), else the stream would be silently zero-padded.
        assert_eq!(
            opening.len(),
            width,
            "Phase5 stacking opening width mismatch at commit {commit_idx}: got {} expected {}",
            opening.len(),
            width,
        );
        for col in 0..width {
            witness_stream.push_back(ef_to_block(opening[col]));
        }
    }

    #[cfg(debug_assertions)]
    {
        let stk2 = &proof.stacking_proof;
        let expected_stk_univar = stk2.univariate_round_coeffs.len();
        let expected_stk_sumcheck = vk.n_stack * 2;
        let expected_stk_openings: usize = vk.stacking_widths.iter().sum();
        let expected_phase5 = expected_stk_univar + expected_stk_sumcheck + expected_stk_openings;
        let actual_phase5 = witness_stream.len() - phase5_start_len;
        tracing::debug!("push Phase6 start: stream_len={} Phase5: expected={} actual={} diff={} (univar={} sumcheck={} openings=sum{:?}={})",
            witness_stream.len(), expected_phase5, actual_phase5,
            expected_phase5 as isize - actual_phase5 as isize,
            expected_stk_univar, expected_stk_sumcheck, vk.stacking_widths, expected_stk_openings);
    }
    // ── Phase 6: WHIR ────────────────────────────────────────────────────────
    #[cfg(debug_assertions)]
    let phase6_start_len = witness_stream.len();
    let whir = &proof.whir_proof;
    let whir_params = &params.whir;

    tracing::debug!(
        "Phase6 params: num_rounds={} k_whir={} log_rs_domain={} log_final_poly_len={} \
         mu_pow_bits={} folding_pow_bits={} query_pow_bits={} num_queries={:?}",
        vk.num_whir_rounds,
        vk.k_whir,
        vk.log_rs_domain_size,
        vk.log_final_poly_len,
        vk.mu_pow_bits,
        whir_params.folding_pow_bits,
        whir_params.query_phase_pow_bits,
        &vk.num_queries_per_whir_round,
    );

    // check_witness(mu_pow_bits)
    if vk.mu_pow_bits > 0 {
        witness_stream.push_back(kb_to_block(whir.mu_pow_witness));
    }

    let mut sumcheck_iter = whir.whir_sumcheck_polys.iter();
    let mut fold_pow_iter = whir.folding_pow_witnesses.iter();

    for whir_round in 0..vk.num_whir_rounds {
        let is_final = whir_round == vk.num_whir_rounds - 1;
        let _round_start_len = witness_stream.len();

        for _ in 0..vk.k_whir {
            let evals = sumcheck_iter.next().copied().unwrap_or([EF::ZERO; 2]);
            witness_stream.push_back(ef_to_block(evals[0])); // ev1
            witness_stream.push_back(ef_to_block(evals[1])); // ev2
                                                             // check_witness(folding_pow_bits)
            if whir_params.folding_pow_bits > 0 {
                let pow = fold_pow_iter.next().copied().unwrap_or(Kb::ZERO);
                witness_stream.push_back(kb_to_block(pow));
            }
        }

        if is_final {
            for &ef in &whir.final_poly {
                witness_stream.push_back(ef_to_block(ef));
            }
        } else {
            // codeword_commit: 8 F
            let commit = whir
                .codeword_commits
                .get(whir_round)
                .copied()
                .unwrap_or_default();
            for f in commit {
                witness_stream.push_back(kb_to_block(f));
            }
            // ood_value
            let ood = whir.ood_values.get(whir_round).copied().unwrap_or(EF::ZERO);
            witness_stream.push_back(ef_to_block(ood));
        }

        // check_witness(query_phase_pow_bits)
        if whir_params.query_phase_pow_bits > 0 {
            let pow = whir
                .query_phase_pow_witnesses
                .get(whir_round)
                .copied()
                .unwrap_or(Kb::ZERO);
            witness_stream.push_back(kb_to_block(pow));
        }

        // WHIR query phase: push hinted data (zi_root, zi_root_inv, index_bits,
        // opened rows/EF values, and Merkle siblings) for each query.
        // Query indices come from the Fiat-Shamir transcript (pre-computed by the caller).
        let n_bits = vk.log_rs_domain_size - vk.k_whir - whir_round;
        // Verifier uses omega = two_adic_generator(log_rs_domain_size_r) where
        // log_rs_domain_size_r = log_rs_domain_size - whir_round (decrements by 1 per round).
        let log_rs_domain_size_r = vk.log_rs_domain_size - whir_round;
        let omega_full: Kb = TwoAdicField::two_adic_generator(log_rs_domain_size_r);

        let num_queries = vk
            .num_queries_per_whir_round
            .get(whir_round)
            .copied()
            .unwrap_or(0);

        for q in 0..num_queries {
            let query_index = query_indices[whir_round][q];

            // zi_root = omega_full^query_index  (matches verifier: zi_root = omega^index)
            let zi_root = omega_full.exp_u64(query_index as u64);
            // zi_root_inv: the circuit computes halving internally via addr_inv2.
            let zi_root_inv = Field::inverse(&zi_root);

            // Push zi_root (hint_f)
            witness_stream.push_back(kb_to_block(zi_root));
            // Push zi_root_inv (hint_f) — NOT pre-halved; circuit handles the ÷2 itself.
            witness_stream.push_back(kb_to_block(zi_root_inv));

            // Push index_bits[0..n_bits]: bit j = (query_index >> j) & 1 (LSB first).
            // Matches merkle_verify direction: idx >>= 1 at each level.
            for bit_idx in 0..n_bits {
                let bit = (query_index >> bit_idx) & 1;
                witness_stream.push_back(kb_to_block(Kb::from_u32(bit as u32)));
            }

            let fold_size = 1usize << vk.k_whir;

            if whir_round == 0 {
                // Initial round: for each commit, push fold_size rows × width F values (packed),
                // then n_bits sibling digests (DIGEST_BLOCKS packed blocks each).
                for (commit_idx, &width) in vk.stacking_widths.iter().enumerate() {
                    // opened_rows: fold_size rows × width F values
                    let opened_rows = whir
                        .initial_round_opened_rows
                        .get(commit_idx)
                        .and_then(|per_commit| per_commit.get(q));
                    // Diagnostic: check row width vs. computed stacking_widths[commit_idx].
                    if q == 0 {
                        if let Some(rows) = opened_rows {
                            if let Some(row0) = rows.first() {
                                if row0.len() != width {
                                    tracing::warn!(
                                        "WHIR round0 commit[{commit_idx}] row width MISMATCH: \
                                         computed_width={width} actual_row_width={}",
                                        row0.len()
                                    );
                                }
                            }
                        }
                    }
                    // PACKED: PACK_LANES row values per block (tail zero-padded), row-major —
                    // mirrors the lowering's `hint_fs(fold_size * ceil(width/PACK_LANES))` read.
                    // Negative-test hook N11_TAMPER_PACKED_LANE: the first packed block of every
                    // (query, commit) pair gets a non-zero padding lane. Its `looked_packed`
                    // consumers read that lane as the constant zero, so the memory bus cannot
                    // balance and the prover of the first proof built on this witness (a convert
                    // proof) fails its LogUp root-sum check: `LogupZerocheck(NonZeroRootSum)`.
                    let tamper_padding_lane = *flags::TAMPER_PACKED_LANE;
                    if tamper_padding_lane {
                        // Info, not warn: the forest logger prints only INFO events, and the
                        // log of a negative run has to show that the hook fired.
                        static LOGGED: std::sync::Once = std::sync::Once::new();
                        LOGGED.call_once(|| {
                            tracing::info!(
                                "N11_TAMPER_PACKED_LANE: setting lane {PACK_LANES} of packed \
                                 opened-row blocks to one — the proof MUST FAIL"
                            );
                        });
                    }
                    let mut first_packed_block = true;
                    for row_idx in 0..fold_size {
                        let mut lanes = [Kb::ZERO; PACK_LANES];
                        let mut lane = 0usize;
                        let mut push_packed = |lanes: [Kb; PACK_LANES]| {
                            let mut block = Block::packed(lanes);
                            if tamper_padding_lane && first_packed_block {
                                block.0[PACK_LANES] = Kb::ONE;
                                first_packed_block = false;
                            }
                            witness_stream.push_back(block);
                        };
                        for col_idx in 0..width {
                            lanes[lane] = opened_rows
                                .and_then(|rows| rows.get(row_idx))
                                .and_then(|row| row.get(col_idx))
                                .copied()
                                .unwrap_or(Kb::ZERO);
                            lane += 1;
                            if lane == PACK_LANES {
                                push_packed(lanes);
                                lanes = [Kb::ZERO; PACK_LANES];
                                lane = 0;
                            }
                        }
                        if lane > 0 {
                            push_packed(lanes);
                        }
                    }
                    // Merkle siblings: n_bits digests, DIGEST_BLOCKS packed blocks each
                    let siblings = whir
                        .initial_round_merkle_proofs
                        .get(commit_idx)
                        .and_then(|per_commit| per_commit.get(q));
                    for sib_idx in 0..n_bits {
                        let sib = siblings
                            .and_then(|s| s.get(sib_idx))
                            .copied()
                            .unwrap_or([Kb::ZERO; DIGEST_SIZE]);
                        // Packed: DIGEST_BLOCKS blocks of PACK_LANES lanes per sibling digest.
                        for j in 0..DIGEST_BLOCKS {
                            witness_stream.push_back(Block::packed(std::array::from_fn(|k| {
                                sib[PACK_LANES * j + k]
                            })));
                        }
                    }
                }
            } else {
                // Non-initial round: push fold_size EF values (1 hint_f each as EF block),
                // then n_bits sibling digests (DIGEST_BLOCKS packed blocks each).
                let opened_ef = whir
                    .codeword_opened_values
                    .get(whir_round - 1)
                    .and_then(|per_round| per_round.get(q));
                for ef_idx in 0..fold_size {
                    let ef_val = opened_ef
                        .and_then(|vals| vals.get(ef_idx))
                        .copied()
                        .unwrap_or(EF::ZERO);
                    witness_stream.push_back(ef_to_block(ef_val));
                }
                // Merkle siblings: n_bits digests, DIGEST_BLOCKS packed blocks each
                let siblings = whir
                    .codeword_merkle_proofs
                    .get(whir_round - 1)
                    .and_then(|per_round| per_round.get(q));
                for sib_idx in 0..n_bits {
                    let sib = siblings
                        .and_then(|s| s.get(sib_idx))
                        .copied()
                        .unwrap_or([Kb::ZERO; DIGEST_SIZE]);
                    // Packed: DIGEST_BLOCKS blocks of PACK_LANES lanes per sibling digest.
                    for j in 0..DIGEST_BLOCKS {
                        witness_stream.push_back(Block::packed(std::array::from_fn(|k| {
                            sib[PACK_LANES * j + k]
                        })));
                    }
                }
            }
        }
    }

    // Phase6 diagnostics: compute expected count from RecursionVkLayout and compare
    // (debug builds only).
    #[cfg(debug_assertions)]
    {
        let fold_size_diag = 1usize << vk.k_whir;
        let mut expected6 = if vk.mu_pow_bits > 0 { 1usize } else { 0 };
        for r in 0..vk.num_whir_rounds {
            let is_f = r == vk.num_whir_rounds - 1;
            let nb = vk.log_rs_domain_size - vk.k_whir - r;
            let nq = vk.num_queries_per_whir_round.get(r).copied().unwrap_or(0);
            expected6 += vk.k_whir * 2; // fold sumcheck EF
            if whir_params.folding_pow_bits > 0 {
                expected6 += vk.k_whir;
            }
            if is_f {
                expected6 += 1usize << vk.log_final_poly_len;
            } else {
                expected6 += 9; // 8 F codeword_commit + 1 EF ood_val
            }
            if whir_params.query_phase_pow_bits > 0 {
                expected6 += 1;
            }
            for _ in 0..nq {
                expected6 += 2 + nb; // zi_root + zi_root_inv + index_bits
                if r == 0 {
                    for &w in &vk.stacking_widths {
                        // PACKED opened rows: ceil(w/PACK_LANES) blocks per row.
                        expected6 += fold_size_diag * w.div_ceil(PACK_LANES) + nb * DIGEST_BLOCKS;
                    }
                } else {
                    expected6 += fold_size_diag + nb * DIGEST_BLOCKS;
                }
            }
        }
        let actual6 = witness_stream.len() - phase6_start_len;
        tracing::debug!(
            "push Phase6 end: expected_from_vk={} actual_pushed={} diff={}",
            expected6,
            actual6,
            expected6 as isize - actual6 as isize
        );
    }
}

// ─── Convert runtime: build + execute the recursion program ──────────────────

/// Build the convert verifier program for a RISCV VK + proof, then execute it to
/// produce the recursion record.
pub fn setup_for_convert(
    riscv_vk: &MultiStarkVerifyingKey<Sc>,
    riscv_vm_vk: &RiscvVmVk,
    proof: &Proof<Sc>,
) -> (Arc<RecursionProgram<Kb>>, RecursionRecord<Kb>) {
    let vk_layout = extract_recursion_vk_layout(riscv_vk, Some(proof));
    // Test helper: whitelist mode off (no vk map exists here) — natural shapes, no bucket.
    let input = ConvertProgramInput {
        vk: vk_layout,
        vk_verification: false,
    };
    let program = Arc::new(ConvertVerifierCircuit::build_verify_program(&input));
    // No deferred proofs in this helper's world, so the chain value every leaf passes through is
    // zero — which is also what the root's closure forces when no deferred node is present. The
    // one proof is taken as chunk 1: the global LogUp's chain enters it at its initial value.
    setup_for_convert_with_program(
        riscv_vk,
        riscv_vm_vk,
        proof,
        program,
        global_logup::chain_iv(),
        [Kb::ZERO; DIGEST_SIZE],
        None,
    )
}

/// Execute a pre-built convert program, reusing the exact keygen program so the
/// execution trace is consistent with the preprocessed trace in the VK.
/// `deferred_digest` is the chain value this leaf passes through — the digest the tree's deferred
/// nodes end on, or zero when there are none. Every leaf in one tree must be given the same one:
/// cross-child continuity asserts it, so a mismatch makes the tree unprovable.
/// `global_chain_in` is the global LogUp's chain over the Global table commitments of the chunks
/// before this one (`pico_mle_core::global_logup::chain_iv` before chunk 1); the leaf's own step
/// is computed in the circuit from the commitment the proof opens.
pub fn setup_for_convert_with_program(
    riscv_vk: &MultiStarkVerifyingKey<Sc>,
    riscv_vm_vk: &RiscvVmVk,
    proof: &Proof<Sc>,
    program: Arc<RecursionProgram<Kb>>,
    global_chain_in: [Kb; DIGEST_SIZE],
    deferred_digest: [Kb; DIGEST_SIZE],
    vk_root: Option<[Kb; DIGEST_SIZE]>,
) -> (Arc<RecursionProgram<Kb>>, RecursionRecord<Kb>) {
    // The second of two identical extractions per chunk — `prepare_one` already built this exact
    // layout to key the keygen cache. Each call rebuilds every RISC-V AIR's `EvalDag`. Timed on
    // both sides before deciding whether to thread the caller's layout through.
    let t_extract = std::time::Instant::now();
    let vk_layout = extract_recursion_vk_layout(riscv_vk, Some(proof));
    let extract_us = t_extract.elapsed().as_micros();
    // Before `t_witness`/`t_derive` below: the cross-check's own derives must not land in the
    // numbers those brackets produce (module header, rule 2).
    walker_xcheck(riscv_vk, proof, &vk_layout, None);
    // The recursion runtime drives the same Poseidon2 the MLE engine used to produce the
    // RISCV proof (default KoalaBear constants), so the emulated Fiat-Shamir matches.
    let perm = default_koalabear_poseidon2_16();
    let mut runtime =
        Runtime::<Kb, EF, _, _, KOALABEAR_S_BOX_DEGREE>::new(Arc::clone(&program), perm);
    let t_witness = std::time::Instant::now();
    // `witness_ms` covers the derive AND every push below; `derive_ms` is the derive alone.
    let t_derive = std::time::Instant::now();
    let query_indices = derive_whir_query_indices(riscv_vk, proof, &vk_layout);
    let derive_us = t_derive.elapsed().as_micros();
    push_proof_to_witness_stream(
        &mut runtime.witness_stream,
        &vk_layout,
        riscv_vk,
        proof,
        &query_indices,
        // A RISC-V child's pre-hash is a witness in either mode.
        false,
    );
    // The Global air's public values (present in EVERY chunk): the riscv PublicValues copy.
    // Taken by air id: MemInit and MemFinal carry as many.
    let global_pv = &proof.public_values[air_id::GLOBAL];
    assert_eq!(
        global_pv.len(),
        MAX_NUM_PVS,
        "RISCV proof carries no Global-air public values"
    );
    let riscv: &RiscvPublicValues<Word<Kb>, Kb> = global_pv[..RISCV_NUM_PVS].borrow();
    // A CPU chunk's translation block hints inv(Σ start_pc limbs) (so the circuit can assert
    // the whole pc != 0). Emitted after all verify_one hints, matching the program order.
    let has_cpu = vk_layout
        .per_air
        .iter()
        .any(|a| a.is_present && a.num_public_values == RISCV_NUM_PVS);
    if has_cpu {
        let pc_sum = riscv.start_pc[0] + riscv.start_pc[1] + riscv.start_pc[2];
        runtime
            .witness_stream
            .push_back(kb_to_block(pc_sum.inverse()));
    } else {
        // Mirror of the circuit's !has_cpu branch: inv(chunk − 1) for the "non-CPU chunk
        // cannot be chunk 1" assert (honest non-CPU chunks always have chunk >= 2).
        runtime
            .witness_stream
            .push_back(kb_to_block((riscv.chunk - Kb::ONE).inverse()));
    }
    // chunk range-check bits (MAX_LOG_NUMBER_OF_CHUNKS, LSB-first), matching the circuit's
    // hinted recomposition.
    let chunk_u32 = riscv.chunk.as_canonical_u32();
    for i in 0..crate::primitives::consts::MAX_LOG_NUMBER_OF_CHUNKS {
        runtime
            .witness_stream
            .push_back(kb_to_block(Kb::from_u32((chunk_u32 >> i) & 1)));
    }

    // The chain value the leaf passes through, read right after the chunk bits. Position matters
    // and the hint-count assert cannot police it: this run and the `vk_root` run below are the
    // only two of equal length, so swapping THEM would stay green until the root.
    for l in deferred_digest {
        runtime.witness_stream.push_back(kb_to_block(l));
    }

    // Read by the convert program right after the PV translation: the global LogUp's chain
    // value before this chunk (8), then the VM-layer exe identity — pc_start (3 limbs), the
    // image table's commitment (8) and its height tier (1). Raw hints (never absorbed); the
    // circuit folds the identity into `riscv_vk_digest = H(DOMAIN ‖ program_commit ‖ pc ‖
    // image_commit ‖ image_tier)` and the apex pins that digest against the trusted
    // `RiscvVmVk::digest()`.
    for l in global_chain_in {
        runtime.witness_stream.push_back(kb_to_block(l));
    }
    for l in riscv_vm_vk.pc_start {
        runtime.witness_stream.push_back(kb_to_block(l));
    }
    for l in riscv_vm_vk.image_commit {
        runtime.witness_stream.push_back(kb_to_block(l));
    }
    runtime
        .witness_stream
        .push_back(kb_to_block(riscv_vm_vk.image_log_height));

    // Chunk-1 gating: inv(start_chunk − 1) — pushed as 0 when start_chunk == 1 (the gate then
    // forces is_first = 1; any value works, 0 is canonical).
    {
        let diff = riscv.chunk - Kb::ONE;
        let inv = if diff == Kb::ZERO {
            Kb::ZERO
        } else {
            diff.inverse()
        };
        runtime.witness_stream.push_back(kb_to_block(inv));
    }

    // Whitelist mode: the convert program witnesses vk_root into its public values.
    if let Some(root) = vk_root {
        for l in root {
            runtime.witness_stream.push_back(kb_to_block(l));
        }
    }

    let witness_ms = t_witness.elapsed().as_millis();

    assert_hint_count("convert", &program, &runtime.witness_stream);

    if *flags::WITNESS_HASH {
        let hash = fnv1a_witness_stream(&runtime.witness_stream);
        tracing::info!(
            target: "bench",
            "witness_hash: kind = convert, blocks = {}, hash = {hash:#018x}",
            runtime.witness_stream.len()
        );
    }

    runtime.dump_label = "convert";
    dump_emulation(runtime.dump_label, &program, &runtime.witness_stream);

    let t_emulate = std::time::Instant::now();
    let wave = if wavefront::enabled() {
        wavefront::run(&mut runtime, &program).expect("convert recursion runtime failed")
    } else {
        runtime.run().expect("convert recursion runtime failed");
        wavefront::Wave::InOrder
    };
    tracing::info!(
        // `target: "bench"` for the same reason `combine_timing` carries it: the production
        // `RUST_LOG` filters this module's path out, and the two halves of a derive result have to
        // survive the same filter or the convert half silently reads as absent.
        target: "bench",
        "convert_timing setup: witness_ms = {witness_ms}, emulate_ms = {}, \
         derive_ms = {}, derive_us = {derive_us}, extract_us = {extract_us}, wave = {}, \
         probes = {}",
        t_emulate.elapsed().as_millis(),
        derive_us / 1_000,
        wave as u8,
        interpreter_probes()
    );
    // Measurement harness (log-only, no semantic effect): deterministic per-proof cycle
    // count of the recursion program. `timestamp` increments once per executed
    // instruction, so it equals the executed instruction count.
    tracing::info!(
        "recursion_cycles = {} (instrs = {})",
        runtime.timestamp,
        program.instructions.len()
    );
    tracing::debug!("program_stats = {:?}", program.stats());
    (program, runtime.record)
}

// ─── Combine runtime: execute a pre-built aggregation program ─────────────────

/// One aggregation child: (the vk the child proof verifies under, the proof, its layout —
/// the same layout the node's program was built from).
pub type CombineChild = (
    Arc<MultiStarkVerifyingKey<Sc>>,
    Proof<Sc>,
    RecursionVkLayout,
);

/// Whitelist mode, in circuit order: vk_root (8), then per child DEPTH × (index bit, sibling
/// digest (8)). Fail-closed: a child VK absent from the map cannot even generate a witness.
fn push_vk_root_and_paths<'a>(
    stream: &mut VecDeque<Block<Kb>>,
    map: &MleVkMap,
    child_vks: impl Iterator<Item = &'a MultiStarkVerifyingKey<Sc>>,
) {
    for l in map.root() {
        stream.push_back(kb_to_block(l));
    }
    for vk in child_vks {
        let idx = map
            .find(&vk_identity(vk))
            .unwrap_or_else(|| panic!("child VK not in the whitelist (vk map)"));
        let (bits, siblings) = map.path(idx);
        for (bit, sib) in bits.iter().zip(&siblings) {
            stream.push_back(kb_to_block(Kb::from_u32(*bit as u32)));
            for l in sib {
                stream.push_back(kb_to_block(*l));
            }
        }
    }
}

/// Execute a pre-built combine program over its N child recursion proofs, producing the
/// recursion record. `is_complete` must match the flag baked into the program: root
/// programs hint the witnesses of their completeness block (`inv(next_chunk - 1)`, then the
/// global LogUp's closure hints; see the block in the program builder), pushed LAST.
pub fn setup_for_combine_with_program(
    children: &[CombineChild],
    program: Arc<RecursionProgram<Kb>>,
    is_complete: bool,
    vk_map: Option<&MleVkMap>,
) -> (Arc<RecursionProgram<Kb>>, RecursionRecord<Kb>) {
    setup_for_combine_with_program_within(
        children,
        program,
        is_complete,
        vk_map,
        global_logup::MAX_COUNT,
    )
}

/// [`setup_for_combine_with_program`] for a root program built with a real-row limit of its
/// own (`build_verify_n_program_multi_within`): the limit's slack is among the root's hints.
#[doc(hidden)]
pub fn setup_for_combine_with_program_within(
    children: &[CombineChild],
    program: Arc<RecursionProgram<Kb>>,
    is_complete: bool,
    vk_map: Option<&MleVkMap>,
    max_global_row_count: u64,
) -> (Arc<RecursionProgram<Kb>>, RecursionRecord<Kb>) {
    // The cross-check runs here, ahead of every timer below (module header, rule 2).
    for (vk, proof, layout) in children {
        walker_xcheck(vk, proof, layout, None);
    }

    let perm = default_koalabear_poseidon2_16();
    let mut runtime =
        Runtime::<Kb, EF, _, _, KOALABEAR_S_BOX_DEGREE>::new(Arc::clone(&program), perm);

    // Started AFTER `Runtime::new`, matching the convert path's `t_witness`, so that the two are
    // divisible against each other.
    let t_witness = std::time::Instant::now();

    // Wall clock spent deriving, summed over the children.
    // Children are pushed in program order: verify_one(vks[0]) reads first, then vks[1], …
    let mut derive_us = 0;
    for (vk, proof, layout) in children {
        let t_derive = std::time::Instant::now();
        let query_indices = derive_whir_query_indices(vk, proof, layout);
        derive_us += t_derive.elapsed().as_micros();
        push_proof_to_witness_stream(
            &mut runtime.witness_stream,
            layout,
            vk,
            proof,
            &query_indices,
            // Whitelist mode: the node program bakes each child's pre-hash (`verify_one_of_row`).
            vk_map.is_some(),
        );
    }

    if let Some(map) = vk_map {
        push_vk_root_and_paths(
            &mut runtime.witness_stream,
            map,
            children.iter().map(|(vk, _, _)| &**vk),
        );
    }

    if is_complete {
        // The root program's completeness block comes last, and hints inv(next_chunk - 1), then
        // the global LogUp's closure hints. Both read the node's merged public values: the
        // merged next_chunk is the last child's, the merged sum is the children's fractions
        // added, the merged count their sum.
        let child_pvs = children.iter().map(|(_, proof, _)| {
            proof
                .public_values
                .iter()
                .find(|p| p.len() == RECURSION_NUM_PVS)
                .expect("child proof carries no recursion public values")
        });
        let next_chunk = child_pvs
            .clone()
            .next_back()
            .expect("combine node needs >= 1 child")[RECURSION_PUBLIC_VALUES_COL_MAP.next_chunk];
        runtime
            .witness_stream
            .push_back(kb_to_block(inverse_past_cursor_one(
                next_chunk,
                "complete combine root",
            )));
        let (sum, count) = child_pvs
            .map(|pvs| global_sum_and_row_count(pvs))
            .reduce(|(sum, count), (child_sum, child_count)| {
                (
                    global_logup::add_fractions(sum, child_sum),
                    count + child_count,
                )
            })
            .expect("combine node needs >= 1 child");
        push_global_logup_closure_hints(
            &mut runtime.witness_stream,
            sum.1,
            count,
            max_global_row_count,
        );
    }

    let witness_ms = t_witness.elapsed().as_millis();

    assert_hint_count("combine", &program, &runtime.witness_stream);

    if *flags::WITNESS_HASH {
        let hash = fnv1a_witness_stream(&runtime.witness_stream);
        tracing::info!(
            target: "bench",
            "witness_hash: kind = combine, blocks = {}, hash = {hash:#018x}, children = {}",
            runtime.witness_stream.len(),
            children.len()
        );
    }

    runtime.dump_label = "combine";
    dump_emulation(runtime.dump_label, &program, &runtime.witness_stream);

    let t_emulate = std::time::Instant::now();
    // `run_split` runs the program whichever path it takes, and reports which — a program
    // without exactly two child ranges is interpreted serially inside it.
    // The plan covers the split path only: with the children on one thread the node runs in order.
    let (split, wave) = if *flags::REC_PARALLEL_CHILDREN && wavefront::enabled() {
        wavefront::run_combine(&mut runtime, &program).expect("combine recursion runtime failed")
    } else if *flags::REC_PARALLEL_CHILDREN {
        let split = runtime
            .run_split()
            .expect("combine recursion runtime failed");
        (split, wavefront::Wave::InOrder)
    } else {
        runtime.run().expect("combine recursion runtime failed");
        (false, wavefront::Wave::InOrder)
    };
    tracing::info!(
        target: "bench",
        "combine_timing setup: witness_ms = {witness_ms}, emulate_ms = {}, \
         derive_ms = {}, derive_us = {derive_us}, children = {}, split = {}, wave = {}, \
         probes = {}",
        t_emulate.elapsed().as_millis(),
        derive_us / 1_000,
        children.len(),
        u8::from(split),
        wave as u8,
        interpreter_probes()
    );
    (program, runtime.record)
}

/// Execute a pre-built deferred program over its single child — a COMPLETE recursion root of a
/// *sub-program* — producing the recursion record.
///
/// Hint order after the child's own stream, matching the program's emission order: the hints
/// of the child's completeness block (`inv(child.next_chunk − 1)`, then the global LogUp's
/// closure hints over the child's public values), the chain's start digest (8), the global
/// LogUp's chain value the node passes through (8), the MAIN program's `riscv_vk_digest` (8)
/// and `end_pc` (3), then in whitelist mode the root and the child's Merkle path.
pub fn setup_for_deferred_with_program(
    child: &CombineChild,
    program: Arc<RecursionProgram<Kb>>,
    start_digest: [Kb; DIGEST_SIZE],
    global_chain: [Kb; DIGEST_SIZE],
    riscv_vk_digest: [Kb; DIGEST_SIZE],
    end_pc: [Kb; 3],
    vk_map: Option<&MleVkMap>,
) -> (Arc<RecursionProgram<Kb>>, RecursionRecord<Kb>) {
    let (vk, proof, layout) = child;
    walker_xcheck(vk, proof, layout, None);

    let perm = default_koalabear_poseidon2_16();
    let mut runtime =
        Runtime::<Kb, EF, _, _, KOALABEAR_S_BOX_DEGREE>::new(Arc::clone(&program), perm);

    let t_witness = std::time::Instant::now();
    let t_derive = std::time::Instant::now();
    let query_indices = derive_whir_query_indices(vk, proof, layout);
    let derive_us = t_derive.elapsed().as_micros();
    push_proof_to_witness_stream(
        &mut runtime.witness_stream,
        layout,
        vk,
        proof,
        &query_indices,
        // Whitelist mode: the deferred program bakes the sub-proof's pre-hash.
        vk_map.is_some(),
    );

    // The completeness block the program runs over the CHILD's public values asserts
    // `next_chunk != 1` through a hinted inverse.
    let pvs = proof
        .public_values
        .iter()
        .find(|p| p.len() == RECURSION_NUM_PVS)
        .expect("deferred child carries no recursion public values");
    runtime
        .witness_stream
        .push_back(kb_to_block(inverse_past_cursor_one(
            pvs[RECURSION_PUBLIC_VALUES_COL_MAP.next_chunk],
            "deferred child claims to be complete",
        )));
    let (sum, count) = global_sum_and_row_count(pvs);
    push_global_logup_closure_hints(
        &mut runtime.witness_stream,
        sum.1,
        count,
        global_logup::MAX_COUNT,
    );

    for l in start_digest
        .into_iter()
        .chain(global_chain)
        .chain(riscv_vk_digest)
        .chain(end_pc)
    {
        runtime.witness_stream.push_back(kb_to_block(l));
    }
    if let Some(map) = vk_map {
        push_vk_root_and_paths(&mut runtime.witness_stream, map, std::iter::once(&**vk));
    }

    let witness_ms = t_witness.elapsed().as_millis();

    assert_hint_count("deferred", &program, &runtime.witness_stream);

    if *flags::WITNESS_HASH {
        let hash = fnv1a_witness_stream(&runtime.witness_stream);
        tracing::info!(
            target: "bench",
            "witness_hash: kind = deferred, blocks = {}, hash = {hash:#018x}",
            runtime.witness_stream.len()
        );
    }

    runtime.dump_label = "deferred";
    dump_emulation(runtime.dump_label, &program, &runtime.witness_stream);

    let t_emulate = std::time::Instant::now();
    runtime.run().expect("deferred recursion runtime failed");
    tracing::info!(
        target: "bench",
        "deferred_timing setup: witness_ms = {witness_ms}, emulate_ms = {}, \
         derive_ms = {}, derive_us = {derive_us}, probes = {}",
        t_emulate.elapsed().as_millis(),
        derive_us / 1_000,
        interpreter_probes()
    );
    (program, runtime.record)
}

/// Tests only: execute a program of `build_global_logup_closure_program_for_testing` with the hints an
/// honest prover has for the denominator `q` and the count. `None` when the runtime itself
/// stops: a build with debug assertions panics at the first unsatisfied assertion, one without
/// returns the record and leaves the refusal to the proof's verifier.
#[doc(hidden)]
pub fn setup_for_global_logup_closure_with_program(
    program: Arc<RecursionProgram<Kb>>,
    q: EF,
    count: Kb,
    max_count: u64,
) -> Option<RecursionRecord<Kb>> {
    let perm = default_koalabear_poseidon2_16();
    let mut runtime =
        Runtime::<Kb, EF, _, _, KOALABEAR_S_BOX_DEGREE>::new(Arc::clone(&program), perm);
    push_global_logup_closure_hints(&mut runtime.witness_stream, q, count, max_count);
    assert_hint_count("global_logup_closure", &program, &runtime.witness_stream);
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.run().is_ok()));
    matches!(ran, Ok(true)).then_some(runtime.record)
}

/// Tests only: execute a program that takes no hints. `None` when the runtime itself stops, as
/// for [`setup_for_global_logup_closure_with_program`].
#[doc(hidden)]
pub fn setup_for_program_without_hints(
    program: Arc<RecursionProgram<Kb>>,
) -> Option<RecursionRecord<Kb>> {
    let perm = default_koalabear_poseidon2_16();
    let mut runtime =
        Runtime::<Kb, EF, _, _, KOALABEAR_S_BOX_DEGREE>::new(Arc::clone(&program), perm);
    assert_hint_count("no hints", &program, &runtime.witness_stream);
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.run().is_ok()));
    matches!(ran, Ok(true)).then_some(runtime.record)
}

/// What a group node of the global LogUp is told beyond its group proof.
pub struct GroupNodeWitness {
    /// The block's challenges, which the group proof was made under.
    pub challenges: (EF, EF),
    /// The first chunk the group covers, from 1.
    pub first_chunk: u32,
    /// The chain over the Global table commitments of the chunks before `first_chunk`.
    pub chain_before: [Kb; DIGEST_SIZE],
    /// The main program's identity digest and entry pc, which the node publishes.
    pub riscv_vk_digest: [Kb; DIGEST_SIZE],
    pub pc: [Kb; 3],
    /// The deferred chain's value at the node, which passes through.
    pub deferred_digest: [Kb; DIGEST_SIZE],
    /// Whitelist mode: the root the node publishes.
    pub vk_root: Option<[Kb; DIGEST_SIZE]>,
}

/// What the image node of the global LogUp is told beyond the image group proof.
pub struct ImageNodeWitness {
    /// The block's challenges, the proof-of-work witness behind them, and the chain root they
    /// were derived from.
    pub challenges: (EF, EF),
    pub pow_witness: Kb,
    pub chain_root: [Kb; DIGEST_SIZE],
    /// The chain value under the node's two wraps: the chain over every chunk's Global table
    /// commitment, which an honest prover also derives the challenges from.
    pub chain_value: [Kb; DIGEST_SIZE],
    /// The main program's identity: the node recomputes the digest from the program-table
    /// commitment, the entry pc, the image commitment its proof opens and its own tier.
    pub riscv_vk_digest: [Kb; DIGEST_SIZE],
    pub program_commit: [Kb; DIGEST_SIZE],
    pub pc: [Kb; 3],
    /// The deferred chain's value at the node, which passes through.
    pub deferred_digest: [Kb; DIGEST_SIZE],
    /// Whitelist mode: the root the node publishes.
    pub vk_root: Option<[Kb; DIGEST_SIZE]>,
}

/// Execute a pre-built group node program over its group proof. Hint order: the challenges,
/// the proof's own stream, then the first chunk, `inv(first chunk − 1)`, the chain before it,
/// the identity digest, the pc, the deferred chain's value and, in whitelist mode, the root.
pub fn setup_for_group_node_with_program(
    group_vk: &MultiStarkVerifyingKey<Sc>,
    proof: &Proof<Sc>,
    layout: &RecursionVkLayout,
    program: Arc<RecursionProgram<Kb>>,
    witness: &GroupNodeWitness,
) -> (Arc<RecursionProgram<Kb>>, RecursionRecord<Kb>) {
    let (alpha, beta) = witness.challenges;
    let before = alpha
        .as_basis_coefficients_slice()
        .iter()
        .chain(beta.as_basis_coefficients_slice())
        .copied();
    let first = Kb::from_u32(witness.first_chunk);
    let inv = (first - Kb::ONE).try_inverse().unwrap_or(Kb::ZERO);
    let after = [first, inv]
        .into_iter()
        .chain(witness.chain_before)
        .chain(witness.riscv_vk_digest)
        .chain(witness.pc)
        .chain(witness.deferred_digest)
        .chain(witness.vk_root.into_iter().flatten());
    setup_for_global_logup_node(
        "group_node",
        group_vk,
        proof,
        layout,
        program,
        witness.challenges,
        before,
        after,
    )
}

/// Execute a pre-built image node program over the image group proof. Hint order: the identity
/// digest, the chain root and the proof-of-work witness, the proof's own stream, then the
/// program-table commitment, the pc, the chain value under the wraps, the deferred chain's
/// value and, in whitelist mode, the root.
pub fn setup_for_image_node_with_program(
    group_vk: &MultiStarkVerifyingKey<Sc>,
    proof: &Proof<Sc>,
    layout: &RecursionVkLayout,
    program: Arc<RecursionProgram<Kb>>,
    witness: &ImageNodeWitness,
) -> (Arc<RecursionProgram<Kb>>, RecursionRecord<Kb>) {
    let before = witness
        .riscv_vk_digest
        .into_iter()
        .chain(witness.chain_root)
        .chain([witness.pow_witness]);
    let after = witness
        .program_commit
        .into_iter()
        .chain(witness.pc)
        .chain(witness.chain_value)
        .chain(witness.deferred_digest)
        .chain(witness.vk_root.into_iter().flatten());
    setup_for_global_logup_node(
        "image_node",
        group_vk,
        proof,
        layout,
        program,
        witness.challenges,
        before,
        after,
    )
}

/// The shared body of the two node setups: `before`, the group proof's stream, `after`.
#[allow(clippy::too_many_arguments)]
fn setup_for_global_logup_node(
    kind: &'static str,
    group_vk: &MultiStarkVerifyingKey<Sc>,
    proof: &Proof<Sc>,
    layout: &RecursionVkLayout,
    program: Arc<RecursionProgram<Kb>>,
    challenges: (EF, EF),
    before: impl IntoIterator<Item = Kb>,
    after: impl IntoIterator<Item = Kb>,
) -> (Arc<RecursionProgram<Kb>>, RecursionRecord<Kb>) {
    walker_xcheck(group_vk, proof, layout, Some(challenges));
    let perm = default_koalabear_poseidon2_16();
    let mut runtime =
        Runtime::<Kb, EF, _, _, KOALABEAR_S_BOX_DEGREE>::new(Arc::clone(&program), perm);
    for l in before {
        runtime.witness_stream.push_back(kb_to_block(l));
    }
    let query_indices = derive_whir_query_indices_external(group_vk, proof, layout, challenges);
    push_proof_to_witness_stream(
        &mut runtime.witness_stream,
        layout,
        group_vk,
        proof,
        &query_indices,
        true,
    );
    for l in after {
        runtime.witness_stream.push_back(kb_to_block(l));
    }
    assert_hint_count(kind, &program, &runtime.witness_stream);
    runtime.dump_label = kind;
    dump_emulation(runtime.dump_label, &program, &runtime.witness_stream);
    runtime
        .run()
        .unwrap_or_else(|e| panic!("{kind} recursion runtime failed: {e:?}"));
    (program, runtime.record)
}

/// Planned recursion emulation (`MLE_REC_WAVEFRONT`, on unless `0`): a convert emulation, and
/// each child of a split combine node, runs level by level of data dependency with each level's
/// Poseidon2 permutations packed `Packing::WIDTH` to a batch (`Runtime::run_range_planned`).
///
/// The plan comes from a census of the program: one in-order run with depth tracking on. The
/// first emulation of a program starts it on a thread of its own, over a copy of its witness
/// stream, and runs as it would without a plan, as does every emulation of that program until the
/// census lands; so the census is never on the critical path, and a cold process pays nothing but
/// one core for ~0.1-0.2 s per program. The plan is kept beside the program (a `Weak` to it, so
/// an evicted program's address cannot be mistaken for a new one). The record is the in-order
/// run's either way; `rec-emulate-replay` with `MLE_REC_PLANNED=1` checks it by digest on a
/// dumped emulation.
///
/// The profile and `RECURSION_EARLY_EXIT_TS` count instructions as they run in order, so either
/// one keeps the in-order path.
mod wavefront {
    use std::{
        collections::VecDeque,
        sync::{Arc, LazyLock, Mutex, OnceLock, Weak},
    };

    use p3_field::{Field, PackedValue, PrimeCharacteristicRing};
    use p3_symmetric::Permutation;
    use pico_mle_core::config::koala_bear_poseidon2::default_koalabear_poseidon2_16;

    use crate::{
        compiler::recursion::{instruction::Instruction, ir::Block, program::RecursionProgram},
        emulator::recursion::emulator::{
            profile as emulator_profile, BatchPerm, Runtime, RuntimeError, WavefrontPlan,
            WAVEFRONT_WINDOW as WINDOW,
        },
        primitives::consts::KOALABEAR_S_BOX_DEGREE,
    };

    use super::{flags, Kb, EF};

    /// How an emulation ran, echoed as `wave` on the timing lines: `0` in order (off, or a path the
    /// plan does not cover), `1` in order while the program's census runs, `2` by plan.
    #[derive(Clone, Copy)]
    pub(super) enum Wave {
        InOrder = 0,
        Pending = 1,
        Planned = 2,
    }

    pub(super) fn enabled() -> bool {
        static ON: LazyLock<bool> = LazyLock::new(|| {
            *flags::REC_WAVEFRONT
                && !*emulator_profile::PROFILE
                && std::env::var_os("RECURSION_EARLY_EXIT_TS").is_none()
        });
        *ON
    }

    /// A program's plans: one per child for a program with two child ranges (combine), one over
    /// the whole program otherwise (convert).
    enum Plans {
        Whole(Box<WavefrontPlan>),
        Children(Arc<[WavefrontPlan; 2]>),
    }

    /// Filled by the program's census when it lands.
    type Slot = Arc<OnceLock<Plans>>;

    #[allow(clippy::type_complexity)]
    static PLANS: LazyLock<Mutex<Vec<(Weak<RecursionProgram<Kb>>, Slot)>>> =
        LazyLock::new(|| Mutex::new(Vec::new()));

    /// The program's plans once its census has landed. The first call for a program starts the
    /// census (see the module docs); until it lands every call returns `None`.
    fn plans(
        program: &Arc<RecursionProgram<Kb>>,
        witness_stream: &VecDeque<Block<Kb>>,
    ) -> Option<Slot> {
        let slot = {
            let mut list = PLANS.lock().unwrap();
            list.retain(|(w, _)| w.strong_count() > 0);
            if let Some((_, slot)) = list
                .iter()
                .find(|(w, _)| w.upgrade().is_some_and(|p| Arc::ptr_eq(&p, program)))
            {
                return slot.get().is_some().then(|| Arc::clone(slot));
            }
            let slot = Slot::default();
            list.push((Arc::downgrade(program), Arc::clone(&slot)));
            slot
        };
        let program = Arc::clone(program);
        let witness_stream = witness_stream.clone();
        std::thread::Builder::new()
            .name("rec-census".into())
            .spawn(move || {
                let mut rt = Runtime::<Kb, EF, _, _, KOALABEAR_S_BOX_DEGREE>::new(
                    Arc::clone(&program),
                    default_koalabear_poseidon2_16(),
                );
                rt.witness_stream = witness_stream;
                // A census that fails leaves the slot empty, so the program keeps running in
                // order; the emulation it copied the stream from reports the error itself.
                let Ok((depth, entries)) = rt.census() else {
                    return;
                };
                let is_p2 =
                    |i: usize| matches!(program.instructions[i], Instruction::Poseidon2Packed(_));
                let plans = match program.child_spans[..] {
                    [(s0, e0), (s1, e1)] => Plans::Children(Arc::new([
                        WavefrontPlan::new(s0, e0, &depth, &entries, WINDOW, is_p2),
                        WavefrontPlan::new(s1, e1, &depth, &entries, WINDOW, is_p2),
                    ])),
                    _ => Plans::Whole(Box::new(WavefrontPlan::new(
                        0,
                        program.instructions.len(),
                        &depth,
                        &entries,
                        WINDOW,
                        is_p2,
                    ))),
                };
                let _ = slot.set(plans);
            })
            .expect("spawn the recursion census");
        None
    }

    /// KoalaBear states permuted `Packing::WIDTH` at a time on the packed field; a lone state goes
    /// scalar.
    fn batch_perm() -> BatchPerm<Kb> {
        static PERM: LazyLock<BatchPerm<Kb>> = LazyLock::new(|| {
            type Packed = <Kb as Field>::Packing;
            let perm = default_koalabear_poseidon2_16();
            Arc::new(move |states: &mut [[Kb; 16]]| {
                let lanes = Packed::WIDTH;
                for group in states.chunks_mut(lanes) {
                    if group.len() == 1 {
                        group[0] = perm.permute(group[0]);
                        continue;
                    }
                    let n = group.len();
                    let mut packed: [Packed; 16] = std::array::from_fn(|e| {
                        Packed::from_fn(|l| if l < n { group[l][e] } else { Kb::ZERO })
                    });
                    perm.permute_mut(&mut packed);
                    for (l, state) in group.iter_mut().enumerate() {
                        for (e, x) in state.iter_mut().enumerate() {
                            *x = packed[e].as_slice()[l];
                        }
                    }
                }
            })
        });
        Arc::clone(&PERM)
    }

    /// The combine side: once a program has its plans, `run_split` runs each child by its plan. A
    /// program without two child ranges goes to `run_split` as before, which runs it in order.
    pub(super) fn run_combine<EP, IP, const D: u64>(
        runtime: &mut Runtime<'_, Kb, EF, EP, IP, D>,
        program: &Arc<RecursionProgram<Kb>>,
    ) -> Result<(bool, Wave), RuntimeError<Kb, EF>>
    where
        Kb: p3_field::InjectiveMonomial<D>,
        EP: p3_poseidon2::ExternalLayer<Kb, 16, D> + Clone + Send + Sync,
        IP: p3_poseidon2::InternalLayer<Kb, 16, D> + Clone + Send + Sync,
    {
        if program.child_spans.len() != 2 {
            return Ok((runtime.run_split()?, Wave::InOrder));
        }
        let Some(slot) = plans(program, &runtime.witness_stream) else {
            return Ok((runtime.run_split()?, Wave::Pending));
        };
        let Some(Plans::Children(children)) = slot.get() else {
            return Ok((runtime.run_split()?, Wave::InOrder));
        };
        runtime.batch_perm = Some(batch_perm());
        runtime.child_plans = Some(Arc::clone(children));
        Ok((runtime.run_split()?, Wave::Planned))
    }

    /// The convert side: the whole program by its plan once it has one.
    pub(super) fn run<EP, IP, const D: u64>(
        runtime: &mut Runtime<'_, Kb, EF, EP, IP, D>,
        program: &Arc<RecursionProgram<Kb>>,
    ) -> Result<Wave, RuntimeError<Kb, EF>>
    where
        Kb: p3_field::InjectiveMonomial<D>,
        EP: p3_poseidon2::ExternalLayer<Kb, 16, D>,
        IP: p3_poseidon2::InternalLayer<Kb, 16, D>,
    {
        let Some(slot) = plans(program, &runtime.witness_stream) else {
            runtime.run()?;
            return Ok(Wave::Pending);
        };
        let Some(Plans::Whole(plan)) = slot.get() else {
            runtime.run()?;
            return Ok(Wave::InOrder);
        };
        runtime.batch_perm = Some(batch_perm());
        runtime.run_range_planned(plan, false)?;
        Ok(Wave::Planned)
    }
}

// ─── Custom programs ─────────────────────────────────────────────────────

/// Where one [`setup_for_custom_program`] run spent its time.
#[derive(Clone, Copy, Debug, Default)]
pub struct CustomSetupTiming {
    pub derive_us: u128,
    pub witness_ms: u128,
    pub emulate_ms: u128,
    pub split: bool,
}

/// Execute a custom program (`compiler::recursion::custom`) over its children, producing the
/// recursion record. The program reads each child's proof stream in program order and
/// nothing else — no global LogUp hints, whitelist paths or completeness inverse — so its stream is the
/// combine layer's per-child part alone. Failed in-circuit assertions are recorded, not raised
/// (release builds); the caller counts them.
pub fn setup_for_custom_program(
    children: &[CombineChild],
    program: Arc<RecursionProgram<Kb>>,
) -> (RecursionRecord<Kb>, CustomSetupTiming) {
    for (vk, proof, layout) in children {
        walker_xcheck(vk, proof, layout, None);
    }
    let perm = default_koalabear_poseidon2_16();
    let mut runtime =
        Runtime::<Kb, EF, _, _, KOALABEAR_S_BOX_DEGREE>::new(Arc::clone(&program), perm);
    let t_witness = std::time::Instant::now();
    let mut derive_us = 0;
    for (vk, proof, layout) in children {
        let t_derive = std::time::Instant::now();
        let query_indices = derive_whir_query_indices(vk, proof, layout);
        derive_us += t_derive.elapsed().as_micros();
        push_proof_to_witness_stream(
            &mut runtime.witness_stream,
            layout,
            vk,
            proof,
            &query_indices,
            // `verify_child` bakes the child's vk pre-hash, so the stream does not carry it.
            true,
        );
    }
    let witness_ms = t_witness.elapsed().as_millis();
    assert_hint_count("custom", &program, &runtime.witness_stream);
    let t_emulate = std::time::Instant::now();
    let split = if *flags::REC_PARALLEL_CHILDREN {
        runtime
            .run_split()
            .expect("custom recursion runtime failed")
    } else {
        runtime.run().expect("custom recursion runtime failed");
        false
    };
    let emulate_ms = t_emulate.elapsed().as_millis();
    (
        runtime.record,
        CustomSetupTiming {
            derive_us,
            witness_ms,
            emulate_ms,
            split,
        },
    )
}
