//! A run with sub-proofs through the facade: `Prover::prove_to_with_sub_proofs`,
//! `Prover::prove_evm_with_sub_proofs` and `Prover::verify_sub_proof`.
//!
//! Two guests, as in `vm/examples/test_mle_deferred_chain.rs`: fib, whose complete root is the
//! sub-proof, and the aggregator guest, which claims the proofs its input lists.
//!
//! The oracle for the chain is [`fold`]: the digest of a list of claims, computed here from the
//! claims alone with the hash the guest and the deferred node both run. What a proof carries and
//! what a refusal reports are held against it, never against a value the prover returned.
//!
//! Most of what is tested here needs no proof. The entry points decide a refusal from a
//! sub-proof's public values, its key and its mode, and from the emulated run, so the refusals
//! are tested on sub-proofs built by hand, with nothing behind their public values
//! ([`root_without_a_proof`]), outside whitelist mode and under the shipped whitelist. Four
//! refusals need a root that verifies and are in the by-hand whitelist test only: a whitelist
//! without the deferred leaf, a file that names another program, an output that is not the
//! proof's, and a root kept as a v3 envelope.
//!
//! One test proves in CI, outside whitelist mode and in a process of its own
//! (`.github/workflows/rust.yml`): what only a proof shows, a run with two different sub-proofs
//! and a run without any on the same prover afterwards. It proves one thing at a time and drops
//! each prover when it is done with, because the runner's memory is what bounds it. The
//! whitelist-mode proofs are opt-in for their cost, as every whitelist-mode proof of this crate
//! is. Run them with
//! `cargo test --release -p pico-prover -- --ignored --test-threads=1 --nocapture tests::deferred`,
//! and with `--features cuda` on a GPU host, where the whitelist-mode runs go through the GPU
//! pipeline, their deferred nodes among them.

use std::sync::Arc;

use pico_mle_core::p3_field::{PrimeCharacteristicRing, PrimeField32};
use pico_vm::{
    emulator::recursion::public_values::RECURSION_PUBLIC_VALUES_COL_MAP,
    mle::machine::vk_map::{vk_identity, MleVkMap},
    primitives::{consts::RECURSION_NUM_PVS, hash_deferred_proof},
};
use sha2::{Digest, Sha256};

use super::{
    assembled::{guest, whole, Step},
    fixture::{
        assert_is_fib_output, builder, fib_program, scratch_dir, shipped_whitelist,
        shipped_whitelist_builder, whitelist_builder, whitelist_builder_with_map, AGGREGATOR_ELF,
        FIB_ELF, LOG_STACKED_HEIGHT, N, SMALL_CHUNK, SMALL_LOG_STACKED_HEIGHT,
    },
};
use crate::{
    artifact::ProofArtifact,
    binding,
    phase::Phase,
    proof::{Payload, Proof},
    prover::{
        compare_claims, name_mismatch, refused_for_claims, ProgramId, ProverBuilder, SubProofs,
    },
    types::Kb,
    ClaimMismatch, ProveError, Prover, Stdin, SubProofRefusal,
};

const ZERO: [u32; 8] = [0; 8];

/// One `verify_pico_proof` call of the aggregator guest: a program, and the bytes it says the
/// program committed.
pub(super) type Claim = ([u32; 8], Vec<u8>);

/// The claim `proof` backs.
pub(super) fn claim(proof: &Proof) -> Claim {
    (
        proof.program_id().as_words(),
        proof.committed().as_bytes().to_vec(),
    )
}

/// The aggregator guest's input for `claims`: the list of program ids, then the list of outputs.
pub(super) fn aggregator_stdin(claims: &[Claim]) -> Stdin {
    let ids: Vec<[u32; 8]> = claims.iter().map(|(id, _)| *id).collect();
    let outputs: Vec<Vec<u8>> = claims.iter().map(|(_, output)| output.clone()).collect();
    let mut stdin = Stdin::new();
    stdin.write(&ids).write(&outputs);
    stdin
}

/// The deferred digest of a guest that makes `claims`, in that order: from zero, one step
/// `H(digest ‖ program id ‖ SHA-256(output))` per claim.
pub(super) fn fold(claims: &[Claim]) -> [u32; 8] {
    claims
        .iter()
        .fold([Kb::ZERO; 8], |digest, (id, output)| {
            let output: [u8; 32] = Sha256::digest(output).into();
            hash_deferred_proof(&digest, &id.map(Kb::from_u32), &output.map(Kb::from_u8))
        })
        .map(|x| x.as_canonical_u32())
}

/// The deferred chain as a recursion proof publishes it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Chain {
    /// The digest the guest committed, as the tree took it from the committing chunk.
    guest: [u32; 8],
    /// The chain's two ends. A complete root requires `start` zero and `end` equal to `guest`.
    start: [u32; 8],
    end: [u32; 8],
}

fn chain_in(pv_sets: &[Vec<Kb>]) -> Chain {
    let pvs = pv_sets
        .iter()
        .find(|pvs| pvs.len() == RECURSION_NUM_PVS)
        .expect("recursion public values");
    let col = RECURSION_PUBLIC_VALUES_COL_MAP;
    let words = |at: [usize; 8]| at.map(|index| pvs[index].as_canonical_u32());
    Chain {
        guest: words(col.deferred_proofs_digest),
        start: words(col.start_reconstruct_deferred_digest),
        end: words(col.end_reconstruct_deferred_digest),
    }
}

/// The chain a combine root or a compress proof carries.
pub(super) fn chain_of(proof: &Proof) -> Chain {
    let (Payload::Combine(proved) | Payload::Compress(proved)) = &proof.payload else {
        panic!(
            "a {} proof is neither a root nor a compress proof",
            proof.phase
        );
    };
    chain_in(&proved.0.public_values)
}

/// A chain that closed on `claims`: from zero to the guest's digest, which is their fold.
pub(super) fn closed_on(claims: &[Claim]) -> Chain {
    Chain {
        guest: fold(claims),
        start: ZERO,
        end: fold(claims),
    }
}

/// A copy of the combine root `proof`, for a case that alters one thing in it.
fn copy_of_root(proof: &Proof) -> Proof {
    let Payload::Combine(root) = &proof.payload else {
        panic!("a Phase::Combine proof carries the root");
    };
    Proof {
        phase: proof.phase,
        program_id: proof.program_id,
        log_stacked_height: proof.log_stacked_height,
        verify_keys: proof.verify_keys,
        committed: proof.committed.clone(),
        committed_value_digest: proof.committed_value_digest,
        chunk_count: proof.chunk_count,
        distinct_shapes: proof.distinct_shapes,
        misaligned_accesses: proof.misaligned_accesses,
        payload: Payload::Combine(root.clone()),
    }
}

/// The recursion public values of the combine root `proof`, to alter.
fn root_public_values(proof: &mut Proof) -> &mut [Kb] {
    let Payload::Combine(root) = &mut proof.payload else {
        panic!("a Phase::Combine proof carries the root");
    };
    root.0
        .public_values
        .iter_mut()
        .find(|pvs| pvs.len() == RECURSION_NUM_PVS)
        .expect("recursion public values")
}

/// `elf` with the eight `COMMIT_DEFERRED_PROOFS` ecalls of its halt turned into
/// `VERIFY_PICO_PROOF` ones, which do nothing: a guest that commits its output and halts with
/// exit code 0, and never commits its deferred digest.
fn without_deferred_commit(elf: &[u8]) -> Vec<u8> {
    // `li t0, 0x1b`.
    without_commits(elf, 0x1a, (0x1b << 20) | 0x293)
}

/// `elf` with the eight ecalls `syscall` of its halt, one per word of a digest, made with
/// `replacement` in the place of the instruction that loads the syscall number. `pico-sdk`'s halt
/// loads it with `li t0, syscall`, which nothing else in the guest does, so the eight are found by
/// their encoding.
pub(super) fn without_commits(elf: &[u8], syscall: u32, replacement: u32) -> Vec<u8> {
    // `addi t0, zero, imm`: the immediate in the top twelve bits, over `0x293`.
    let load = ((syscall << 20) | 0x293).to_le_bytes();
    let mut patched = elf.to_vec();
    let mut sites = 0;
    for word in patched.as_chunks_mut::<4>().0 {
        if *word == load {
            *word = replacement.to_le_bytes();
            sites += 1;
        }
    }
    assert_eq!(
        sites, 8,
        "the guest's halt does not commit a digest in eight `li t0, {syscall:#x}` ecalls"
    );
    patched
}

fn aggregator_builder() -> ProverBuilder {
    Prover::builder(AGGREGATOR_ELF).log_stacked_height(LOG_STACKED_HEIGHT)
}

/// The aggregator's prover for a test that proves nothing.
fn small_aggregator_builder() -> ProverBuilder {
    Prover::builder(AGGREGATOR_ELF).log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
}

/// A [`Phase::Combine`] proof with the public values that a complete root of `program` over
/// `output` has, and nothing behind them: the proof itself is empty and does not verify.
///
/// It is for what the entry points decide before they prove. A [`Proof`] is verified when it is
/// made and not again when it is handed over as a sub-proof: the admission and the claim check
/// read its public values, its key and its mode. A root made here is one no caller can make,
/// since a `Proof` has no public constructor.
///
/// The key is the shipped whitelist's compress key, a member of that whitelist, so that under it
/// the root is refused for what a test changes and not for its key.
fn root_without_a_proof(
    program: [u32; 8],
    output: &[u8],
    verify_keys: bool,
    vk_root: [u32; 8],
) -> Proof {
    use pico_mle_core::proof::{BatchConstraintProof, GkrProof, StackingProof, WhirProof};

    let col = RECURSION_PUBLIC_VALUES_COL_MAP;
    let mut pvs = vec![Kb::ZERO; RECURSION_NUM_PVS];
    pvs[col.flag_complete] = Kb::ONE;
    for word in 0..8 {
        pvs[col.riscv_vk_digest[word]] = Kb::from_u32(program[word]);
        pvs[col.vk_root[word]] = Kb::from_u32(vk_root[word]);
    }
    let digest_at = col.committed_value_digest.iter().flat_map(|word| word.0);
    for (at, byte) in digest_at.zip(sha256(output)) {
        pvs[at] = Kb::from_u8(byte);
    }
    let proof = crate::types::InnerProof {
        common_main_commit: Default::default(),
        trace_vdata: Vec::new(),
        public_values: vec![pvs],
        gkr_proof: GkrProof {
            logup_pow_witness: Kb::ZERO,
            p0_claim: None,
            q0_claim: Default::default(),
            claims_per_layer: Vec::new(),
            sumcheck_polys: Vec::new(),
        },
        batch_constraint_proof: BatchConstraintProof {
            numerator_term_per_air: Vec::new(),
            denominator_term_per_air: Vec::new(),
            univariate_round_coeffs: Vec::new(),
            sumcheck_round_polys: Vec::new(),
            column_openings: Vec::new(),
        },
        stacking_proof: StackingProof {
            univariate_round_coeffs: Vec::new(),
            sumcheck_round_polys: Vec::new(),
            stacking_openings: Vec::new(),
        },
        whir_proof: WhirProof {
            mu_pow_witness: Kb::ZERO,
            whir_sumcheck_polys: Vec::new(),
            codeword_commits: Vec::new(),
            ood_values: Vec::new(),
            folding_pow_witnesses: Vec::new(),
            query_phase_pow_witnesses: Vec::new(),
            initial_round_opened_rows: Vec::new(),
            initial_round_merkle_proofs: Vec::new(),
            codeword_opened_values: Vec::new(),
            codeword_merkle_proofs: Vec::new(),
            final_poly: Vec::new(),
        },
    };
    Proof {
        phase: Phase::Combine,
        program_id: ProgramId::from_words(program),
        log_stacked_height: if verify_keys {
            crate::prover::WHITELIST_LOG_STACKED_HEIGHT
        } else {
            SMALL_LOG_STACKED_HEIGHT
        },
        verify_keys,
        committed: output.to_vec(),
        committed_value_digest: sha256(output),
        chunk_count: None,
        distinct_shapes: None,
        misaligned_accesses: None,
        payload: Payload::Combine(Box::new((proof, pico_verifier::shipped_compress_vk()))),
    }
}

/// `root` as the compress proof of its run would be: the same public values, as another payload.
fn as_compress_proof(root: Proof) -> Proof {
    let mut compress = copy_of_root(&root);
    let Payload::Combine(inner) = root.payload else {
        panic!("a Phase::Combine proof carries the root");
    };
    compress.phase = Phase::Compress;
    compress.payload = Payload::Compress(inner);
    compress
}

/// What `proof`'s file holds once it is read: nothing of it verified.
fn as_read_from_its_file(proof: Proof) -> ProofArtifact {
    use crate::artifact::LoadedPayload;
    ProofArtifact {
        log_stacked_height: proof.log_stacked_height,
        verify_keys: proof.verify_keys,
        program_id: proof.program_id,
        committed: proof.committed,
        payload: match proof.payload {
            Payload::Combine(root) => LoadedPayload::Combine(root),
            Payload::Compress(compress) => LoadedPayload::Compress(compress),
            _ => panic!("a root or a compress proof"),
        },
    }
}

/// One proof in flight at a time, which is what a host the size of a CI runner defaults to
/// ([`ProverBuilder::concurrency`] follows the host's memory). Stated, so that the proving test
/// holds the same memory on any machine.
fn one_at_a_time() -> std::num::NonZeroUsize {
    std::num::NonZeroUsize::MIN
}

/// The SHA-256 a claim of `output` carries.
fn sha256(output: &[u8]) -> [u8; 32] {
    Sha256::digest(output).into()
}

/// The claims of the guest differ from the sub-proofs given: refused after emulation, with the
/// reason this test expects, which names what differs.
#[track_caller]
fn assert_mismatch(result: Result<Proof, ProveError>, expected: ClaimMismatch, case: &str) {
    match result {
        Err(ProveError::ClaimsMismatch { reason }) => assert_eq!(reason, expected, "{case}"),
        Err(other) => panic!("{case}: expected ClaimsMismatch ({expected}), got {other}"),
        Ok(_) => panic!("{case}: the run was proved"),
    }
}

#[track_caller]
fn assert_refused(result: Result<Proof, ProveError>, index: usize, reason: SubProofRefusal) {
    match result {
        Err(ProveError::SubProofRefused {
            index: at,
            reason: why,
        }) => assert_eq!((at, why), (index, reason)),
        Err(other) => panic!("expected sub-proof {index} refused ({reason}), got {other}"),
        Ok(_) => panic!("sub-proof {index} was accepted ({reason})"),
    }
}

/// Outside whitelist mode: a run whose sub-proofs are not what its guest claims, or are no
/// sub-proofs at all, is refused by name, and before anything is proved. Nothing is proved here
/// either: the sub-proofs are [`root_without_a_proof`]s, which is all these refusals read.
#[test]
fn a_run_that_cannot_close_is_refused_before_proving() {
    let program = [21, 22, 23, 24, 25, 26, 27, 28];
    let another_program = [31, 32, 33, 34, 35, 36, 37, 38];
    let dev_root = |program, output: &[u8]| root_without_a_proof(program, output, false, ZERO);
    let leaf = dev_root(program, b"an output");
    let second = dev_root(another_program, b"another output");
    let program_id = ProgramId::from_words(program);
    assert_eq!(claim(&leaf), (program, b"an output".to_vec()));

    let mut prover = small_aggregator_builder()
        .build()
        .expect("aggregator prover");
    let once = [claim(&leaf)];
    let twice = [claim(&leaf), claim(&leaf)];
    let other_program = {
        let (mut id, output) = claim(&leaf);
        id[0] ^= 1;
        [(id, output)]
    };
    let other_output = {
        let (id, mut output) = claim(&leaf);
        *output.last_mut().expect("the output has bytes") ^= 1;
        [(id, output)]
    };

    // The guest's claims against the sub-proofs, each kind of difference under its own name: a
    // sub-proof missing, one too many, a claim of another program, of another output, and
    // sub-proofs for a guest that claims nothing.
    assert_mismatch(
        prover.prove_to_with_sub_proofs(aggregator_stdin(&twice), Phase::Combine, [&leaf]),
        ClaimMismatch::MissingSubProof {
            claims: 2,
            sub_proofs: 1,
            index: 1,
            program: program_id,
        },
        "fewer sub-proofs than claims",
    );
    assert_mismatch(
        prover.prove_to_with_sub_proofs(aggregator_stdin(&once), Phase::Compress, [&leaf, &leaf]),
        ClaimMismatch::ExtraSubProof {
            claims: 1,
            sub_proofs: 2,
            index: 1,
        },
        "more sub-proofs than claims",
    );
    assert_mismatch(
        prover.prove_to_with_sub_proofs(aggregator_stdin(&other_program), Phase::Combine, [&leaf]),
        ClaimMismatch::AnotherProgram {
            claim: 0,
            sub_proof: 0,
            claimed: ProgramId::from_words(other_program[0].0),
            proved: program_id,
        },
        "a claim of another program",
    );
    assert_mismatch(
        prover.prove_to_with_sub_proofs(aggregator_stdin(&other_output), Phase::Combine, [&leaf]),
        ClaimMismatch::AnotherOutput {
            claim: 0,
            sub_proof: 0,
            claimed: sha256(&other_output[0].1),
            committed: sha256(b"an output"),
        },
        "a claim of another output",
    );
    assert_mismatch(
        prover.prove_to_with_sub_proofs(aggregator_stdin(&[]), Phase::Combine, [&leaf]),
        ClaimMismatch::ExtraSubProof {
            claims: 0,
            sub_proofs: 1,
            index: 0,
        },
        "a sub-proof for a guest that claims nothing",
    );
    // With two different roots, of two programs: their order, and a root of another program
    // than the one claimed.
    let in_order = [claim(&leaf), claim(&second)];
    assert_mismatch(
        prover.prove_to_with_sub_proofs(
            aggregator_stdin(&in_order),
            Phase::Combine,
            [&second, &leaf],
        ),
        ClaimMismatch::WrongOrder { index: 0 },
        "the sub-proofs in another order than the claims",
    );
    assert_mismatch(
        prover.prove_to_with_sub_proofs(aggregator_stdin(&once), Phase::Combine, [&second]),
        ClaimMismatch::AnotherProgram {
            claim: 0,
            sub_proof: 0,
            claimed: program_id,
            proved: ProgramId::from_words(another_program),
        },
        "a sub-proof of another program than the one claimed",
    );

    // A guest that claims, given nothing, by each way to prove past the chunks.
    for phase in [Phase::Combine, Phase::Compress] {
        let err = prover
            .prove_to(aggregator_stdin(&once), phase)
            .expect_err("nothing backs the claim");
        assert!(
            matches!(err, ProveError::SubProofsMissing { committed } if committed == fold(&once)),
            "{phase}: got {err}"
        );
    }
    let err = prover
        .prove(aggregator_stdin(&twice))
        .expect_err("nothing backs the claims");
    assert!(
        matches!(err, ProveError::SubProofsMissing { committed } if committed == fold(&twice)),
        "got {err}"
    );

    // Below the root no node would verify a sub-proof.
    for phase in [Phase::Riscv, Phase::Convert] {
        let err = prover
            .prove_to_with_sub_proofs(aggregator_stdin(&once), phase, [&leaf])
            .expect_err("a proof below combine checks no claim");
        assert!(
            matches!(&err, ProveError::InconsistentOptions(message) if message.contains("Phase::Combine")),
            "{phase}: got {err}"
        );
    }

    // What is not a sub-proof, named with its place in the list. These are refused before the
    // guest is emulated: the input here is one the guest cannot even read.
    let unreadable = Stdin::new;
    let mut convert_proofs = dev_root(program, b"an output");
    convert_proofs.phase = Phase::Convert;
    convert_proofs.payload = Payload::Convert(Vec::new());
    assert_refused(
        prover.prove_to_with_sub_proofs(unreadable(), Phase::Combine, [&convert_proofs]),
        0,
        SubProofRefusal::NotACombineRoot {
            phase: Phase::Convert,
        },
    );
    let compress = as_compress_proof(dev_root(program, b"an output"));
    assert_refused(
        prover.prove_to_with_sub_proofs(unreadable(), Phase::Combine, [&leaf, &compress]),
        1,
        SubProofRefusal::NotACombineRoot {
            phase: Phase::Compress,
        },
    );
    let of_whitelist_mode = root_without_a_proof(program, b"an output", true, ZERO);
    assert_refused(
        prover.prove_to_with_sub_proofs(unreadable(), Phase::Combine, [&of_whitelist_mode]),
        0,
        SubProofRefusal::OtherMode {
            sub_proof_verify_keys: true,
        },
    );
    let mut incomplete = copy_of_root(&leaf);
    root_public_values(&mut incomplete)[RECURSION_PUBLIC_VALUES_COL_MAP.flag_complete] = Kb::ZERO;
    assert_refused(
        prover.prove_to_with_sub_proofs(unreadable(), Phase::Combine, [&leaf, &incomplete]),
        1,
        SubProofRefusal::Incomplete,
    );
    let mut deferring = copy_of_root(&leaf);
    let deferred_digest = RECURSION_PUBLIC_VALUES_COL_MAP.deferred_proofs_digest;
    root_public_values(&mut deferring)[deferred_digest[3]] = Kb::from_u32(7);
    assert_refused(
        prover.prove_to_with_sub_proofs(unreadable(), Phase::Combine, [&deferring]),
        0,
        SubProofRefusal::Defers {
            digest: [0, 0, 0, 7, 0, 0, 0, 0],
        },
    );
    let err = prover
        .prove_to_with_sub_proofs(unreadable(), Phase::Combine, [&leaf])
        .expect_err("the guest reads two elements");
    assert!(
        format!("{err}").contains("read past the end of stdin"),
        "an admitted sub-proof must reach the emulation, which this input fails; got {err}"
    );

    // The wrap path with sub-proofs is the on-chain path's: outside whitelist mode it refuses as
    // `prove_evm` does, before the sub-proofs are looked at or anything is emulated.
    #[cfg(feature = "multi-field-transcript")]
    {
        let err = prover
            .prove_evm_with_sub_proofs(unreadable(), [&convert_proofs])
            .expect_err("dev mode has no on-chain verifier");
        assert!(matches!(err, ProveError::EvmRequiresWhitelist), "got {err}");
    }

    // A guest that commits its output and never its deferred digest: its proof would carry the
    // zero digest and check no claim, so with sub-proofs it is refused by name.
    {
        let mut silent = Prover::builder(&without_deferred_commit(AGGREGATOR_ELF))
            .log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
            .build()
            .expect("prover of the guest that never commits its deferred digest");
        let err = silent
            .prove_to_with_sub_proofs(aggregator_stdin(&once), Phase::Combine, [&leaf])
            .expect_err("the guest committed no deferred digest");
        assert!(
            matches!(
                err,
                ProveError::DeferredDigestNotCommitted { sub_proofs: 1 }
            ),
            "got {err}"
        );
        assert_eq!(silent.runs_proved(), 0);
    }

    // The claims are read the same off the records of the one-interpreter emulation.
    {
        let mut serial = small_aggregator_builder()
            .serial_emulation()
            .build()
            .expect("aggregator prover that emulates serially");
        assert_mismatch(
            serial.prove_to_with_sub_proofs(aggregator_stdin(&twice), Phase::Combine, [&leaf]),
            ClaimMismatch::MissingSubProof {
                claims: 2,
                sub_proofs: 1,
                index: 1,
                program: program_id,
            },
            "fewer sub-proofs than claims, emulated serially",
        );
        assert_eq!(serial.runs_proved(), 0);
    }

    // A root in a file is a sub-proof only against a pinned whitelist: outside whitelist mode
    // nothing would authenticate its key.
    let err = prover
        .verify_sub_proof(as_read_from_its_file(dev_root(program, b"an output")))
        .expect_err("a dev-mode prover has no whitelist to verify against");
    assert!(
        matches!(
            err,
            ProveError::WhitelistRequired {
                phase: Phase::Combine
            }
        ),
        "got {err}"
    );
    let err = prover
        .verify_sub_proof_v3(b"an envelope is not even decoded", Vec::new())
        .expect_err("a dev-mode prover has no whitelist to verify against");
    assert!(
        matches!(
            err,
            ProveError::WhitelistRequired {
                phase: Phase::Combine
            }
        ),
        "got {err}"
    );

    // Every run above was refused before anything was proved.
    assert_eq!(
        prover.runs_proved(),
        0,
        "a refused run reached the RISC-V prover"
    );
}

/// What only a proof shows, outside whitelist mode at the chain tests' operating point. A guest
/// that claims two different roots of fib proves to compress with those roots given in the order
/// of its claims, and its chain closes on the fold of the two claims, which the other order does
/// not give. The same prover then proves a run without sub-proofs, whose chain is zero again.
///
/// CI runs this test in a process of its own and on a runner of 11.5 GiB, so it proves one thing
/// at a time and drops the sub-program's prover before it builds the next: a prover keeps the
/// keys of what it has proved. The refusals, which need no proof, are
/// [`a_run_that_cannot_close_is_refused_before_proving`]'s.
#[test]
fn a_run_with_sub_proofs_proves_and_a_run_without_them_follows() {
    // Two roots of the sub-program, on two inputs, so that the order of the nodes shows in the
    // chain: with one root given twice it would show nowhere.
    let inputs = [N, N + 1];
    let leaves = {
        let mut fib = builder()
            .concurrency(one_at_a_time())
            .build()
            .expect("fib prover");
        inputs.map(|n| fib.prove(Stdin::from(&n)).expect("fib's root"))
    };
    for (leaf, n) in leaves.iter().zip(inputs) {
        assert_eq!(leaf.phase(), Phase::Combine);
        assert_is_fib_output(leaf.committed().as_bytes(), n);
        assert_eq!(chain_of(leaf), closed_on(&[]), "fib claims nothing");
    }
    let claims = leaves.each_ref().map(claim);
    let reversed = [claims[1].clone(), claims[0].clone()];
    assert_ne!(claims[0], claims[1]);
    assert_ne!(fold(&claims), ZERO);
    assert_ne!(fold(&claims), fold(&reversed));

    let mut prover = aggregator_builder()
        .concurrency(one_at_a_time())
        .build()
        .expect("aggregator prover");
    // The two roots in the other order than the claims: refused, with nothing proved.
    assert_mismatch(
        prover.prove_to_with_sub_proofs(
            aggregator_stdin(&claims),
            Phase::Combine,
            [&leaves[1], &leaves[0]],
        ),
        ClaimMismatch::WrongOrder { index: 0 },
        "the sub-proofs in another order than the claims",
    );
    assert_eq!(prover.runs_proved(), 0, "a refused run was proved");

    // The run that matches: two claims, and the two roots in the order of the claims.
    let mut run = prover
        .prove_to_with_sub_proofs_keeping_earlier(
            aggregator_stdin(&claims),
            Phase::Compress,
            &leaves,
        )
        .expect("a guest that claims two roots of fib, given them in that order");
    assert_eq!(prover.runs_proved(), 1);
    let proof = run.pop().expect("the run's own proof is its last");
    let root = run.pop().expect("a run to compress goes past combine");
    drop(run);
    assert_eq!(proof.phase(), Phase::Compress);
    assert_eq!(root.phase(), Phase::Combine);
    assert!(proof.binds_complete_execution());
    assert_eq!(proof.program_id(), prover.program_id());
    assert_ne!(proof.program_id(), leaves[0].program_id());
    // The guest commits the two lists it read.
    let mut committed = proof.committed();
    let (ids, outputs): (Vec<[u32; 8]>, Vec<Vec<u8>>) = claims.iter().cloned().unzip();
    assert_eq!(committed.read::<Vec<[u32; 8]>>().expect("the ids"), ids);
    assert_eq!(
        committed.read::<Vec<Vec<u8>>>().expect("the outputs"),
        outputs
    );
    assert!(committed.remaining().is_empty());
    // The chain closed on the two claims in their order, and the compress proof carries the
    // root's values.
    assert_eq!(chain_of(&root), closed_on(&claims));
    assert_eq!(chain_of(&proof), closed_on(&claims));

    // The container of such a proof is answered for as any other's.
    let dir = scratch_dir("deferred");
    let path = dir.join("compress.pico");
    proof.write(&path).expect("write the compress proof");
    let again = prover
        .verify_artifact(ProofArtifact::read(&path).expect("read"))
        .expect("the prover that made the proof verifies its file");
    assert_eq!(chain_of(&again), closed_on(&claims));
    drop((proof, again));

    // The root of this run is no sub-proof: its own guest claimed sub-proofs. Refused before
    // the guest is emulated, whose input here is one it cannot read.
    assert_refused(
        prover.prove_to_with_sub_proofs(Stdin::new(), Phase::Combine, [&leaves[0], &root]),
        1,
        SubProofRefusal::Defers {
            digest: fold(&claims),
        },
    );
    drop(root);

    // A run without sub-proofs on the prover that has just carried a chain: its leaves carry zero
    // again, or its root would not close.
    let plain = prover
        .prove(aggregator_stdin(&[]))
        .expect("a run without sub-proofs after one with them");
    assert_eq!(prover.runs_proved(), 2);
    assert_eq!(chain_of(&plain), closed_on(&[]));

    // That root, a real one of another program than the one claimed, is refused by name.
    assert_mismatch(
        prover.prove_to_with_sub_proofs(aggregator_stdin(&claims[..1]), Phase::Combine, [&plain]),
        ClaimMismatch::AnotherProgram {
            claim: 0,
            sub_proof: 0,
            claimed: leaves[0].program_id(),
            proved: plain.program_id(),
        },
        "a sub-proof of another program than the one claimed",
    );
    assert_eq!(prover.runs_proved(), 2, "a refused run was proved");
}

/// The claims a guest made are read off its run as it made them, on both emulation paths, and
/// the reading folds to the digest it committed, which is what entitles a refusal to name a
/// claim. A reading that does not fold to the committed digest names nothing.
#[test]
fn the_guests_claims_are_read_off_the_run() {
    let made = [
        ([11u32; 8], b"first output".to_vec()),
        (std::array::from_fn(|i| 100 + i as u32), Vec::new()),
        ([11u32; 8], vec![0xff; 300]),
    ];
    let expected: Vec<binding::Claim> = made
        .iter()
        .map(|(program, output)| binding::Claim {
            program: *program,
            output_digest: sha256(output),
        })
        .collect();
    let small = || Prover::builder(AGGREGATOR_ELF).log_stacked_height(SMALL_LOG_STACKED_HEIGHT);
    let provers = [
        ("the snapshot pipeline", small().build()),
        ("one interpreter", small().serial_emulation().build()),
    ];
    for (path, prover) in provers {
        let prover = prover.expect("aggregator prover");
        let records = prover
            .emulate(aggregator_stdin(&made))
            .expect("emulation")
            .records;
        let written = binding::deferred_digest_written(&records);
        assert!(binding::deferred_digest_committed(&records), "{path}");
        assert_eq!(
            written,
            fold(&made),
            "{path}: the digest the guest committed"
        );
        assert_eq!(
            binding::guest_claims(&records).as_deref(),
            Some(expected.as_slice()),
            "{path}: the claims read off the run"
        );
        assert_eq!(binding::fold_claims(&expected), written, "{path}");

        // Named from the claims: the sub-proofs given back the first two only.
        assert_eq!(
            name_mismatch(&records, &expected[..2], written, fold(&made[..2])),
            ClaimMismatch::MissingSubProof {
                claims: 3,
                sub_proofs: 2,
                index: 2,
                program: ProgramId::from_words([11; 8]),
            },
            "{path}"
        );
        // A digest the reading does not fold to: nothing about a claim is said.
        let mut other = written;
        other[0] ^= 1;
        assert_eq!(
            name_mismatch(&records, &expected[..2], other, fold(&made[..2])),
            ClaimMismatch::Unnamed {
                committed: other,
                expected: fold(&made[..2]),
                sub_proofs: 2,
            },
            "{path}"
        );

        // A guest that claims nothing made no claim.
        let records = prover
            .emulate(aggregator_stdin(&[]))
            .expect("emulation")
            .records;
        assert_eq!(
            binding::guest_claims(&records).as_deref(),
            Some(&[][..]),
            "{path}"
        );
    }
}

/// What a `cuda` build runs before it hands a whitelist-mode run without sub-proofs to the GPU
/// pipeline: a guest whose program can claim through `pico-sdk` is emulated first, and refused if
/// it commits claims. A guest whose program cannot is not emulated at all.
#[test]
fn a_guest_that_commits_claims_is_refused_before_the_gpu_pipeline_would_start() {
    let small = |elf: &[u8]| Prover::builder(elf).log_stacked_height(SMALL_LOG_STACKED_HEIGHT);
    let made = [([11u32; 8], b"an output".to_vec())];

    // fib has no call site of the claim ecall: nothing is emulated, or this input, which the
    // guest cannot read, would fail.
    let fib = small(FIB_ELF).build().expect("fib prover");
    assert!(!binding::has_claim_site(&fib_program()));
    fib.precheck_claims(&Stdin::new(), &SubProofs::none(), false)
        .expect("a guest that cannot claim is not emulated");

    for (path, prover) in [
        ("the snapshot pipeline", small(AGGREGATOR_ELF).build()),
        (
            "one interpreter",
            small(AGGREGATOR_ELF).serial_emulation().build(),
        ),
    ] {
        let prover = prover.expect("aggregator prover");
        let err = prover
            .precheck_claims(&aggregator_stdin(&made), &SubProofs::none(), false)
            .expect_err("the guest commits a claim");
        assert!(
            matches!(err, ProveError::SubProofsMissing { committed } if committed == fold(&made)),
            "{path}: got {err}"
        );
        // The same guest without claims goes on to the pipeline, and so does an input it fails
        // on, as the failure of its emulation.
        prover
            .precheck_claims(&aggregator_stdin(&[]), &SubProofs::none(), false)
            .unwrap_or_else(|err| panic!("{path}: a guest that claims nothing: {err}"));
        let err = prover
            .precheck_claims(&Stdin::new(), &SubProofs::none(), false)
            .expect_err("the guest reads two elements");
        assert!(
            format!("{err}").contains("read past the end of stdin"),
            "{path}: got {err}"
        );
    }

    // A guest that claims and never commits its digest is not refused: its proof carries no
    // claim, here as on the host path.
    small(&without_deferred_commit(AGGREGATOR_ELF))
        .build()
        .expect("prover of the guest that never commits its deferred digest")
        .precheck_claims(&aggregator_stdin(&made), &SubProofs::none(), false)
        .expect("no chunk committed a deferred digest");
}

/// What a `cuda` build runs ahead of the GPU pipeline for a run given sub-proofs refuses what the
/// host path refuses, by the same names ([`a_run_that_cannot_close_is_refused_before_proving`]),
/// and lets the run through whose claims are its sub-proofs.
#[test]
fn claims_that_are_not_the_sub_proofs_are_refused_before_the_gpu_pipeline_would_start() {
    let mut prover = small_aggregator_builder().build().expect("aggregator");
    let root = |word| root_without_a_proof([word; 8], b"an output", false, ZERO);
    let (first, second) = (root(11), root(12));
    let made = [claim(&first), claim(&second)];
    let check = |prover: &Prover, claims: &[Claim], given: &[&Proof], on_chain| {
        let sub_proofs = prover
            .admit_sub_proofs(given.iter().copied(), Phase::Combine)
            .expect("complete roots of this mode");
        prover.precheck_claims(&aggregator_stdin(claims), &sub_proofs, on_chain)
    };
    let mismatch = |claims: &[Claim], given: &[&Proof], expected| {
        let err = check(&prover, claims, given, false).expect_err("not the guest's claims");
        assert!(
            matches!(err, ProveError::ClaimsMismatch { reason } if reason == expected),
            "expected {expected:?}, got {err}"
        );
    };

    for on_chain in [false, true] {
        check(&prover, &made, &[&first, &second], on_chain).expect("the guest's claims, in order");
    }
    mismatch(
        &made,
        &[&first],
        ClaimMismatch::MissingSubProof {
            claims: 2,
            sub_proofs: 1,
            index: 1,
            program: ProgramId::from_words([12; 8]),
        },
    );
    mismatch(
        &made[..1],
        &[&first, &second],
        ClaimMismatch::ExtraSubProof {
            claims: 1,
            sub_proofs: 2,
            index: 1,
        },
    );
    mismatch(
        &made,
        &[&second, &first],
        ClaimMismatch::WrongOrder { index: 0 },
    );
    // A guest that claims nothing commits the zero digest whole.
    mismatch(
        &[],
        &[&first],
        ClaimMismatch::ExtraSubProof {
            claims: 0,
            sub_proofs: 1,
            index: 0,
        },
    );

    // A run too long to be kept whole is refused all the same, without a name for what differs.
    prover.most_cycles_to_name = 0;
    let err = check(&prover, &made, &[&second, &first], false).expect_err("in another order");
    let (committed, expected) = (fold(&made), fold(&[made[1].clone(), made[0].clone()]));
    assert!(
        matches!(err, ProveError::ClaimsMismatch {
            reason: ClaimMismatch::Unnamed { committed: c, expected: e, sub_proofs: 2 }
        } if c == committed && e == expected),
        "got {err}"
    );

    let silent = Prover::builder(&without_deferred_commit(AGGREGATOR_ELF))
        .log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
        .build()
        .expect("prover of the guest that never commits its deferred digest");
    let err = check(&silent, &made, &[&first, &second], false).expect_err("no digest committed");
    assert!(
        matches!(
            err,
            ProveError::DeferredDigestNotCommitted { sub_proofs: 2 }
        ),
        "got {err}"
    );
}

/// A digest seen to differ is refused even if the reading of the whole run that is to name what
/// differs finds nothing wrong, which no run is known to do: hence the stand-in for it. That
/// `precheck_claims` refuses by this function is not shown here.
#[test]
fn claims_seen_to_differ_are_refused_whatever_the_whole_run_shows() {
    let (committed, expected) = ([1; 8], [2; 8]);
    let err = refused_for_claims(Ok(()), committed, expected, 3);
    assert!(
        matches!(err, ProveError::ClaimsMismatch {
            reason: ClaimMismatch::Unnamed { committed: c, expected: e, sub_proofs: 3 }
        } if c == committed && e == expected),
        "got {err}"
    );
    let named = Err(ProveError::DeferredDigestNotCommitted { sub_proofs: 3 });
    let err = refused_for_claims(named, committed, expected, 3);
    assert!(
        matches!(err, ProveError::DeferredDigestNotCommitted { .. }),
        "a name found for what differs is the one given; got {err}"
    );
}

/// `prove_evm` names a guest that never commits its output before anything else it finds, as the
/// host path does, where a `cuda` build emulates the guest ahead of the GPU pipeline anyway: given
/// the sub-proofs it claims, and given none.
#[cfg(feature = "multi-field-transcript")]
#[test]
fn a_guest_without_output_is_refused_for_that_ahead_of_its_claims() {
    let prover = Prover::builder(&super::evm::without_commit(AGGREGATOR_ELF))
        .log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
        .build()
        .expect("prover of the guest that never commits its output");
    let root = root_without_a_proof([11; 8], b"an output", false, ZERO);
    let made = [claim(&root)];
    for given in [&[][..], &[&root][..]] {
        let sub_proofs = prover
            .admit_sub_proofs(given.iter().copied(), Phase::Wrap)
            .expect("complete roots of this mode");
        let check =
            |on_chain| prover.precheck_claims(&aggregator_stdin(&made), &sub_proofs, on_chain);
        let err = check(true).expect_err("the guest commits no output");
        assert!(
            matches!(err, ProveError::EvmNoCommittedDigest),
            "{} given: got {err}",
            given.len()
        );
        // Off the on-chain path no output is no error, and the claims decide.
        match check(false) {
            Err(ProveError::SubProofsMissing { .. }) if given.is_empty() => {}
            Ok(()) if !given.is_empty() => {}
            other => panic!("{} given: got {other:?}", given.len()),
        }
    }
}

/// The root adds the chunks' deferred digests up. So a guest that commits the digest of its claims
/// in two chunks cannot be proved, and is refused ahead of the GPU pipeline, while a zero digest in
/// an earlier chunk changes nothing. A zero one in a later chunk is refused too, of the output's
/// digest as of the claims': the emulator holds a digest once it is written, so that chunk's public
/// values are not what its ecalls committed, and it does not prove. Guests assembled for it:
/// `pico-sdk`'s halt commits once.
#[test]
fn a_digest_committed_in_two_chunks_is_refused_before_the_gpu_pipeline_would_start() {
    let root = root_without_a_proof([11; 8], b"an output", false, ZERO);
    let digest = fold(&[claim(&root)]);
    let (claims, zero) = (whole(digest), whole(ZERO));
    let check_steps = |commits: Vec<Step>| {
        let committing_chunks = commits.len();
        let steps: Vec<Step> = commits
            .into_iter()
            .flat_map(|commit| [commit, Step::Spin(2 * SMALL_CHUNK)])
            .collect();
        let prover = Prover::builder(&guest(&steps))
            .log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
            .chunk_size(SMALL_CHUNK)
            .build()
            .expect("prover of an assembled guest");
        // Each run of commits is in a chunk of its own, or the case shows nothing.
        let records = prover.emulate(Stdin::new()).expect("emulation").records;
        let committing = records.iter().filter(|record| {
            record.is_cpu_chunk
                && pico_vm::chips::chips::riscv_ecall::traces::commit_tally(record).0 > 0
        });
        assert_eq!(committing.count(), committing_chunks);
        pico_vm::mle::ledger::drop_records(records);
        let sub_proofs = prover
            .admit_sub_proofs([&root], Phase::Combine)
            .expect("a complete root");
        prover.precheck_claims(&Stdin::new(), &sub_proofs, false)
    };
    let check = |commits: &[&[(u32, u32)]]| {
        check_steps(
            commits
                .iter()
                .map(|words| Step::CommitDeferred(words))
                .collect(),
        )
    };
    let refused = |outcome: Result<(), ProveError>, why: &str| {
        let err = outcome.expect_err("a second digest after it");
        assert!(
            matches!(&err, ProveError::UnprovableCommits(reason) if reason.contains(why)),
            "expected {why}, got {err}"
        );
    };

    check(&[&claims]).expect("the digest of the claims, once");
    check(&[&zero, &claims]).expect("a zero digest before it");
    refused(check(&[&claims, &claims]), "2 chunks of the run");
    refused(
        check(&[&claims, &zero]),
        "not the one the run's public values hold for it: zeros after another",
    );
    refused(
        check_steps(vec![
            Step::CommitOutput(&claims),
            Step::CommitDeferred(&claims),
            Step::CommitOutput(&zero),
        ]),
        "not the one the run's public values hold for it: zeros after another",
    );
    // In part, in two halves in two chunks, and with a word committed again after all eight, which
    // leaves the digest of the claims in the run's public values.
    let again: Vec<_> = claims.iter().chain(&claims[..1]).copied().collect();
    for commits in [
        &[&claims[..5]][..],
        &[&claims[..4], &claims[4..]],
        &[&again],
    ] {
        let err = check(commits).expect_err("no chunk commits a whole digest");
        assert!(
            matches!(
                err,
                ProveError::DeferredDigestNotCommitted { sub_proofs: 1 }
            ),
            "got {err}"
        );
    }
    let mut other = digest;
    other[0] ^= 1;
    let err = check(&[&whole(other)]).expect_err("another digest than the sub-proof's");
    assert!(
        matches!(err, ProveError::ClaimsMismatch {
            reason: ClaimMismatch::Unnamed { committed, expected, sub_proofs: 1 }
        } if committed == other && expected == digest),
        "got {err}"
    );
}

/// The operands of a `VERIFY_PICO_PROOF` ecall are the guest's, so the reader of its claims must
/// take any value for an address. An array that would end within a dword of the top of the address
/// space used to send the walk over its dwords past the last one, where it wrapped to address
/// zero and went on for good; one that would run past the top is no array.
#[test]
fn a_claim_pointer_at_the_top_of_the_address_space_is_read_in_bounds() {
    let dwords = |start: u64| binding::region_dwords(start).map(Iterator::collect::<Vec<_>>);
    // 32 bytes from an aligned address: four dwords. Unaligned: five.
    assert_eq!(dwords(0x1000), Some(vec![0x1000, 0x1008, 0x1010, 0x1018]));
    assert_eq!(
        dwords(0x1003),
        Some(vec![0x1000, 0x1008, 0x1010, 0x1018, 0x1020])
    );
    // The last array that fits ends on the last byte of the address space.
    let top = u64::MAX - 7;
    assert_eq!(
        dwords(u64::MAX - 31),
        Some(vec![top - 24, top - 16, top - 8, top])
    );
    // The seven starts whose array ends in the last dword without reaching its last byte: five
    // dwords each, the last one the last of the address space.
    for back in 33..=39 {
        assert_eq!(
            dwords(u64::MAX - back + 1),
            Some(vec![top - 32, top - 24, top - 16, top - 8, top]),
            "an array {back} bytes below the top"
        );
    }
    assert_eq!(
        dwords(u64::MAX - 39),
        Some(vec![top - 32, top - 24, top - 16, top - 8])
    );
    // Past the top: not an array.
    for back in 1..=31 {
        assert_eq!(
            dwords(u64::MAX - back + 1),
            None,
            "{back} bytes below the top"
        );
    }
}

/// Each way a guest's claims can differ from the sub-proofs given has its own name, decided from
/// the two lists alone, and what is named is the claim or the sub-proof that has no counterpart,
/// wherever the others stand.
#[test]
fn each_kind_of_mismatch_has_its_own_name() {
    let claim = |program: u32, output: u8| binding::Claim {
        program: [program; 8],
        output_digest: [output; 32],
    };
    let id = |claim: binding::Claim| ProgramId::from_words(claim.program);
    let (a, b, c) = (claim(1, 1), claim(2, 2), claim(3, 3));
    assert_eq!(compare_claims(&[a, b, c], &[a, b, c]), None);
    assert_eq!(compare_claims(&[], &[]), None);

    // A sub-proof missing: at the end, in the middle, and with the others in another order, where
    // the first place the lists differ is not the claim that lacks one.
    let missing = |index: usize, of: binding::Claim| {
        Some(ClaimMismatch::MissingSubProof {
            claims: 3,
            sub_proofs: 2,
            index,
            program: id(of),
        })
    };
    assert_eq!(compare_claims(&[a, b, c], &[a, b]), missing(2, c));
    assert_eq!(compare_claims(&[a, b, c], &[a, c]), missing(1, b));
    assert_eq!(compare_claims(&[a, b, c], &[b, a]), missing(2, c));
    assert_eq!(compare_claims(&[a, a, b], &[b, a]), missing(1, a));
    assert_eq!(
        compare_claims(&[a], &[]),
        Some(ClaimMismatch::MissingSubProof {
            claims: 1,
            sub_proofs: 0,
            index: 0,
            program: id(a),
        })
    );
    // A sub-proof too many: at the end, in the middle, with the others in another order, and for
    // a guest that claims nothing.
    let extra = |index: usize| {
        Some(ClaimMismatch::ExtraSubProof {
            claims: 2,
            sub_proofs: 3,
            index,
        })
    };
    assert_eq!(compare_claims(&[a, b], &[a, b, c]), extra(2));
    assert_eq!(compare_claims(&[a, c], &[a, b, c]), extra(1));
    assert_eq!(compare_claims(&[a, b], &[b, a, c]), extra(2));
    assert_eq!(compare_claims(&[a, b], &[a, a, b]), extra(1));
    assert_eq!(
        compare_claims(&[], &[a]),
        Some(ClaimMismatch::ExtraSubProof {
            claims: 0,
            sub_proofs: 1,
            index: 0,
        })
    );
    // The same proofs in another order, one proof claimed twice among them.
    assert_eq!(
        compare_claims(&[a, b, c], &[a, c, b]),
        Some(ClaimMismatch::WrongOrder { index: 1 })
    );
    assert_eq!(
        compare_claims(&[a, a, b], &[b, a, a]),
        Some(ClaimMismatch::WrongOrder { index: 0 })
    );
    // As many, and not the same proofs: the claim without a sub-proof, against the sub-proof
    // without a claim. Another program when no such sub-proof is of the claimed one; another
    // output when one is. Two claims of one proof are not one claim of it and one of another.
    assert_eq!(
        compare_claims(&[a, b], &[a, c]),
        Some(ClaimMismatch::AnotherProgram {
            claim: 1,
            sub_proof: 1,
            claimed: id(b),
            proved: id(c),
        })
    );
    assert_eq!(
        compare_claims(&[a, claim(2, 9)], &[a, b]),
        Some(ClaimMismatch::AnotherOutput {
            claim: 1,
            sub_proof: 1,
            claimed: [9; 32],
            committed: b.output_digest,
        })
    );
    assert_eq!(
        compare_claims(&[a, a], &[a, b]),
        Some(ClaimMismatch::AnotherProgram {
            claim: 1,
            sub_proof: 1,
            claimed: id(a),
            proved: id(b),
        })
    );
    // The same with the rest in another order: each is named at its own place.
    assert_eq!(
        compare_claims(&[b, a], &[a, c]),
        Some(ClaimMismatch::AnotherProgram {
            claim: 0,
            sub_proof: 1,
            claimed: id(b),
            proved: id(c),
        })
    );
    assert_eq!(
        compare_claims(&[claim(2, 9), a, c], &[a, c, b]),
        Some(ClaimMismatch::AnotherOutput {
            claim: 0,
            sub_proof: 2,
            claimed: [9; 32],
            committed: b.output_digest,
        })
    );
}

/// `elf` with `sites` of the eight `COMMIT_DEFERRED_PROOFS` ecalls of its halt turned into
/// `VERIFY_PICO_PROOF` ones: [`without_deferred_commit`] for some of the words only.
fn without_some_deferred_words(elf: &[u8], sites: std::ops::Range<usize>) -> Vec<u8> {
    let silent = without_deferred_commit(elf);
    let mut patched = elf.to_vec();
    let mut site = 0;
    let words = patched.as_chunks_mut::<4>().0;
    for (word, new) in words.iter_mut().zip(silent.as_chunks::<4>().0) {
        if word != new {
            if sites.contains(&site) {
                *word = *new;
            }
            site += 1;
        }
    }
    assert_eq!(site, 8);
    patched
}

/// The claims are read off a run of many chunks, with a claim whose arrays are read on both sides
/// of a chunk's end, and the digest off the chunk that commits it, which is not the first.
#[test]
fn the_claims_of_a_run_of_many_chunks_are_read_across_its_cuts() {
    let made: Vec<Claim> = (0..CLAIMS_ACROSS_CHUNKS)
        .map(|i| {
            (
                std::array::from_fn(|word| (100 * i + word) as u32),
                vec![i as u8; i % 7],
            )
        })
        .collect();
    let expected: Vec<binding::Claim> = made
        .iter()
        .map(|(program, output)| binding::Claim {
            program: *program,
            output_digest: sha256(output),
        })
        .collect();
    let prover = Prover::builder(AGGREGATOR_ELF)
        .log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
        .chunk_size(SMALLEST_CHUNK)
        .build()
        .expect("aggregator prover");
    let records = prover
        .emulate(aggregator_stdin(&made))
        .expect("emulation")
        .records;
    assert!(binding::deferred_digest_committed(&records));
    assert_eq!(binding::deferred_digest_written(&records), fold(&made));
    assert_eq!(
        records[0].public_values.deferred_proofs_digest, ZERO,
        "the first chunk already holds the digest: the run is too short for this test"
    );
    assert_eq!(
        binding::guest_claims(&records).as_deref(),
        Some(expected.as_slice())
    );
    // The run cut short after some chunk leaves a claim half read, or no claim here crosses a cut
    // and the reading across chunks is not what this test ran.
    let crossing = (1..records.len())
        .filter(|&chunks| binding::guest_claims(&records[..chunks]).is_none())
        .count();
    println!(
        "[deferred] {} records, {crossing} cut(s) inside a claim",
        records.len()
    );
    assert!(crossing > 0, "no claim is read across a chunk's end");
}

/// Enough claims, and chunks small enough, that a cut falls inside one.
const CLAIMS_ACROSS_CHUNKS: usize = 40;
const SMALLEST_CHUNK: u32 = 1 << 12;

/// A program id is compared as the chain's hash takes it, reduced into the field: a guest that
/// writes a word as itself plus the modulus claims the same program.
#[test]
fn a_claims_program_is_read_reduced_into_the_field() {
    const P: u32 = 0x7f00_0001;
    let id: [u32; 8] = std::array::from_fn(|i| 5 + i as u32);
    let unreduced = id.map(|word| word + P);
    let output = b"output".to_vec();
    let prover = Prover::builder(AGGREGATOR_ELF)
        .log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
        .build()
        .expect("aggregator prover");
    let records = prover
        .emulate(aggregator_stdin(&[(unreduced, output.clone())]))
        .expect("emulation")
        .records;
    let read = binding::guest_claims(&records).expect("the claim is read");
    assert_eq!(
        read,
        [binding::Claim {
            program: id,
            output_digest: sha256(&output),
        }]
    );
    assert_eq!(
        binding::deferred_digest_written(&records),
        fold(&[(id, output)])
    );
}

/// A guest that commits some words of its deferred digest and not all eight has not committed it:
/// a convert leaf takes the digest only from a chunk that ran all eight.
#[test]
fn a_deferred_digest_committed_in_part_is_not_committed() {
    let claims = [([9u32; 8], b"claimed".to_vec())];
    for sites in [0..1, 7..8, 1..8] {
        let prover = Prover::builder(&without_some_deferred_words(AGGREGATOR_ELF, sites.clone()))
            .log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
            .build()
            .expect("prover of the guest that commits part of its digest");
        let records = prover
            .emulate(aggregator_stdin(&claims))
            .expect("emulation")
            .records;
        assert_ne!(binding::deferred_digest_written(&records), ZERO);
        assert!(
            !binding::deferred_digest_committed(&records),
            "words {sites:?} were never committed"
        );
    }
}

/// Below `Phase::Combine` no proof reads the deferred digest, so a guest that claims sub-proofs
/// proves there as any other, given none.
#[test]
fn below_the_root_a_guest_that_claims_proves_without_sub_proofs() {
    let mut prover = Prover::builder(AGGREGATOR_ELF)
        .log_stacked_height(SMALL_LOG_STACKED_HEIGHT)
        .build()
        .expect("aggregator prover");
    let proof = prover
        .prove_to(
            aggregator_stdin(&[([7; 8], b"nobody proved this".to_vec())]),
            Phase::Riscv,
        )
        .expect("nothing below the root checks a claim");
    assert_eq!(proof.phase(), Phase::Riscv);
    assert!(!proof.binds_complete_execution());
}

/// Whitelist mode refuses, by name, what is no sub-proof there, on both entry points; holds the
/// claims against the sub-proofs on the wrap path as on the other; and refuses the files that
/// hold no sub-proof. Nothing is proved: the sub-proofs are [`root_without_a_proof`]s under the
/// shipped whitelist's root and compress key.
#[cfg(feature = "multi-field-transcript")]
#[test]
fn whitelist_mode_refuses_by_name_on_both_entry_points_without_proving() {
    let col = RECURSION_PUBLIC_VALUES_COL_MAP;
    let (_, shipped_root) = shipped_whitelist();
    let mut prover = shipped_aggregator_builder()
        .build()
        .expect("aggregator prover");
    let program = [21, 22, 23, 24, 25, 26, 27, 28];
    let admissible = || root_without_a_proof(program, b"an output", true, shipped_root);
    let good = admissible();

    let dev = root_without_a_proof(program, b"an output", false, ZERO);
    let mut other_root = admissible();
    root_public_values(&mut other_root)[col.vk_root[7]] += Kb::ONE;
    let mut last_word_differs = shipped_root;
    last_word_differs[7] = (Kb::from_u32(last_word_differs[7]) + Kb::ONE).as_canonical_u32();
    let mut other_key = admissible();
    let Payload::Combine(root) = &mut other_key.payload else {
        unreachable!()
    };
    let mut vk = (*root.1).clone();
    vk.inner
        .merged_preprocessed_commit
        .as_mut()
        .expect("a recursion key is merged-preprocessed")
        .swap(0, 1);
    root.1 = Arc::new(vk);
    let mut incomplete = admissible();
    root_public_values(&mut incomplete)[col.flag_complete] = Kb::ZERO;
    let mut deferring = admissible();
    root_public_values(&mut deferring)[col.deferred_proofs_digest[7]] = Kb::ONE;
    let compress = as_compress_proof(admissible());

    // Each second in the list, so that its index is told; before the guest is emulated, whose
    // input here is one it cannot read.
    let refusals = [
        (
            &dev,
            SubProofRefusal::OtherMode {
                sub_proof_verify_keys: false,
            },
        ),
        (
            &other_root,
            SubProofRefusal::OtherWhitelistRoot {
                sub_proof: last_word_differs,
                prover: shipped_root,
            },
        ),
        (&other_key, SubProofRefusal::KeyNotWhitelisted),
        (&incomplete, SubProofRefusal::Incomplete),
        (
            &deferring,
            SubProofRefusal::Defers {
                digest: [0, 0, 0, 0, 0, 0, 0, 1],
            },
        ),
        (
            &compress,
            SubProofRefusal::NotACombineRoot {
                phase: Phase::Compress,
            },
        ),
    ];
    for (sub_proof, reason) in refusals {
        assert_refused(
            prover.prove_to_with_sub_proofs(Stdin::new(), Phase::Combine, [&good, sub_proof]),
            1,
            reason,
        );
        assert_refused(
            prover
                .prove_evm_with_sub_proofs(Stdin::new(), [&good, sub_proof])
                .map(crate::EvmBundle::into_proof),
            1,
            reason,
        );
    }

    // The claims on the wrap path: a sub-proof missing, one too many, and none given.
    let once = [claim(&good)];
    let twice = [claim(&good), claim(&good)];
    let mismatch = |result: Result<crate::EvmBundle, ProveError>, expected, case| {
        assert_mismatch(result.map(crate::EvmBundle::into_proof), expected, case)
    };
    mismatch(
        prover.prove_evm_with_sub_proofs(aggregator_stdin(&twice), [&good]),
        ClaimMismatch::MissingSubProof {
            claims: 2,
            sub_proofs: 1,
            index: 1,
            program: ProgramId::from_words(program),
        },
        "wrap path, fewer sub-proofs than claims",
    );
    mismatch(
        prover.prove_evm_with_sub_proofs(aggregator_stdin(&once), [&good, &good]),
        ClaimMismatch::ExtraSubProof {
            claims: 1,
            sub_proofs: 2,
            index: 1,
        },
        "wrap path, more sub-proofs than claims",
    );
    let err = prover
        .prove_evm(aggregator_stdin(&once))
        .expect_err("nothing backs the claim");
    assert!(
        matches!(err, ProveError::SubProofsMissing { committed } if committed == fold(&once)),
        "got {err}"
    );
    // And to two of the phases a `cuda` build proves on the GPU pipeline, where the refusal is the
    // emulation ahead of it.
    for phase in [Phase::Combine, Phase::Compress] {
        let err = prover
            .prove_to(aggregator_stdin(&once), phase)
            .expect_err("nothing backs the claim");
        assert!(
            matches!(err, ProveError::SubProofsMissing { committed } if committed == fold(&once)),
            "{phase}: got {err}"
        );
    }
    assert_eq!(prover.runs_proved(), 0, "a refused run was proved");
    #[cfg(feature = "cuda")]
    assert_eq!(prover.pipeline_runs(), 0, "a refused run was proved");

    // What a file may hold, none of which becomes a `Proof`.
    let from_file = |proof: Proof| {
        prover
            .verify_sub_proof(as_read_from_its_file(proof))
            .expect_err("a file that is no sub-proof was accepted")
    };
    let mut other_height = admissible();
    other_height.log_stacked_height = SMALL_LOG_STACKED_HEIGHT;
    for (proof, verify_keys) in [(dev, false), (other_height, true)] {
        let err = from_file(proof);
        assert!(
            matches!(
                err,
                ProveError::OperatingPointMismatch {
                    found_verify_keys,
                    found_log_stacked_height: SMALL_LOG_STACKED_HEIGHT,
                    ..
                } if found_verify_keys == verify_keys
            ),
            "got {err}"
        );
    }
    let err = from_file(compress);
    assert!(
        matches!(
            err,
            ProveError::SubProofRefused {
                index: 0,
                reason: SubProofRefusal::NotACombineRoot {
                    phase: Phase::Compress
                }
            }
        ),
        "got {err}"
    );
    let err = from_file(incomplete);
    assert!(matches!(err, ProveError::Incomplete), "got {err}");
    for (proof, because) in [
        (other_key, "not in the whitelist"),
        (good, "failed STARK verify"),
    ] {
        let err = from_file(proof);
        assert!(
            matches!(&err, ProveError::Verification { phase: Phase::Combine, message }
                if message.contains(because)),
            "expected `{because}`, got {err}"
        );
    }
}

/// What the proof system accepts and the entry point cannot see: a guest that calls
/// `verify_pico_proof` and never commits its deferred digest proves without sub-proofs, to a
/// complete root whose deferred digest is zero, and nothing in that proof checks its claim. Only
/// a guest that ends through `pico-sdk`'s halt commits the digest (`docs/deferred.md`). The same
/// guest with a sub-proof is refused in the default suite, above.
///
/// Run with `cargo test --release -p pico-prover -- --ignored --exact
/// tests::deferred::a_guest_that_never_commits_its_deferred_digest_proves_with_its_claim_unchecked`.
#[test]
#[ignore = "documents a limit of the proof system, not of this crate; a minute of proving"]
fn a_guest_that_never_commits_its_deferred_digest_proves_with_its_claim_unchecked() {
    let mut silent = Prover::builder(&without_deferred_commit(AGGREGATOR_ELF))
        .log_stacked_height(LOG_STACKED_HEIGHT)
        .build()
        .expect("prover of the guest that never commits its deferred digest");
    // A claim that no proof backs: a program id and an output made up here.
    let unbacked = [([7u32; 8], b"an output nobody proved".to_vec())];
    assert_ne!(fold(&unbacked), ZERO);
    let root = silent
        .prove(aggregator_stdin(&unbacked))
        .expect("the run proves: no chunk committed a deferred digest");
    assert!(root.binds_complete_execution());
    assert_eq!(chain_of(&root), closed_on(&[]));
    let mut committed = root.committed();
    assert_eq!(
        committed.read::<Vec<[u32; 8]>>().expect("the ids"),
        [unbacked[0].0]
    );
    println!("[deferred] a guest that never commits its deferred digest proved an unbacked claim");
}

const WHITELIST_MARKER: &str =
    "[deferred] a root over deferred nodes compressed and passed the standalone verifier";

pub(super) fn shipped_aggregator_builder() -> ProverBuilder {
    Prover::builder(AGGREGATOR_ELF).shipped_whitelist()
}

/// `pico_verifier::verify_compress` on a compress proof of `prover`'s program.
pub(super) fn verify_compress_standalone(prover: &Prover, proof: &Proof) -> Result<(), String> {
    let (envelope, committed) = proof.export_compress_v5().expect("the compress envelope");
    let bundle = prover.vk_bundle().expect("the VK bundle");
    pico_verifier::verify_compress(&bundle, &envelope, &committed).map_err(|e| e.to_string())
}

/// Whitelist mode under the shipped whitelist, with the sub-proofs kept in files between the run
/// that makes them and the run that takes them.
///
/// Two roots of fib are written out and read back by the aggregator's prover, which holds neither
/// fib's ELF nor a key of it. The run that claims them proves to compress, its chain closes on
/// the two claims, and `pico_verifier::verify_compress` accepts the proof under the shipped
/// compress key: to a verifier it is the proof of any other guest. A run without sub-proofs on
/// the same prover follows.
///
/// Around it, what is refused: a file that was altered, a file that is not a root, and a root of
/// dev mode, of another whitelist root, with a key outside the whitelist, or of a guest that
/// claimed sub-proofs itself.
#[test]
#[ignore = "whitelist mode pads every chip to its catch-all height: minutes and tens of GB"]
fn under_the_whitelist_sub_proofs_from_files_prove_to_compress_and_verify_standalone() {
    pico_vm::machine::logger::setup_logger();
    let dir = scratch_dir("deferred-whitelist");

    // The sub-program's two roots, each to its file.
    let mut fib = shipped_whitelist_builder().build().expect("fib prover");
    let paths = [dir.join("fib-a.pico"), dir.join("fib-b.pico")];
    let leaf = fib.prove(Stdin::from(&N)).expect("fib's root");
    leaf.write(&paths[0]).expect("write a root");
    fib.prove(Stdin::from(&(N + 1)))
        .expect("fib's root on another input")
        .write(&paths[1])
        .expect("write a root");

    let mut prover = shipped_aggregator_builder()
        .build()
        .expect("aggregator prover");
    let read = |path: &std::path::Path| ProofArtifact::read(path).expect("read a root");
    let subs: Vec<Proof> = paths
        .iter()
        .map(|path| prover.verify_sub_proof(read(path)))
        .collect::<Result<_, _>>()
        .expect("a root of another program verifies against the pinned whitelist");
    for (sub, n) in subs.iter().zip([N, N + 1]) {
        assert_eq!(sub.phase(), Phase::Combine);
        assert!(sub.verify_keys());
        assert_eq!(sub.program_id(), fib.program_id());
        assert_is_fib_output(sub.committed().as_bytes(), n);
    }
    // The entry point for the prover's own program does not take another program's file.
    let err = prover
        .verify_artifact(read(&paths[0]))
        .expect_err("fib's root is not the aggregator's");
    assert!(
        matches!(err, ProveError::ProgramMismatch { .. }),
        "got {err}"
    );

    // --- The same root kept as `export_v3` gives it: verified the same way, to the same claim.
    let (envelope, committed) = leaf.export_v3().expect("the v3 envelope");
    let from_envelope = prover
        .verify_sub_proof_v3(&envelope, committed.clone())
        .expect("another program's root verifies from its v3 envelope");
    assert_eq!(from_envelope.phase(), Phase::Combine);
    assert_eq!(from_envelope.program_id(), fib.program_id());
    assert_eq!(claim(&from_envelope), claim(&subs[0]));
    let mut other_bytes = committed.clone();
    other_bytes[0] ^= 1;
    let err = prover
        .verify_sub_proof_v3(&envelope, other_bytes)
        .expect_err("the envelope does not commit to these bytes");
    assert!(
        matches!(err, ProveError::CommittedValuesUnbound),
        "got {err}"
    );
    let err = prover
        .verify_sub_proof_v3(&envelope[..envelope.len() / 2], committed)
        .expect_err("half an envelope does not decode");
    assert!(matches!(err, ProveError::Format(_)), "got {err}");

    // --- Files that were altered. None becomes a `Proof`.
    let refused = |prover: &Prover, proof: &Proof, name: &str| -> ProveError {
        let path = dir.join(name);
        proof.write(&path).expect("the container does not judge");
        prover
            .verify_sub_proof(read(&path))
            .expect_err("a file that is no sub-proof was accepted")
    };
    // The stored output is not the one the proof commits to.
    let mut other_output = copy_of_root(&leaf);
    other_output.committed[0] ^= 1;
    let err = refused(&prover, &other_output, "other-output.pico");
    assert!(
        matches!(err, ProveError::CommittedValuesUnbound),
        "got {err}"
    );
    // The file names another program than its root attests to.
    let mut other_program = copy_of_root(&leaf);
    other_program.program_id = prover.program_id();
    let err = refused(&prover, &other_program, "other-program.pico");
    assert!(
        matches!(&err, ProveError::Verification { phase: Phase::Combine, message }
            if message.contains("names the program")),
        "got {err}"
    );
    // A public value of the stored proof was changed: here the program it attests to.
    let mut other_public_value = copy_of_root(&leaf);
    let slot = RECURSION_PUBLIC_VALUES_COL_MAP.riscv_vk_digest[0];
    root_public_values(&mut other_public_value)[slot] += Kb::ONE;
    let err = refused(&prover, &other_public_value, "other-public-value.pico");
    // By the proof itself, which no longer verifies: the checks after it would refuse the file
    // too, and would hide a proof that is not checked.
    assert!(
        matches!(&err, ProveError::Verification { phase: Phase::Combine, message }
            if message.contains("failed STARK verify")),
        "got {err}"
    );
    // The root's key with its merged commitment altered: it loads, and is no whitelist member.
    let mut other_key = copy_of_root(&leaf);
    let Payload::Combine(root) = &mut other_key.payload else {
        unreachable!()
    };
    let mut vk = (*root.1).clone();
    vk.inner
        .merged_preprocessed_commit
        .as_mut()
        .expect("a root key is merged-preprocessed")
        .swap(0, 1);
    root.1 = Arc::new(vk);
    let err = refused(&prover, &other_key, "other-key.pico");
    assert!(
        matches!(&err, ProveError::Verification { phase: Phase::Combine, message }
            if message.contains("not in the whitelist")),
        "got {err}"
    );
    assert_refused(
        prover.prove_to_with_sub_proofs(Stdin::new(), Phase::Combine, [&other_key]),
        0,
        SubProofRefusal::KeyNotWhitelisted,
    );
    // Bytes changed in the file itself: in the header's key identity, and in the stored proof,
    // which is the file's tail.
    let honest = std::fs::read(&paths[0]).expect("the root's file");
    let mut bytes = honest.clone();
    bytes[12] ^= 1;
    let path = dir.join("altered-header.pico");
    std::fs::write(&path, bytes).expect("write");
    assert!(
        matches!(
            ProofArtifact::read(&path),
            Err(ProveError::VkIdentityMismatch { .. })
        ),
        "a key under a foreign identity was not refused"
    );
    let mut bytes = honest.clone();
    let at = bytes.len() - 64;
    bytes[at] ^= 1;
    let path = dir.join("altered-proof.pico");
    std::fs::write(&path, bytes).expect("write");
    let err = ProofArtifact::read(&path)
        .and_then(|artifact| prover.verify_sub_proof(artifact))
        .expect_err("a proof with a byte changed was accepted");
    assert!(
        matches!(
            err,
            ProveError::Format(_)
                | ProveError::Verification {
                    phase: Phase::Combine,
                    ..
                }
        ),
        "got {err}"
    );

    // --- A root of dev mode, in memory and from its file. Proved at the whitelist's height, so
    // that the mode is all that differs.
    let dev_leaf = whitelist_builder()
        .build()
        .expect("dev-mode fib prover")
        .prove(Stdin::from(&N))
        .expect("fib's root outside whitelist mode");
    assert_refused(
        prover.prove_to_with_sub_proofs(Stdin::new(), Phase::Combine, [&subs[0], &dev_leaf]),
        1,
        SubProofRefusal::OtherMode {
            sub_proof_verify_keys: false,
        },
    );
    let path = dir.join("dev.pico");
    dev_leaf.write(&path).expect("write the dev-mode root");
    let err = prover
        .verify_sub_proof(read(&path))
        .expect_err("a dev-mode file is of another operating point");
    assert!(
        matches!(
            err,
            ProveError::OperatingPointMismatch {
                expected_verify_keys: true,
                found_verify_keys: false,
                expected_log_stacked_height: 23,
                found_log_stacked_height: 23,
            }
        ),
        "got {err}"
    );

    // --- A root proved under another whitelist: the shipped one without its deferred leaf, the
    // second to last (`the_shipped_artifact_matches_this_binary` pins the order), re-rooted.
    let (shipped_path, shipped_root) = shipped_whitelist();
    let mut ids = MleVkMap::load_bin(&shipped_path).entries.clone();
    let _deferred_leaf = ids.remove(ids.len() - 2);
    let other_map = MleVkMap::build(ids);
    let other_root = other_map.root().map(|x| x.as_canonical_u32());
    assert_ne!(other_root, shipped_root);
    let other_dir = scratch_dir("deferred-other-whitelist");
    let other_leaf = whitelist_builder_with_map(&other_map, &other_dir)
        .build()
        .expect("fib prover under the other whitelist")
        .prove(Stdin::from(&N))
        .expect("fib's root under the other whitelist");
    assert_refused(
        prover.prove_to_with_sub_proofs(Stdin::new(), Phase::Combine, [&other_leaf]),
        0,
        SubProofRefusal::OtherWhitelistRoot {
            sub_proof: other_root,
            prover: shipped_root,
        },
    );
    let err = refused(&prover, &other_leaf, "other-whitelist.pico");
    assert!(
        matches!(&err, ProveError::Verification { phase: Phase::Combine, message }
            if message.contains("vk_root")),
        "got {err}"
    );
    let (envelope, committed) = other_leaf.export_v3().expect("the v3 envelope");
    let err = prover
        .verify_sub_proof_v3(&envelope, committed)
        .expect_err("an envelope of a root under another whitelist was accepted");
    assert!(
        matches!(&err, ProveError::Verification { phase: Phase::Combine, message }
            if message.contains("vk_root")),
        "got {err}"
    );
    // A prover under that whitelist admits the root, and has no leaf for the node that would
    // verify it: refused as a stale artifact once the claims are known to be the sub-proofs,
    // before anything is proved.
    let mut under_other = Prover::builder(AGGREGATOR_ELF)
        .verify_keys(true)
        .vk_map(other_dir.join("mle_vk_map_kb.bin"))
        .trusted_vk_root(other_root)
        .build()
        .expect("aggregator prover under the other whitelist");
    let err = under_other
        .prove_to_with_sub_proofs(
            aggregator_stdin(&[claim(&other_leaf)]),
            Phase::Combine,
            [&other_leaf],
        )
        .expect_err("the other whitelist has no deferred leaf");
    assert!(
        matches!(err, ProveError::DeferredKeyNotWhitelisted),
        "got {err}"
    );
    assert_eq!(under_other.runs_proved(), 0);
    #[cfg(feature = "cuda")]
    assert_eq!(under_other.pipeline_runs(), 0);
    drop(under_other);

    // --- The claims against the sub-proofs, as outside whitelist mode: refused before proving.
    let claims: Vec<Claim> = subs.iter().map(claim).collect();
    assert_mismatch(
        prover.prove_to_with_sub_proofs(aggregator_stdin(&claims), Phase::Compress, [&subs[0]]),
        ClaimMismatch::MissingSubProof {
            claims: 2,
            sub_proofs: 1,
            index: 1,
            program: fib.program_id(),
        },
        "fewer sub-proofs than claims",
    );
    assert_mismatch(
        prover.prove_to_with_sub_proofs(
            aggregator_stdin(&claims),
            Phase::Compress,
            [&subs[1], &subs[0]],
        ),
        ClaimMismatch::WrongOrder { index: 0 },
        "the sub-proofs in another order than the claims",
    );
    // The same claims and no sub-proof, to two of the phases a `cuda` build proves on the GPU
    // pipeline. There the refusal is the emulation ahead of the pipeline, and the run without
    // sub-proofs that ends this test shows the process still proves on the GPU after it.
    for phase in [Phase::Combine, Phase::Compress] {
        let err = prover
            .prove_to(aggregator_stdin(&claims), phase)
            .expect_err("claims and no sub-proof");
        assert!(
            matches!(err, ProveError::SubProofsMissing { committed } if committed == fold(&claims)),
            "to {phase}: got {err}"
        );
    }
    assert_eq!(prover.runs_proved(), 0, "a refused run was proved");
    #[cfg(feature = "cuda")]
    assert_eq!(prover.pipeline_runs(), 0, "a refused run was proved");

    // --- The run that matches, to compress: one root from its envelope, one from its container.
    let mut run = prover
        .prove_to_with_sub_proofs_keeping_earlier(
            aggregator_stdin(&claims),
            Phase::Compress,
            [&from_envelope, &subs[1]],
        )
        .expect("a guest that claims two roots of fib, given them from their files");
    let proof = run.pop().expect("the run's own proof is its last");
    let root = run.pop().expect("a run to compress goes past combine");
    assert_eq!(proof.phase(), Phase::Compress);
    assert_eq!(proof.program_id(), prover.program_id());
    assert_eq!(chain_of(&root), closed_on(&claims));
    assert_eq!(chain_of(&proof), closed_on(&claims));
    assert_ne!(fold(&claims), ZERO);
    let mut committed = proof.committed();
    let (ids, outputs): (Vec<[u32; 8]>, Vec<Vec<u8>>) = claims.iter().cloned().unzip();
    assert_eq!(committed.read::<Vec<[u32; 8]>>().expect("the ids"), ids);
    assert_eq!(
        committed.read::<Vec<Vec<u8>>>().expect("the outputs"),
        outputs
    );

    // The standalone verifier takes it as the compress proof of any guest: under the one compress
    // key it ships, for this program and these bytes and no others.
    verify_compress_standalone(&prover, &proof)
        .expect("the standalone verifier accepts a compress proof over deferred nodes");
    let shipped_compress = pico_verifier::shipped_compress_vk();
    let compress_vk = proof.compress_vk().expect("a compress proof has its key");
    assert_eq!(vk_identity(&compress_vk), vk_identity(&shipped_compress));
    let (envelope, committed) = proof.export_compress_v5().expect("the compress envelope");
    let bundle = prover.vk_bundle().expect("the VK bundle");
    let mut other_bytes = committed.clone();
    other_bytes[0] ^= 1;
    assert!(pico_verifier::verify_compress(&bundle, &envelope, &other_bytes).is_err());
    let fib_bundle = fib.vk_bundle().expect("fib's VK bundle");
    assert!(pico_verifier::verify_compress(&fib_bundle, &envelope, &committed).is_err());
    println!(
        "[deferred] compress envelope {} bytes, deferred digest {:?}",
        envelope.len(),
        chain_of(&proof).guest
    );

    // --- Neither proof of this run is a sub-proof: the compress proof is no combine root, in
    // memory or from its file, and the root's own guest claimed sub-proofs. The root's file is a
    // valid one, so it verifies, and is refused where it is used.
    assert_refused(
        prover.prove_to_with_sub_proofs(Stdin::new(), Phase::Combine, [&subs[0], &proof]),
        1,
        SubProofRefusal::NotACombineRoot {
            phase: Phase::Compress,
        },
    );
    let path = dir.join("compress.pico");
    proof.write(&path).expect("write the compress proof");
    assert_refused(
        prover.verify_sub_proof(read(&path)),
        0,
        SubProofRefusal::NotACombineRoot {
            phase: Phase::Compress,
        },
    );
    let path = dir.join("root-over-nodes.pico");
    root.write(&path)
        .expect("write the root over deferred nodes");
    let deferring = prover
        .verify_sub_proof(read(&path))
        .expect("a complete root verifies, whatever its guest claimed");
    assert_refused(
        prover.prove_to_with_sub_proofs(Stdin::new(), Phase::Combine, [&deferring]),
        0,
        SubProofRefusal::Defers {
            digest: fold(&claims),
        },
    );

    // --- A run without sub-proofs on the same prover, after the one with them.
    let plain = prover
        .prove_to(aggregator_stdin(&[]), Phase::Compress)
        .expect("a run without sub-proofs after one with them");
    assert_eq!(chain_of(&plain), closed_on(&[]));
    verify_compress_standalone(&prover, &plain)
        .expect("the standalone verifier accepts the run without sub-proofs");

    // A `cuda` build proved both, and nothing else, on the pipeline.
    #[cfg(feature = "cuda")]
    assert_eq!((prover.pipeline_runs(), prover.runs_proved()), (2, 0));

    println!("{WHITELIST_MARKER}");
}

/// Under the shipped whitelist, one prover proves a run without sub-proofs, one with a single
/// sub-proof, whose node is all there is to its chain, and one without again: each closes on its
/// own chain, so nothing of a run with sub-proofs is left for the next.
#[test]
#[ignore = "whitelist mode pads every chip to its catch-all height: minutes and tens of GB"]
fn runs_with_and_without_a_sub_proof_follow_each_other_on_one_prover() {
    pico_vm::machine::logger::setup_logger();
    let leaf = shipped_whitelist_builder()
        .build()
        .expect("fib prover")
        .prove(Stdin::from(&N))
        .expect("fib's root");
    let once = [claim(&leaf)];
    let mut prover = shipped_aggregator_builder()
        .build()
        .expect("aggregator prover");
    for (claims, given) in [(&[][..], &[][..]), (&once, &[&leaf]), (&[], &[])] {
        let proof = prover
            .prove_to_with_sub_proofs(
                aggregator_stdin(claims),
                Phase::Compress,
                given.iter().copied(),
            )
            .expect("a guest given the sub-proofs it claims");
        assert_eq!(chain_of(&proof), closed_on(claims));
        assert!(proof.chunk_count().is_some() && proof.misaligned_accesses().is_some());
        verify_compress_standalone(&prover, &proof).expect("the standalone verifier accepts it");
    }
    #[cfg(feature = "cuda")]
    assert_eq!((prover.pipeline_runs(), prover.runs_proved()), (3, 0));
}

/// Under the shipped whitelist, a guest proves that commits a zero deferred digest in one chunk
/// and the digest of its claims in another: the root adds the two up.
#[test]
#[ignore = "whitelist mode pads every chip to its catch-all height: minutes and tens of GB"]
fn a_zero_digest_beside_the_digest_of_the_claims_proves() {
    pico_vm::machine::logger::setup_logger();
    let leaf = shipped_whitelist_builder()
        .build()
        .expect("fib prover")
        .prove(Stdin::from(&N))
        .expect("fib's root");
    let once = [claim(&leaf)];
    let (zero, claims) = (whole(ZERO), whole(fold(&once)));
    let mut prover = Prover::builder(&guest(&[
        Step::CommitDeferred(&zero),
        Step::Spin(2 * SMALL_CHUNK),
        Step::CommitDeferred(&claims),
    ]))
    .shipped_whitelist()
    .chunk_size(SMALL_CHUNK)
    .build()
    .expect("prover of the assembled guest");
    let proof = prover
        .prove_to_with_sub_proofs(Stdin::new(), Phase::Compress, [&leaf])
        .expect("the two digests come to the sub-proof's");
    assert_eq!(chain_of(&proof), closed_on(&once));
    verify_compress_standalone(&prover, &proof).expect("the standalone verifier accepts it");
}

/// The wrap path under the shipped whitelist, as far as `tests::evm` takes a guest without
/// sub-proofs, and one step further.
///
/// `prove_evm_with_sub_proofs` returns the bundle `prove_evm` returns: under the embed key and the
/// embed proof shape the soundness manifest records, with the wrap circuit's two public inputs.
/// The embed proof still carries the chain, closed on the claim.
///
/// The further step is what makes one key set serve such a run: its wrap constraints file is,
/// byte for byte, the one of a run without sub-proofs of another program (fib, proved to wrap here
/// for its root and its circuit). A gnark key set, Groth16 or PLONK, is made for a constraints
/// file and checked against its SHA-256, so the keys of one setup prove both witnesses.
///
/// `PICO_PROVER_DEFERRED_WRAP_OUT` names a directory that gets what `pico-gnark` takes, for a
/// solve, a setup or a proof after the test: `plain/` and `deferred/`, each with the two wrap
/// files and the `inputs.json` its `verify` reads.
#[cfg(feature = "multi-field-transcript")]
#[test]
#[ignore = "whitelist mode proved to wrap, twice: tens of GB, a large machine's run"]
fn prove_evm_with_sub_proofs_under_the_shipped_whitelist() {
    use std::num::NonZeroUsize;

    use super::evm::{assert_is_the_whitelists_wrap, sha256_of_file, WHITELIST_CONCURRENCY};
    use crate::{WRAP_CONSTRAINTS_FILE, WRAP_WITNESS_FILE};

    pico_vm::machine::logger::setup_logger();
    let concurrency = NonZeroUsize::new(WHITELIST_CONCURRENCY).expect("nonzero");
    let scratch = scratch_dir("evm_deferred_out");
    let out = std::env::var_os("PICO_PROVER_DEFERRED_WRAP_OUT")
        .map_or_else(|| scratch.to_path_buf(), std::path::PathBuf::from);
    // What `pico-gnark -cmd verify -inputs` computes the two public inputs from.
    let write_inputs = |dir: &std::path::Path, program_id: crate::ProgramId, committed: &[u8]| {
        let public_values: String = committed.iter().map(|b| format!("{b:02x}")).collect();
        let inputs = serde_json::json!({
            "riscvVKey": program_id.to_string(),
            "publicValues": format!("0x{public_values}"),
        });
        std::fs::write(dir.join("inputs.json"), format!("{inputs:#}\n")).expect("inputs.json");
    };

    // One run of fib to wrap: its complete root is the sub-proof, and its wrap files are those of
    // a run without sub-proofs.
    let mut fib = shipped_whitelist_builder()
        .concurrency(concurrency)
        .build()
        .expect("fib prover");
    let mut run = fib
        .prove_to_keeping_earlier(Stdin::from(&N), Phase::Wrap)
        .expect("fib to wrap");
    let plain = run.pop().expect("the run's own proof is its last");
    let leaf = run.pop().expect("a run to wrap goes past combine");
    assert_eq!(plain.phase(), Phase::Wrap);
    assert_eq!(leaf.phase(), Phase::Combine);
    #[cfg(feature = "cuda")]
    assert_eq!((fib.pipeline_runs(), fib.runs_proved()), (1, 0));
    let plain_dir = out.join("plain");
    std::fs::create_dir_all(&plain_dir).expect("the directory of the plain run's files");
    plain
        .write_wrap_artifacts(
            plain_dir.join(WRAP_CONSTRAINTS_FILE),
            plain_dir.join(WRAP_WITNESS_FILE),
        )
        .expect("fib's wrap files");
    write_inputs(&plain_dir, plain.program_id(), plain.committed().as_bytes());

    let mut prover = shipped_aggregator_builder()
        .concurrency(concurrency)
        .build()
        .expect("aggregator prover");
    let once = [claim(&leaf)];
    let twice = [claim(&leaf), claim(&leaf)];

    // Refused as `prove_to_with_sub_proofs` refuses, before anything is proved.
    let err = prover
        .prove_evm(aggregator_stdin(&once))
        .expect_err("nothing backs the claim");
    assert!(
        matches!(err, ProveError::SubProofsMissing { committed } if committed == fold(&once)),
        "got {err}"
    );
    let err = prover
        .prove_evm_with_sub_proofs(aggregator_stdin(&twice), [&leaf])
        .expect_err("two claims, one sub-proof");
    assert!(
        matches!(
            err,
            ProveError::ClaimsMismatch {
                reason: ClaimMismatch::MissingSubProof {
                    claims: 2,
                    sub_proofs: 1,
                    index: 1,
                    ..
                }
            }
        ),
        "got {err}"
    );
    assert_refused(
        prover
            .prove_evm_with_sub_proofs(Stdin::new(), [&plain])
            .map(crate::EvmBundle::into_proof),
        0,
        SubProofRefusal::NotACombineRoot { phase: Phase::Wrap },
    );
    assert_eq!(prover.runs_proved(), 0, "a refused run was proved");

    let bundle = prover
        .prove_evm_with_sub_proofs(aggregator_stdin(&once), [&leaf])
        .expect("prove_evm_with_sub_proofs under the shipped whitelist");
    let circuit = assert_is_the_whitelists_wrap(&bundle, &prover, "evm_deferred");
    let mut committed = bundle.committed();
    assert_eq!(
        committed.read::<Vec<[u32; 8]>>().expect("the ids"),
        [once[0].0]
    );
    let Payload::Wrap { embed, .. } = &bundle.proof().payload else {
        panic!("prove_evm_with_sub_proofs returns a Phase::Wrap proof");
    };
    assert_eq!(chain_in(&embed.0.public_values), closed_on(&once));

    // One circuit for both runs, and a witness each.
    #[cfg(feature = "cuda")]
    assert_eq!((prover.pipeline_runs(), prover.runs_proved()), (1, 0));
    let deferred_dir = out.join("deferred");
    bundle.write_to(&deferred_dir).expect("write_to");
    write_inputs(
        &deferred_dir,
        bundle.program_id(),
        bundle.committed().as_bytes(),
    );
    assert_eq!(
        sha256_of_file(&deferred_dir.join(WRAP_CONSTRAINTS_FILE)),
        circuit
    );
    assert_eq!(
        sha256_of_file(&plain_dir.join(WRAP_CONSTRAINTS_FILE)),
        circuit,
        "the wrap circuit of a run with sub-proofs is not the one of a run without: a key set \
         made for one would not prove the other"
    );
    assert_ne!(
        sha256_of_file(&plain_dir.join(WRAP_WITNESS_FILE)),
        sha256_of_file(&deferred_dir.join(WRAP_WITNESS_FILE)),
        "two programs' wrap witnesses are the same file"
    );
    println!(
        "[deferred] a wrap proof over a deferred node is the whitelist's wrap, on its circuit"
    );
}

/// How many sub-proofs the large tree takes.
const MANY: usize = 64;

/// A tree with many deferred nodes: one root of fib claimed 64 times. In the CPU build, with the
/// global LogUp's nodes and the chunks' leaves around them, the tree has layers of odd size, whose
/// last node goes up unpaired (`RUST_LOG=info` prints each layer's size); a `cuda` build reduces
/// the 64 to one node on their own. The proof closes on the 64 claims, and the standalone verifier
/// accepts its compress proof.
#[test]
#[ignore = "whitelist mode, and 64 deferred nodes: a large machine's run"]
fn a_tree_of_sixty_four_deferred_nodes_proves_and_verifies_standalone() {
    pico_vm::machine::logger::setup_logger();
    let leaf = shipped_whitelist_builder()
        .build()
        .expect("fib prover")
        .prove(Stdin::from(&N))
        .expect("fib's root");
    let claims = vec![claim(&leaf); MANY];
    let mut prover = shipped_aggregator_builder()
        .build()
        .expect("aggregator prover");

    // One claim more or fewer than the nodes is still told apart at this size.
    assert_mismatch(
        prover.prove_to_with_sub_proofs(
            aggregator_stdin(&claims),
            Phase::Compress,
            std::iter::repeat_n(&leaf, MANY - 1),
        ),
        ClaimMismatch::MissingSubProof {
            claims: MANY,
            sub_proofs: MANY - 1,
            index: MANY - 1,
            program: leaf.program_id(),
        },
        "one sub-proof fewer than the claims",
    );

    let proof = prover
        .prove_to_with_sub_proofs(
            aggregator_stdin(&claims),
            Phase::Compress,
            std::iter::repeat_n(&leaf, MANY),
        )
        .expect("a guest that claims one root 64 times, given it 64 times");
    assert_eq!(chain_of(&proof), closed_on(&claims));
    verify_compress_standalone(&prover, &proof)
        .expect("the standalone verifier accepts a compress proof over 64 deferred nodes");
    #[cfg(feature = "cuda")]
    assert_eq!((prover.pipeline_runs(), prover.runs_proved()), (1, 0));
    println!(
        "[deferred] {MANY} deferred nodes: {} chunk proof(s), deferred digest {:?}",
        proof.chunk_count().expect("a proved run counts its chunks"),
        chain_of(&proof).guest
    );
}

/// The checks of the apex that read a root's public values, on a proof small enough to make here:
/// `verify_any_program` makes every one that `verify` makes but the program's, and returns the
/// program the proof carries; `verify` and `verify_compress` still hold a proof to their own.
mod apex {
    use std::sync::Arc;

    use pico_mle_core::{
        builder::LookupBuilder,
        lookup::SymbolicLookup,
        p3_air::{Air, AirBuilder, BaseAir, WindowAccess},
        p3_field::{Field, PrimeCharacteristicRing},
        p3_matrix::dense::RowMajorMatrix,
        poly::matrix::ColMajorMatrix,
        prover::{AirProvingContext, DeviceDataTransporter, Prover, ProvingContext},
        AirRef, BaseAirWithPublicValues, PartitionedBaseAir, StarkEngine,
    };
    use pico_verifier::hash::sponge_hash;
    use pico_vm::{
        emulator::recursion::public_values::{
            NUM_PV_ELMS_TO_HASH, RECURSION_PUBLIC_VALUES_COL_MAP,
        },
        mle::{
            machine::{
                apex::MleApexVerifier,
                convert::ProofWithVk,
                exe::RiscvVmVk,
                recursion::Engine,
                vk_map::{vk_identity, MleVkMap},
            },
            recursion_params_with_128_bits_security,
        },
        primitives::consts::RECURSION_NUM_PVS,
    };

    use crate::types::{Kb, Sc};

    const ROWS: usize = 1 << 5;

    /// One main column equal to its preprocessed one, and a recursion proof's public values, of
    /// which it constrains none.
    struct CarriesPublicValues;

    impl<F: Field> PartitionedBaseAir<F> for CarriesPublicValues {}
    impl<F: Field> BaseAir<F> for CarriesPublicValues {
        fn width(&self) -> usize {
            1
        }
        fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
            Some(RowMajorMatrix::new_col(column()))
        }
    }
    impl<F: Field> BaseAirWithPublicValues<F> for CarriesPublicValues {
        fn num_public_values(&self) -> usize {
            RECURSION_NUM_PVS
        }
    }
    impl<AB: AirBuilder + LookupBuilder<SymbolicLookup<AB::Expr>>> Air<AB> for CarriesPublicValues
    where
        AB::F: Field,
    {
        fn eval(&self, builder: &mut AB) {
            let preprocessed = builder.preprocessed().clone();
            let main = builder.main();
            builder.assert_eq(main.current_slice()[0], preprocessed.current_slice()[0]);
        }
    }

    fn column<F: PrimeCharacteristicRing>() -> Vec<F> {
        (0..ROWS).map(|i| F::from_usize(i * i + 1)).collect()
    }

    fn own_program() -> RiscvVmVk {
        RiscvVmVk {
            program_commit: Default::default(),
            pc_start: [Kb::ZERO; 3],
            image_commit: Default::default(),
            image_log_height: Kb::ZERO,
        }
    }

    #[test]
    fn verify_any_program_makes_every_check_but_the_programs() {
        let col = RECURSION_PUBLIC_VALUES_COL_MAP;
        let engine: Engine = StarkEngine::new(recursion_params_with_128_bits_security());
        let airs: Vec<AirRef<Sc>> = vec![Arc::new(CarriesPublicValues)];
        let (pk, vk) = engine.keygen_merged_preprocessed(&airs);
        let vk = Arc::new(vk);
        let map = MleVkMap::build(vec![vk_identity(&vk)]);
        let root = map.root();
        let apex = MleApexVerifier::new(
            // One preset for both, so that one proof goes through `verify_compress` as well.
            recursion_params_with_128_bits_security(),
            recursion_params_with_128_bits_security(),
            Arc::new(map),
            own_program(),
            root,
        );
        let device = engine.device();
        let d_pk = device.transport_pk_to_device(&pk);

        // A root of the apex's program with one thing changed by `alter`, its hash recomputed
        // before `forge` changes another.
        let own = own_program().digest();
        let prove = |alter: &dyn Fn(&mut [Kb]), forge: &dyn Fn(&mut [Kb])| -> ProofWithVk {
            let mut pvs = vec![Kb::ZERO; RECURSION_NUM_PVS];
            pvs[col.flag_complete] = Kb::ONE;
            for word in 0..8 {
                pvs[col.riscv_vk_digest[word]] = own[word];
                pvs[col.vk_root[word]] = root[word];
            }
            alter(&mut pvs);
            let digest = sponge_hash(&pvs[..NUM_PV_ELMS_TO_HASH]);
            for (at, word) in col.digest.into_iter().zip(digest) {
                pvs[at] = word;
            }
            forge(&mut pvs);
            let trace = ColMajorMatrix::from_row_major(&RowMajorMatrix::new_col(column()));
            let ctx = ProvingContext::new(vec![(0, AirProvingContext::simple(trace, pvs))]);
            let d_ctx = device.transport_proving_ctx_to_device(&ctx);
            let proof = engine.prover().prove(&d_pk, d_ctx).expect("proof");
            (proof, Arc::clone(&vk))
        };
        let nothing = |_: &mut [Kb]| {};

        let honest = prove(&nothing, &nothing);
        apex.verify(&honest).expect("its own program's root");
        apex.verify_compress(&honest)
            .expect("its own program's proof");
        assert_eq!(apex.verify_any_program(&honest).expect("any root"), own);

        // The same proof to an apex whose whitelist holds another key.
        let other_id = (vk_identity(&vk).1, vk_identity(&vk).0);
        let other_map = MleVkMap::build(vec![other_id]);
        let other_root = other_map.root();
        let stranger = MleApexVerifier::new(
            recursion_params_with_128_bits_security(),
            recursion_params_with_128_bits_security(),
            Arc::new(other_map),
            own_program(),
            other_root,
        );
        for err in [
            stranger.verify(&honest).expect_err("a key outside"),
            stranger
                .verify_compress(&honest)
                .expect_err("a key outside"),
            stranger
                .verify_any_program(&honest)
                .expect_err("a key outside"),
        ] {
            assert!(
                err.to_string().contains("not in the whitelist"),
                "got: {err}"
            );
        }

        // Another program: `verify` and `verify_compress` refuse it, and the caller of the third is
        // told which it is.
        let other = prove(&|pvs| pvs[col.riscv_vk_digest[7]] += Kb::ONE, &nothing);
        for err in [
            apex.verify(&other).expect_err("another program's root"),
            apex.verify_compress(&other)
                .expect_err("another program's proof"),
        ] {
            assert!(
                err.to_string().contains("riscv_vk_digest limb 7"),
                "got: {err}"
            );
        }
        let mut program = own;
        program[7] += Kb::ONE;
        assert_eq!(apex.verify_any_program(&other).expect("any root"), program);

        // Everything else, through all three.
        let mut altered_after = prove(&nothing, &nothing);
        altered_after.0.public_values.iter_mut().for_each(|pvs| {
            if pvs.len() == RECURSION_NUM_PVS {
                pvs[0] += Kb::ONE;
            }
        });
        for (proof, because) in [
            (altered_after, "failed STARK verify"),
            (
                prove(&|pvs| pvs[col.flag_complete] = Kb::ZERO, &nothing),
                "not complete",
            ),
            (
                prove(&|pvs| pvs[col.vk_root[7]] += Kb::ONE, &nothing),
                "vk_root limb 7",
            ),
            (
                prove(&nothing, &|pvs| pvs[col.digest[7]] += Kb::ONE),
                "PV digest limb 7",
            ),
        ] {
            for err in [
                apex.verify(&proof).expect_err(because),
                apex.verify_compress(&proof).expect_err(because),
                apex.verify_any_program(&proof).expect_err(because),
            ] {
                assert!(err.to_string().contains(because), "{because}: got {err}");
            }
        }
    }
}
