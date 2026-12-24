/// Claims that the program `vk_digest` committed bytes whose SHA-256 is `pv_digest`: folds the pair
/// into the run's deferred digest, which the entrypoint's halt commits.
///
/// **Nothing is checked when this runs**, and a false claim does not panic. The proof of the run
/// checks it: its recursion tree must hold, for each call and in the order of the calls, a
/// deferred node that verifies a complete proof of that program with that output, or the run has
/// no complete root (`docs/deferred.md`). The host hands those proofs over with
/// `pico_prover::Prover::prove_to_with_sub_proofs`. An execution, or a proof that stops before
/// the combine root, says nothing about a claim, and neither does the proof of a guest that halts
/// without the entrypoint and never commits the digest.
///
/// `vk_digest` is the claimed program's id in the mode the proofs are made in
/// (`pico_prover::ProgramId::as_words`), each word below the KoalaBear modulus. What binds a claim
/// is what the guest commits: a verifier of the run's proof knows which claims were made only from
/// the guest's code and from the bytes it committed. So fix the id in the guest's own code, or
/// commit it (`io::commit`) and have whoever verifies the proof hold the committed id against the
/// one they expect. A guest that reads the id from its input and does neither attests to a proof
/// of whichever program the prover chose.
///
/// The claimed program may not make claims itself, and must end through the entrypoint's halt as
/// well: a claimed program that makes claims and never commits them is not told apart from one
/// that makes none.
pub fn verify_pico_proof(vk_digest: &[u32; 8], pv_digest: &[u8; 32]) {
    pico_patch_libs::verify::verify_pico_proof(vk_digest, pv_digest);
}
