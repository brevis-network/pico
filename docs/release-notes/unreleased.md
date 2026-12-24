# Unreleased changes

Changes after [Pico 3.3](./3.3.md) are recorded here.

## Added

- **The SDK proves a program together with the sub-proofs it claims.** A guest claims another
  program's output with `verify_pico_proof`, and deferred nodes in the recursion tree verify the
  proofs behind the claims ([Deferred proving](../deferred.md)). `pico-prover` had no way to hand
  a run those proofs. `Prover::prove_to_with_sub_proofs(stdin, phase, sub_proofs)` and
  `Prover::prove_evm_with_sub_proofs(stdin, sub_proofs)` take them, one complete root
  (`Prover::prove`) per claim in the order of the guest's calls, and return what `prove_to` and
  `prove_evm` return: a proof under the same keys, for the same verifiers. No verifying key, no
  whitelist entry and no whitelist root changes, and a run without sub-proofs proves as before.
  - `Prover::verify_sub_proof` verifies a root of another program read from a file
    (`Proof::write`) against the pinned whitelist, for a caller that keeps such roots between
    runs; `Prover::verify_sub_proof_v3` takes the envelope and bytes of `Proof::export_v3`.
  - A sub-proof that no deferred node could verify is refused before the guest is emulated
    (`ProveError::SubProofRefused`: not a combine root, another mode or whitelist root, not
    complete, or itself claiming sub-proofs). A guest whose claims are not the sub-proofs given
    is refused after emulation and before anything is proved, with what differs by name
    (`ProveError::ClaimsMismatch`: a sub-proof missing, one too many, another order, a claim of
    another program or of another output; for a guest whose claims cannot be read off its run,
    the two digests alone), as is a guest given sub-proofs that never committed
    its deferred digest (`ProveError::DeferredDigestNotCommitted`), and a run under a whitelist
    artifact without the deferred node's leaf (`ProveError::DeferredKeyNotWhitelisted`).
  - Two things stay with the guest's author. A guest has to end through `pico-sdk`'s halt for
    its claims to bind, and so does a program it claims. And what binds a claim is what the
    guest commits: it fixes the claimed program's id in its own code, or commits the id for
    whoever verifies the outer proof to hold against the one they expect.
  - In a `cuda` build a run with sub-proofs proves its RISC-V chunks and compress proof on card
    0 and its recursion proofs, the deferred nodes among them, on the CPU. The GPU pipeline
    still neither builds nor accepts deferred nodes.

## Changed

- **A guest that claims sub-proofs is refused before proving when it is given none.**
  `Prover::prove_to`, to `Phase::Combine` or past it, and `Prover::prove_evm` used to prove every
  chunk of such a run and then fail at its root. They now return `ProveError::SubProofsMissing`
  once the guest is emulated. A `cuda` build's GPU pipeline emulates while it proves, and such a
  run used to fail there at its root, after which the process proved nothing on the GPU until
  it was restarted (`ProveError::GpuPoisoned`). A guest whose program holds `pico-sdk`'s
  `verify_pico_proof` call is now emulated once before the pipeline starts and refused with the
  same error. The call is recognised by the instruction that loads its syscall number, so that
  is one more emulation for a run of any guest whose program has that instruction, and none for
  a program without it. A guest that makes the ecall with code of its own still fails in the
  pipeline.

## gnark

- **PLONK as a second proof system for the wrap circuit.** `pico-gnark -system plonk` runs
  `setup`, `prove`, `setupAndProve` and `verify` with gnark's PLONK over KZG on the same circuit
  and wrap files as Groth16, which stays the default and is unchanged. A PLONK key is computed
  from the circuit and the SRS of the AZTEC Ignition ceremony (`-cmd srsIgnition` downloads and
  checks it against values pinned in the source), so a verifying key can be recomputed instead
  of trusted, and every proof is made with gnark's statistical zero-knowledge option. PLONK
  proofs are verified with `-cmd verify`: there is no Solidity verifier for them. The circuit
  has 32,300,279 PLONK constraints, 96.3% of the 2^25 domain; `prove` takes 2.5 minutes and 55
  to 66 GiB, and `setupAndProve`, one process for the keys and the proof, has peaked at 69 GiB.
  See [`gnark/README.md`](../../gnark/README.md#plonk).
- `pico-gnark` refuses a PLONK flag (`-srs`, `-srs-log2`, `-allow-test-srs`) on a command that
  would ignore it, and Groth16's `prove` refuses keys whose manifest names another proof system.
