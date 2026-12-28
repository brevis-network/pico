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
    another program or of another output; for a guest whose claims cannot be read off its run, or
    whose run is longer than 2^26 cycles on the GPU pipeline, the two digests alone), as is a
    guest given sub-proofs that never committed its deferred digest
    (`ProveError::DeferredDigestNotCommitted`), and a run under a whitelist artifact without the
    deferred node's leaf (`ProveError::DeferredKeyNotWhitelisted`).
  - Two things stay with the guest's author. A guest has to end through `pico-sdk`'s halt for
    its claims to bind, and so does a program it claims. And what binds a claim is what the
    guest commits: it fixes the claimed program's id in its own code, or commits the id for
    whoever verifies the outer proof to hold against the one they expect.
  - In a `cuda` build's whitelist mode such a run proves on the GPU pipeline, on every visible card;
    so do its deferred nodes, on every card, or on as many as there are nodes if those are fewer.
    Its guest is emulated once before that, to hold its claims against the sub-proofs.

## Changed

- **A `cuda` build proves every whitelist-mode run to `Phase::Combine` or past it on the GPU
  pipeline.** Runs to `Phase::Embed` and `Phase::Wrap`, `Prover::prove_evm` among them, used to
  prove their recursion on the CPU. What a caller can see of it:
  - They prove on every visible card, and `ProverBuilder::concurrency` has no effect on them.
  - They need the memory of every visible card, where they needed the first card's. With a card that
    another process holds, the run fails, as a rule while the cards are set up: with a
    `ProveError::Gpu` that does not name the card, and the process has to be restarted to prove on
    the GPU again. A card held in part can fail it later, then with `ProveError::GpuOutOfMemory`. On
    a machine whose cards are shared, set `CUDA_VISIBLE_DEVICES` to the free ones before the process
    starts.
  - The pipeline's pinned history slots stay held while the embed proof is made on the host:
    21 GiB at 32 slots. `ProverBuilder::gpu_event_pool_size` sets the slots; by default their
    number follows the host's memory.
  - `prove_evm` refuses a guest that never commits (`ProveError::EvmNoCommittedDigest`) once its
    compress proof is made, and no longer before proving, unless the guest is given sub-proofs or
    can claim them, when it is emulated first.
  - With `MLE_TWO_MACHINE` set, a run with sub-proofs is refused: such a run proves on one machine.
  - In a process whose GPU pipeline has failed they return `ProveError::GpuPoisoned`, where they
    used to prove.
  - Proofs from the pipeline report `Proof::chunk_count` and `Proof::misaligned_accesses`, which
    were `None`.
  - An input element that would not serialize is reported (`ProveError::InvalidInput`) before the
    pipeline starts, on every run it proves; `Prover::prove` used to prove the guest without it.
- **A guest that claims sub-proofs is refused before proving when it is given none.**
  `Prover::prove_to`, to `Phase::Combine` or past it, and `Prover::prove_evm` used to prove every
  chunk of such a run and then fail at its root. They now return `ProveError::SubProofsMissing`
  once the guest is emulated. A `cuda` build's GPU pipeline emulates while it proves, so there a
  guest whose program holds `pico-sdk`'s `verify_pico_proof` call is emulated once before the
  pipeline starts. The call is recognised by the instruction that loads its syscall number, so
  that is one more emulation for a run of any guest whose program has that instruction, and none
  for a program without it.
- **A guest whose commits cannot be proved no longer stops a `cuda` build's process from
  proving.** Three kinds of guest left the process refusing every later run
  (`ProveError::GpuPoisoned`): one that commits a deferred digest with ecalls of its own and is
  given no sub-proof, one that commits only some of a digest's eight words, and one that commits a
  digest of zeros after another, past the run's first 16 chunks or in its last. The run now ends at
  the chunk that shows it, as `ProveError::SubProofsMissing` for the first and
  `ProveError::UnprovableCommits` for the others. A guest whose run cannot be proved for another
  reason still has that effect. `pico-sdk` writes none of these.
  - Two kinds of guest that proved are refused with them. One commits deferred digests other than
    zero in several chunks that add up to the expected digest, given sub-proofs or not. The other
    holds `pico-sdk`'s `verify_pico_proof` call, claims nothing, and commits an output digest of
    zeros after another within the run's first 16 chunks; without the call it still proves.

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
