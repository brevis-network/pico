# Unreleased changes

Changes after [Pico 3.3](./3.3.md) are recorded here.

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
