# Unreleased changes on `main`

What `main` carries past `v3.2.0`. The version stays `3.2.0` until the next release is tagged.

## Added

- **Host hooks for `Fp2` inverses and square roots**: fds 14 (`FD_FP2_INV`) and 15
  (`FD_FP2_SQRT`), for `Fp[u] / (u^2 + 1)` over any prime that is 3 mod 4, which covers BN254 and
  BLS12-381. A guest asks them as it asks `FD_FP_INV` and `FD_FP_SQRT`, and checks the answer in
  proven code. A guest that writes to these fds needs a prover with them: an older prover logs a
  warning for an fd it does not know, and the guest fails when it reads the answer.

## Performance

- The double-scalar multiplication of `pico-patch-libs`, which ECDSA recovery and verification on
  secp256k1 and secp256r1 run, keeps one accumulator and reads both scalars four bits at a time:
  at most 408 curve precompile calls for two 256-bit scalars, where it made about 767. It reaches
  a guest once the patched curve crates pin a commit that has it.
