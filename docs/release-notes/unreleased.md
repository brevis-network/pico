# Unreleased changes on `main`

What `main` carries past `v3.2.0`. The version stays `3.2.0` until the next release is tagged.

## Breaking

- **New keys and whitelist.** The RISC-V machine has a new `MemoryCopy` chip, which proves the
  MEMCPY (`0x00_00_01_36`) and MEMSET (`0x00_00_01_37`) ecalls in the chunk that runs them. The
  RISC-V verifying key changes, and the whitelist is rebuilt: its root is `MLE_VK_ROOT` in
  `vm/src/mle/shape_vk_bins/mle_vk_root.txt`. A proof made by 3.2.0 does not verify here, nor the
  other way round.

## Guest heap

- **Freed memory is used again.** `pico_sdk::heap::SimpleAlloc`, the allocator `entrypoint!`
  registers, used to hand out every block from a bump pointer and never take one back, so a guest
  ran out of heap once everything it had ever allocated passed `_heap_end`, however little it
  held at the time. It now keeps freed blocks on free lists by size and hands them out again, so
  only what a guest holds at once must fit, besides the hints it reads (next). See
  [Heap](../guest-runtime.md#heap). (#156)
- **Hints land in new memory.** `HINT_READ` refuses memory that was written before, which a
  block handed out again was. `syscall_hint_read` now lands the hint in new memory of its own and
  copies it to the destination, so that a `read_vec` of an older `pico-patch-libs`, which reads
  into a block of the global allocator, still works: a patched crate that pins the library from
  before this change reads its hints through one. The new `syscall_hint_read_new` lands a hint
  directly, in new memory from `sys_alloc_aligned`; `read_vec` and `read_input` now read so, and
  with them the patched curve crates this `pico-sdk` links (k256, p256, bls12_381, bn), which pin
  a `pico-patch-libs` that has it.
  `sys_alloc_aligned` makes its block as large as the allocator makes one for the same request,
  so that the allocator can take it back, and at least 8-aligned. Every hint so takes new memory,
  as before.
- `pico-patch-libs`'s `read_vec` now calls `syscall_hint_read_new`, which only this `pico-sdk`
  defines, so the two must move together: a guest that takes this `pico-patch-libs`, through a
  patched crate say, on an older `pico-sdk` fails to link.
- `read_vec` and `pico_sdk::io::read` now need `SimpleAlloc` as the global allocator, or std's,
  which frees nothing: their buffer comes from `sys_alloc_aligned`, and another allocator would be
  handed a block it did not make. The same holds for what reads its hints with `read_vec`: the
  patched curve crates `pico-sdk` links, and the `zkvm_*` accelerators built on them. A guest on
  std's allocator gets its blocks in `SimpleAlloc`'s sizes, up to a quarter larger between 1 KiB
  and 1 MiB.
- **The static library registers the same allocator** for its own Rust code: memory the
  accelerators free in a C guest is used again too.
- A guest rebuilt with this SDK has a new ELF, and so a new program key.
- Rebuilding the Reth guest with the reclaiming allocator preserved its committed bytes and
  reduced retired instructions by about 4% on the p99 blocks. Peak heap usage fell by 23–32%
  (from 48 MiB to 32 MiB on block 24600825). Deployments using the rebuilt ELF must regenerate
  their ethproofs VK bundle for its new program key.

## Added

- **Host hooks for `Fp2` inverses and square roots**: fds 14 (`FD_FP2_INV`) and 15
  (`FD_FP2_SQRT`), for `Fp[u] / (u^2 + 1)` over any prime that is 3 mod 4, which covers BN254 and
  BLS12-381. A guest asks them as it asks `FD_FP_INV` and `FD_FP_SQRT`, and checks the answer in
  proven code. A guest that writes to these fds needs a prover with them: an older prover logs a
  warning for an fd it does not know, and the guest fails when it reads the answer.
- **A host hook for the split of a secp256k1 scalar**: fd 16 (`FD_SECP256K1_GLV`). It answers a
  scalar below the group order with two halves of at most 128 bits, `k1 + k2 * lambda = k` modulo
  the order, for the endomorphism of the curve. The guest checks the answer in proven code. A
  guest that writes to this fd needs a prover with it, as for the `Fp2` hooks above; the
  double-scalar multiplication of `pico-patch-libs` writes to it on secp256k1 (Performance,
  below).
- **A host hook for a witness of BN254's final exponentiation**: fd 17 (`FD_BN254_FINAL_EXP`).
  It answers an element `f` of `Fq12` with `c` and `i` such that
  `f * w^i * c^(q^2) = c^(6x+2) * c^q * c^(q^3)`, for `w` a 27th root of unity, or with none;
  they exist exactly when the final exponentiation of `f` is 1 (Novakovic and Eagen, "On Proving
  Pairings", ePrint 2024/640). The guest checks the answer in proven code. A guest that writes to
  this fd needs a prover with it, as for the `Fp2` hooks above. The hook runs inside the write
  that asks it, for about 4 ms of host time on one core when there is a witness and 2 ms when
  there is none.
- **A host hook for a witness of BLS12-381's final exponentiation**: fd 18
  (`FD_BLS12_381_FINAL_EXP`). It answers an element `f` of `Fq12` with `c` such that
  `c^lambda * conj(f)` lies in `Fq6`, for `lambda = q - x`, or with none; there is one exactly
  when the final exponentiation of `f` is 1 (ePrint 2024/640 again, in the form gnark checks for
  BLS12-381, where `c^lambda = f * s` for an `s` in `Fq6`). The guest checks the answer in proven
  code. A guest that writes to this fd needs a prover with it, as for the `Fp2` hooks above. The
  hook runs inside the write that asks it, for about 2 ms of host time on one core, with a witness
  or without.
- **A host hook for the slopes of BN254's Miller-loop lines in affine coordinates**: fd 19
  (`FD_BN254_G2_SLOPES`). It answers a point `Q` of G2, with `pi(Q)` and `-pi^2(Q)`, with the
  slope of each of the 87 steps that precompute the lines for `Q` in affine coordinates: a
  doubling for each digit of the `bn` fork's `ATE_LOOP_COUNT_NAF`, an addition of `Q` or `-Q` for
  each digit that is not zero, then the addition of `pi(Q)` and the line through `-pi^2(Q)`. When
  a step divides by zero it answers with none, and the guest falls back to projective
  coordinates. The guest checks each slope with one multiplication in `Fq2`. A guest that writes
  to this fd needs a prover with it, as for the `Fp2` hooks above. The hook runs inside the write
  that asks it, for about 0.36 ms of host time on one core.
- **`execute_with_cost`** on `ProverBuilder` and `Prover`: `execute_chunked`'s `Execution` and
  `estimate_cost`'s `CostEstimate` from one chunked emulation, equal to what the two calls return.
  On the snapshot pipeline, the default, each record is counted as the run hands it on and then
  dropped, but records queue behind the counting, so the peak stays close to `estimate_cost`'s. On
  Ethereum block 24006677, on 62 CPU cores of one NUMA node, it takes 34.8 s and 20.5 GiB at peak;
  `execute_chunked` takes 9.4 s and `estimate_cost` 43.9 s and 23.9 GiB. (#184)

## Changed

- Guest toolchain `pico-4e34c34`: the `riscv64im-pico-zkvm-elf` target spec enables
  `unaligned-scalar-mem`, so the prebuilt `std` uses misaligned word accesses like the guest's own
  crates. Every guest's ELF and program vk change; rerun `cargo pico install`.
- `cargo pico build` warns when the installed `pico` toolchain is not the one `cargo pico install`
  installs, and builds `std` from source when `--rustflags` turn `unaligned-scalar-mem` off.
- The patched curve crates that `pico-sdk` links now use revisions from the forks' `pico`
  branches. `k256` and `p256` share one `elliptic-curves` revision. The benchmark and patch-test
  guests also use one `hashes` revision for `sha2` and `sha3`. The benchmark workspace keeps
  `kzg-rs` on a revision of `pico-v3.2.1-0.2.8` that uses the same `bls12_381` as the SDK.
  All four curve crates pin `pico-patch-libs` from dev. The revisions used by `k256` and `p256`
  support double-scalar multiplication. The revisions used by `bls12_381` and `substrate-bn`
  support fd 18 and fd 19, respectively. The library's `read_vec` calls `syscall_hint_read_new`,
  so guests that patch in these crates need this `pico-sdk`.
  `bls12_381` and `substrate-bn` ask the `Fp2` hooks above, so a guest that
  inverts or takes a square root in `Fp2` needs a prover that has them. BN254 pairings use fd 19 to
  get slopes for their affine lines and need a prover with that hook. `k256` asks the hook for the
  split of a scalar, so a guest that verifies or recovers a secp256k1 signature needs a prover
  that has it. Moving a dependency pin does not rebuild the guest ELFs under `perf/bench_data`.
  [Patched crates](../patched-crates.md) has what pins what and how a pin moves.
- Rebuilt `perf/bench_data/rv64/reth-elf` from RSP `d974546f` with `pico-4e34c34` and the current
  Pico SDK. RSP keeps its own dependency patches. All 13 witnesses for this ELF produce the same
  committed bytes as the previous ELF.

## Fixed

- With `pico-sdk`'s `libm` feature, `frexp`, `modf`, `sincos`, `remquo`, `lgamma_r` and their `f32`
  forms have their libc prototypes. They were exported as Rust functions that return a tuple, so
  nothing was written through the pointers a C caller passes: it got the returned value alone, and
  from `sincos`, which returns none, nothing. The standard library's `f64::ln_gamma` and
  `f32::ln_gamma`, which call `lgamma_r` and `lgammaf_r`, returned a sign of 0. A guest without the
  feature was not affected.

- **tcmalloc no longer leaks a thread cache for every short-lived thread** once other libraries,
  the CUDA ones for instance, have created 32 or more pthread keys. A binary outside this
  repository that turns on `tcmalloc` (through `pico-prover/tcmalloc`, say) must now link with
  `-Wl,--wrap=pthread_create` on Linux, from its own `build.rs`: see the `pico-prover` crate docs.
  (#178)
- The `+`, `-`, `+=` and `-=` of `pico_patch_libs::ecdsa::ProjectivePoint`, the point type `k256`
  and `p256` give a guest, take every pair of points, with a point or an affine point on the
  right. They called the curve's add precompile directly, which takes two points with different
  x: with the identity on either side they panicked, and a point beside itself or its opposite
  is not a pair that precompile takes. So `double` took no point, and `sum` no list but the empty
  one. They now run the complete addition that scalar multiplication on the type already ran.
  ECDSA recovery and verification never went through these operators. `k256` and `p256` pin a
  commit that has it. (#197)
- **Five `jumpdest_analysis` fixtures are no longer refused by the global LogUp bound.** The bound
  counts a chunk by the heights its whitelist shape gives the tables that send to the Global
  table, not by their rows. Previously, two core rows gave `MemoryLocal` 2^18 or 2^19 rows and
  `SyscallRiscv` 2^19, so a block of 1,352 chunks on the first row reached the bound. Nearly every
  chunk of these blocks needs one of the two rows for its other tables, and holds some 22,000
  `MemoryLocal` rows and a handful of syscalls. Two new ladder entries precede those rows, with
  `MemoryLocal` at 2^16 and `SyscallRiscv` at 2^10. All thirteen fixtures prove at 150M and 200M gas,
  the five at 17% to 22% of the bound and 23% to 29%. The whitelist gains ten shapes and its root changes. (#200)

## Performance

- `memcpy` and `memset` in `pico-sdk` run a call of 16 bytes or more as one MEMCPY or MEMSET ecall
  per 2048 bytes, proven at a row per destination dword instead of as RISC-V instructions; shorter
  calls stay in the aligned assembly. A CPU chunk proves its calls at 2^10, 2^16 to 2^20
  `MemoryCopy` rows, the smallest that holds them, and a chunk without a call keeps its shape.
- `MemoryCopy`'s trace is made on the device in the `cuda` build, and `MemoryUnaligned`'s host
  trace is made while the device chips run.

The instruction counts below are of the reth stateless guest on the public zkEVM benchmark
fixtures at 30M gas.

- The double-scalar multiplication of `pico-patch-libs`, which ECDSA recovery and verification on
  secp256k1 and secp256r1 run, keeps one accumulator and reads both scalars four bits at a time:
  at most 407 curve precompile calls for two 256-bit scalars, where it made about 767. `k256` and
  `p256` pin a commit that has it: `ecrecover` retires about 18% fewer instructions and makes
  about half the curve precompile calls, `p256verify` about 6% fewer instructions.
- That loop spends fewer instructions around its curve calls. The complete addition compares the
  x coordinates first, a limb at a time, and looks at y only when x agrees. The loop reads a
  scalar a base-16 digit at a time from its bytes, where it read 256 booleans. And secp256k1 and
  secp256r1 hold the first fifteen multiples of their generators as constants, 14 curve
  precompile calls fewer for a signature. In the `ecdsa-core` test guest these three save about
  10,800 of the about 30,700 instructions of a recovery on secp256k1. `k256` and `p256` pin a
  commit that has it.
- On secp256k1 that loop splits each scalar in two halves of 128 bits for the curve's
  endomorphism, with the split from the hook above: at most 265 curve precompile calls for a
  recovery or a verification, where the loop that takes the scalars whole makes at most 393.
  The split costs a recovery about 2,700 instructions and 20 calls of `UINT256_MUL`, a
  precompile ECDSA on secp256k1 did not call. `k256` pins a commit that has it, so a guest that
  verifies or recovers a secp256k1 signature needs a prover with the hook. The split is asked
  for inside an unconstrained block, so such a guest cannot verify a secp256k1 signature inside
  an unconstrained block of its own; it already could not recover one there.
- With the two entries above in `k256` and `p256`, `ecrecover` retires about 18% fewer
  instructions again and makes about 36% fewer curve precompile calls, about 257 for a recovery
  where it made about 400; `p256verify` retires about 9% fewer instructions. On RTX 5090s,
  `ecrecover` proves in 12.7 s on four cards where it took 15.1 s, and in 36.6 s on one where it
  took 42.5 s. `p256verify` proves in 53.6 s on one card where it took 58.2 s; on four, where its
  latency is its emulation, it takes about 24 s as before.
- `zkvm_bls12_g1_add` and `zkvm_bls12_g2_add` add two affine points with one curve precompile
  call, instead of projective arithmetic and a field inversion. `bls12_g1add` retires about 22%
  fewer instructions and `bls12_g2add` about 15% fewer. The inversion ran in software inside an
  unconstrained block, whose instructions are not counted but which the emulator executes:
  `bls12_g2add` spent about nine tenths of its execution time on it.
- `bls12_381` and `substrate-bn` take their `Fp2` inverses and square roots, and the scalar and
  base-field ones they still computed themselves, from the host's hooks instead of software inside
  an unconstrained block. `bls12_fp_to_g2` spent about a fifth of its execution time on an `Fp2`
  inversion for every point.
- `substrate-bn` adds, subtracts and negates in `Fq2` with one precompile call instead of two
  base-field calls. `ec_pairing_2_pair` retires about 15% fewer instructions.
- `substrate-bn` decides whether a point of the twist's curve is in G2 with one multiplication by
  the 63-bit parameter of the curve and the endomorphism the Miller loop uses, where it multiplied
  by the 254-bit order of the group: about 2,200 field precompile calls for a point instead of
  about 8,200. `zkvm_bn254_pairing` builds every G2 point through that check, and takes and
  refuses the same points as before. `ec_pairing_2_pair` retires about 30% fewer instructions
  again.
- **`ECMUL` multiplies in place with a 4-bit window.** The `substrate-bn` that `pico-sdk` pins
  multiplies a G1 point for `zkvm_bn254_g1_mul` on one accumulator that the curve precompiles
  update in place, with no checks between the steps, and reads a scalar longer than 32 bits in
  4-bit digits. It reduces the scalar by subtracting the group's order instead of through
  `BigUint`. On the input of the 30M `bn128_mul` fixture a call takes 5,628 cycles where it took
  51,986, and makes 321 curve precompile calls where it made 394. `AffineG1 * Fr` with a zero
  scalar gives the point at infinity, where it panicked. (#194)
- **A BN254 pairing check that holds skips the final exponentiation.** `zkvm_bn254_pairing` asks
  the `substrate-bn` that `pico-sdk` pins only whether the product of the pairings is 1. In the
  zkVM, `pairing_check` checks a witness from fd 17 (Added, above) in place of the final
  exponentiation, and computes the final exponentiation as before when the product is not 1.
  `ec_pairing_2_pair`, whose 264 checks all hold, retires 21.9% fewer instructions and proves 16%
  faster on four GPUs and 22% faster on one. (#169)
- **BN254 pairings precompute Miller-loop lines in affine coordinates.** The `substrate-bn` that
  `pico-sdk` pins checks each slope from fd 19 with one `Fq2` multiplication and falls back to
  projective coordinates when the hook returns an empty hint. Including the check, a doubling
  costs about 14 `Fq2` operations and an addition 12, compared with 31 and 23 in projective
  coordinates. In the 30M `ec_pairing_2_pair` fixture, guest cycles fell by 6.8% and proving time
  fell from 66.932 s to 59.248 s on one RTX 5090 and from 45.541 s to 43.754 s on four. (#171)
- **A BLS12-381 pairing check that holds skips the final exponentiation.** `zkvm_bls12_pairing`
  and `zkvm_kzg_point_eval` ask the `bls12_381` that `pico-sdk` pins only whether the product of
  the pairings is 1. In the zkVM, `final_exponentiation_is_identity` checks a witness from fd 18
  (Added, above) in place of the final exponentiation, and computes the final exponentiation as
  before when the product is not 1. The 30M `point_evaluation_uncachable` fixture, whose checks
  all hold, retires 26.9% fewer instructions and proves 32% faster on four GPUs and 34% faster on
  one; `bls12_pairing_num_pairs_6`, whose check does not hold, does not move. (#169)
- **Fewer field precompile calls for BLS12-381.** `pico-sdk` and `kzg-rs` pin a `bls12_381`
  whose field elements, inside the zkVM, hold their canonical value instead of their Montgomery
  form: a product is one `BLS12381_FP_MUL` or `BLS12381_FP2_MUL` where it was two or three, `Fp2`
  sums and differences are one `BLS12381_FP2_ADD` or `BLS12381_FP2_SUB` where they were two, and
  the curve precompiles take coordinates with no conversion. The pairing's formulas trade squares
  for products where that saves calls. `zkvm_kzg_point_eval` computes its two scalar products as
  variable-time multiscalar multiplications on the curve precompiles. Field precompile calls per
  run, before and after: a 6-pair pairing 128630 to 50647, a 128-pair G1 MSM 5778 to 2054, a
  128-pair G2 MSM 13329 to 3971, a point evaluation 97439 to 29895; its cycles fall by 35%.
  `kzg-rs` writes its trusted setup with canonical coordinates for the zkVM target, which this
  `bls12_381` needs. (#165)
- The BLS12-381 G2 add and double chips fill their rows in parallel. A row takes about a third of a
  millisecond to fill, and the GPU prover fills these traces on the host as well, so a chunk of a
  few thousand G2 doublings spent over a second on them. Field division in the G2 precompiles'
  emulation, and in the trace generation of every chip that divides, takes its inverse from an
  extended GCD instead of `modpow(p - 2)`: about 1 µs against 35–85 µs. The traces, and so the
  vks, are the same. On RTX 5090s, `bls12_g2msm` with 128 pairs proves in 61 s on one card where it
  took 160 s, and in 45 s on four where it took 77 s.
- The emulators compute the secp256k1 add and double precompiles from the affine formulas on
  field elements, with one variable-time inversion checked by a multiplication, instead of
  through libsecp256k1's curve check, constant-time addition and constant-time inversion. The
  results are the same, bit for bit; an input the fast formulas do not cover (a coordinate at or
  above the modulus, equal x, y = 0) takes the generic big-integer path as before. On Ethereum
  block 24600825, which makes 291,040 such calls, the snapshot thread's time falls to 0.942 of
  what it was (3.471 to 3.270 s). `pico-vm` no longer depends on the `secp256k1` crate. (#186)
- The AOT emulator computes the bn254 and bls12-381 `Fp` and `Fp2` add, sub and mul precompiles on
  the guest's limbs as they are, where it copied them into byte vectors and converted them into and
  out of Montgomery form for every call. The results are the same. On Ethereum block 24600825,
  which makes 689,922 such calls, the snapshot thread's time falls to 0.916 of what it was (3.226
  to 2.954 s). (#201)
- **`MAP_FP2_TO_G2` clears its cofactor on the G2 precompiles.** The `bls12_381` that `pico-sdk`
  pins clears the cofactor of a point `zkvm_bls12_map_fp2_to_g2` maps with 127 doublings and 15
  additions on the G2 add and double precompiles, instead of `Fp2` arithmetic on the field
  precompiles. `bls12_fp_to_g2` retires about 39% fewer instructions. Prove it with a prover that
  has #182, which fills the G2 chips' rows in parallel: an older one proves this guest slower than
  before. (#167)
- `zkvm_modexp` computes a modulus wider than 256 bits with its own code instead of revm's
  (`aurora-engine-modexp`): plain products in 64-bit limbs, each reduced by long division whose
  quotient digits come from a reciprocal of the modulus's top limb, and a sliding window over odd
  powers of the base for a long exponent. Odd and even moduli take the same path, and the results
  are the same. Instructions per call, measured alone: `mod_408_gas_base_heavy` 210k to 89k,
  `mod_1045_gas_base_heavy` 498k to 194k, `mod_1024_exp_2` 2.46M to 0.92M; with exponent 0x10001,
  a 128-byte modulus 216k to 150k and a 512-byte one 2.87M to 1.68M; `mod_odd_256b_exp_1024`
  47.3M to 33.2M. A modulus of 33 to 64 bytes with a long exponent costs about what it did. A
  modulus of at most 256 bits runs on `UINT256_MUL` as before. (#155)
- **Point evaluation against constant G2 points.** `zkvm_kzg_point_eval` checks
  `e(C - [y]G1 + [z]π, -G2) · e(π, [τ]G2) = 1`, the same statement as before with `[z]π` moved to
  the first pairing, so both G2 points are constants. `pico-sdk`'s build script prepares them for
  the Miller loop on the host, and their lines are statics, through `bls12_381`'s new
  `G2LineCoeffs` and `G2Prepared::from_line_coeffs`. A call no longer decompresses `[τ]G2`,
  multiplies on G2, or computes the two points' lines; `[z]π - [y]G1` is one G1 MSM. Inputs are
  refused as before. A call takes about 10% fewer cycles and cells; on the 30M point-evaluation
  fixtures, 14% fewer field precompile events, 13% fewer chunks, and proving takes 14–15% less time
  on one GPU and 9% less on four. `pico-sdk` builds `bls12_381` for the host too, for its build
  script, at the commit it already pins. (#166)
- **`tcmalloc` turns on `mmap-memory`.** tcmalloc's `calloc` writes every page of a large zeroed
  allocation, so under it every page of the emulator's memories was resident from the moment they
  were made, whether the guest touched it or not. `mmap-memory` maps them, and only the pages a
  guest touches are resident. A build that turns on `tcmalloc` and not `mmap-memory`, as Ere's
  Pico server does, now gets the mapping. With the reth stateless guest on four RTX 5090s, the
  host's peak falls by about 41 GiB on three precompile-heavy fixtures at 30M gas (BLS12-381
  pairing 64.5 to 23.3 GiB, BN254 pairing 72.5 to 31.3, KZG point evaluation 91.0 to 50.0), and
  proving takes 4–10% less time. (#157)
- **A block's Global tables are kept packed.** The host keeps every chunk's Global table from the
  chunk's proof until the block's group proofs, and on a block that cuts many chunks, with
  `mmap-memory` on, those tables are about half of the host's peak or more. Each table is now kept
  zstd-packed, a frame to a column, packed in the background, and a block's group proofs find
  their tables unpacked a few groups ahead. Both run on threads started once for the process, so
  a binary linked without `-Wl,--wrap=pthread_create` does not leak a thread cache a chunk. With
  the reth stateless guest at 30M gas, the host's peak falls on one RTX 5090 from 47.5 to
  20.1 GiB on KZG point evaluation, 29.7 to 17.0 on BN254 pairing and 20.0 to 14.2 on BLS12-381
  pairing, and on four from 50.0 to 26.8, 31.1 to 30.0 and 24.3 to 21.2. Proving takes about as
  long, 5% less to 2% more. (#157)
- **Narrower Weierstrass and Fp2 multiplication chips.** The Weierstrass add and double chips and
  the Fp2 multiplication chips no longer give every intermediate value its own field operation:
  each constrains a few equations, `lhs = carry * p` with `lhs` a polynomial in byte limbs whose
  products and sums are folded in (`FieldOpCols::eval_equation`). Add keeps the slope, the
  inverse of `q.x - p.x`, `x3` and `y3`; double those and `p.x^2`; Fp2 multiplication `c0` and `c1`.
  An equation's carry has its top limb a u16, as one with a product on each side reaches about
  twice the modulus, and its witness lies within `2^15`. Columns, before and after: add 1607 to 851
  on the 256-bit curves and 2407 to 1267 on BLS12-381, double 1741 to 859 and 2613 to 1283, Fp2
  multiplication 1103 to 599 on BN254 and 1647 to 887 on BLS12-381. The AIRs change, so the
  convert VKs of the shapes they are in move and the whitelist is rebuilt; the GPU prover's trace
  generation moves with them (`pico-gpu`). (#170)
