# Handover: #169 (the BN254 half) and #171

Written on 2026-12-07 for whoever takes these two issues over. This directory is not meant to be
merged: it is the last commit of the branch and nothing else is in that commit, so dropping the
commit removes it.

- #169, "Verify the pairing's final exponentiation from a hint": a prototype of the BN254 half
  exists on two branches. Its test guest runs in the emulator and proves. It is not reviewed to
  the end and not measured on a fixture. Sections 1 to 8.
- #171, "Cheaper BN254 Miller loop": not started. Section 9 has the analysis done so far and how
  it meets #169.

## 1. Where the work is

| repository | branch | commits |
| --- | --- | --- |
| `brevis-network/pico` | `wip/169-bn254-pairing-check` | on `dev` at `928fe20`: `c6c2f2d` the host hook and its fd; `6f144a7` the SDK, the test guest and the pins of `substrate-bn`; then this directory |
| `brevis-network/bn` | `wip/169-pairing-check-witness` | on `pico-v3.2.1` at `23dba0b`: `ff1435c`, `pairing_check` and the check of the witness |

The two branches pin each other, as merged code would after the three steps of section 7:

- `bn` at `ff1435c` pins `pico-patch-libs` at `c6c2f2d`, the first commit of the pico branch,
  because it needs the name of the new fd.
- pico at `6f144a7` pins `substrate-bn` at `ff1435c`, in `sdk/sdk/Cargo.toml`, in
  `perf/bench_apps/Cargo.toml` and in the `substate-bn` test guest, with the three lockfiles.

So neither branch can be deleted while the other pins it, and a rebase of the pico branch changes
the hash of its first commit: move the pin in `bn` to the new hash, then the three pins and
lockfiles in pico to the new `bn` commit. Both `dev` and the fork's `pico-v3.2.1` move often.

`handover/bn254_final_exp_witness.py` checks the integer facts of section 2 and runs the witness
computation and the check on random elements in plain integers, apart from any curve library. It
takes under a minute.

## 2. The check

The pairing check computes `f`, the product of the Miller loops of the pairs, and asks whether
`f^h = 1` for `h = (q^12 - 1) / r`. Raising to `h`, or to a multiple of it that is prime to `r`,
is the final exponentiation: about half of the field precompile calls of a two-pair check.
Following Novakovic and Eagen, "On Proving Pairings" (ePrint 2024/640), the question can be
settled from a witness:

    f^h = 1   exactly when there are   c != 0   and   i in {0, 1, 2}   with   f * w^i = c^lambda

where `lambda = 6x + 2 + q - q^2 + q^3`, the multiple of `r` the Miller loop already walks, and
`w` is a fixed 27th root of unity. The guest checks `c != 0`, `i <= 2` and the equation in a form
that needs no inversion: `f * w^i * c^(q^2) = c^(6x+2) * c^q * c^(q^3)`.

- The equation gives `f^h = 1`: `lambda` is a multiple of `r`, so `(c^lambda)^h = 1`, and 27
  divides `h`, so `w^h = 1`. Only those two integer facts and `c != 0` are used.
- When `f^h = 1` a witness exists: the elements with `f^h = 1` are a cyclic group of order
  `h = 27 * l` with 3 not dividing `l`, `lambda = 3 * r * m'` with `r * m'` prime to `h`, so the
  question is whether `f * w^i` is a cube in that group, which holds for exactly one `i`.
- This is the paper's Theorem 3 with the remark after its proof, that a scaling factor in a proper
  subfield needs no check of its order, narrowed further: the scaling factor is one of the three
  constants `1`, `w`, `w^2`, so the guest checks nothing about it. `w` is a single `Fq2`
  coefficient in the tower, so multiplying by it is cheap. Section 4.3.1 of the paper has the
  integers.

The rule for the hint is the one of the other hooks: the witness is the prover's to choose, one
that fails its check panics, and one that holds settles the question. When the product is not 1
there is no witness: the host says so and the guest computes the final exponentiation as before.
So only checks that hold get faster, and the result on every input is what it was.

One thing to tighten in the texts (item 5 of the review list in section 6): the fork's
`final_exponentiation` returns `f^(k * h)` with `k = 2x(6x^2 + 3x + 1)`, a power of `f^h`. `k` is
prime to `r`, so "is it 1" has the same answer and nothing above changes. The hook's module doc,
the doc of `has_residue_witness`, the doc of `h()` in the fork's tests, the header of the helper
script and the commit messages speak of raising to `h`.

## 3. What the prototype changes

1. **Host**, `vm/src/emulator/riscv/hook/bn254_final_exp.rs`: hook fd 17, `FD_BN254_FINAL_EXP`,
   registered in `default_hook_map()`, which the interpreter, the AOT runtime and pure execution
   share. The request is `f` as twelve coefficients in `Fq`, big-endian in 32 bytes each. The
   answer is one status byte, `0` for "no witness", or `1`, then `i`, then `c` in the same
   layout. A request that is not twelve coefficients below the modulus panics, as the other
   hooks do. The `Fq12` arithmetic is `ark-bn254`, which `pico-aot-runtime` already depends on.
   The hook projects `f` to the part of order 27 and looks `i` up there, inverts `lambda` in the
   part of order `l`, and then checks the guest's equation itself, which is what tells an element
   with a witness from one without.
2. **`pico-patch-libs`**: the fd, in `sdk/patch-libs/src/io.rs`.
3. **`bn` fork**: `pairing_check(pairs) -> bool`, which answers whether the product is 1 without
   the value, and `Fq12::final_exponentiation_is_one`, which asks the host inside an
   unconstrained block, parses the answer, checks the witness, and falls back to the final
   exponentiation when the host has none. `pairing_batch` is unchanged: it returns the value,
   and a witness can only show that the value is 1. Outside the zkVM `pairing_check` computes
   the final exponentiation.
4. **`pico-sdk`**: `zkvm_bn254_pairing` calls `pairing_check` where it compared `pairing_batch`
   with 1.
5. **Test guest** `vm/examples/patch-testing/patches/substate-bn`: six products through
   `pairing_check`, one committed byte each: two pairings that cancel, two products that are not
   1, a product that is 1 around a pair with the point at infinity, and two empty products.

## 4. What was run on the two code commits of pico and on the fork's commit

- `cargo test --release -p pico-vm --lib emulator::riscv::hook::`: 5 tests, 2 of them for this
  hook (known answers and refused requests; for `r`-th powers and for the elements they are
  powers of, that the answer satisfies the guest's equation in plain integers, or is "none").
- `bn`: `cargo test --release --features rand/std,rand/std_rng`, 112 tests, 9 of them new, and
  `cargo +pico check --target riscv64im-pico-zkvm-elf --lib`.
- `cargo test --release -p pico-sdk --lib` (35 tests; on the host the SDK takes the path with
  the final exponentiation) and `cargo test --release -p pico-patch-libs --lib --tests`.
- `cargo clippy --release -p pico-vm --lib --tests -- -D warnings`, `cargo fmt --all -- --check`
  in the five workspaces CI checks, `cargo metadata --locked` in the three with lockfiles.
- The `substate-bn` test guest in the emulator: it runs to the end and commits the 308 bytes its
  prover expects, the six new ones being `01 00 00 01 01 01`.

- From the two branches as pushed, with the pins fetched from GitHub: the `substate-bn` test
  guest, built with `cargo pico build`, proved, 11 chunk proofs and 10,500,823 instructions, with
  78,756 `BN254_FP2_MUL` calls; and the Reth stateless guest builds as a guest outside the
  repository does, linking `substrate-bn` at `ff1435c` and its `pico-patch-libs` at `c6c2f2d`.

Not run: any fixture, and CI (it runs on pull requests only, and no pull request is open for
either branch).

## 5. Numbers so far

One pairing check of two pairs whose product is 1, in the emulator, net of building the points:

| | Instructions | Precompile calls |
| --- | --- | --- |
| `pairing_batch(..) == 1` | 1,079,575 | 35,010 |
| `pairing_check(..)`, the host gives a witness | 783,660 (-27.4%) | 25,263 (-27.8%) |

- Before the change the two-pair check splits roughly in two: the Miller loops with the
  precomputation of the two G2 points, about 17,800 calls and 580,000 instructions, and the
  final exponentiation, about 17,200 calls and 500,000 instructions. Checking the witness costs
  about 7,500 calls.
- A check that does not hold costs what it cost, plus the request.
- The host computes the witness in about 12 ms a check, and answers "none" in about 5 ms, on a
  laptop, with nothing optimised: two exponentiations of about 2,790 bits. That time is added to
  the emulation, which the guest's saved instructions shorten by about as much. So expect the
  gain where the cards bound the latency (one GPU) and little where the emulation does (four),
  until the host side is made faster. Splitting the exponent in base `q` and sharing the
  squarings through the Frobenius map should make the host a few times faster.
- The fixture is `ec_pairing_2_pair` (264 checks a block, all of which hold). It is the fixture
  of #168 and #171 too: their gains do not add up.

## 6. Open items

Decisions that were not taken, with what the prototype assumes:

1. The first version leaves the Miller loop alone, and folding the witness's power into the loop
   (section 9) goes with #171. The prototype is that first version.
2. The host's `Fq12` arithmetic is `ark-bn254`.
3. The hook is fd 17.
4. The BLS12-381 half of #169 is not part of this: no design and no code. The public BLS pairing
   fixtures ask about products that are not 1, where no witness exists; the KZG point evaluation
   holds and would gain. The same construction applies with `lambda = q - x`; the fork's
   `MillerLoopResult` has `pub(crate)` fields, so the check has to live in the fork.

A partial review of the prototype found nothing that must change. It derived the check
itself, checked the integer facts, and ran the fork's zkVM path natively against the real hook
with the answer altered: for a product that is 1, each of twenty altered witnesses panicked, and
for products that are not 1, none of fifty-two altered answers made the check return true.

1. Nothing in the repositories feeds the fork's zkVM path an answer that fails its check.
2. The guest test cannot tell the witness path from the fallback: the committed bytes are the
   same. Assert an upper bound on `BN254_FP2_MUL` calls for the check that holds.
3. The fork's tests do not tie its constants and its layout to the hook's: another primitive 27th
   root, or the coefficient order changed on both sides, passes all nine.
4. No negative test shows that all twelve coefficients are compared.
5. The texts speak of raising to `h` where the fork raises to `k * h` (end of section 2).

Not done at all: release notes, pull-request texts, the fixture before and after on one and four
GPUs, and the rest of #169's test list (random pairings that hold and that fail against the
current code beyond the eight inputs of the fork's test).

## 7. Landing it

Three pull requests, each pinning the merge of the one before, as `docs/patched-crates.md`
describes ("A patched crate needs something new from here"):

1. pico: the hook and the fd (`c6c2f2d`).
2. `bn`: move the `pico-patch-libs` pin to the merge of step 1, and `pairing_check`.
3. pico: move the three pins of `substrate-bn` and the lockfiles, the SDK, the test guest, the
   release notes.

- A guest built with step 3 writes to fd 17, so it needs a prover that has step 1: an older
  prover logs a warning for the fd and the guest fails when it reads the answer. That goes in
  the release notes.
- After step 2 a guest outside the repository links one more pinned copy of `pico-patch-libs`
  until the other patched crates move to the same commit.
- CI does not build the patch-testing guests: build and prove `substate-bn` by hand
  (`cargo pico build` in `app`, `cargo run --release` in `prover`).
- Pull requests go to `dev`, which is not the default branch: `Closes #169` in a description
  does not close the issue. Close it by hand with a line that names the pull requests.
- To refresh lockfiles against a commit that is not on GitHub yet, let cargo fetch through the
  git CLI (`CARGO_NET_GIT_FETCH_WITH_CLI=true`) with a `url.<local clone>.insteadOf` rule for
  the repository; the lockfile then names the GitHub URL and the commit.

## 8. Measuring

The protocol is the one of #153 and #162 (one fixture in a run, a rebuilt Reth guest and prover
for each side, one and four GPUs, 128 GiB, `PICO_HOST_MEM=low`, `RAYON_NUM_THREADS=1`), with the
prove-time AOT of #181. Things that mattered in the measurements of #163:

- The first proof of a new prover carries its start-up: at four GPUs prove the block twice and
  read the second proof.
- Build the Reth guest for the final measurement as a guest outside the repository is built:
  `pico-sdk` from the tree, the patched crates at their pins with the `pico-patch-libs` each
  pins. Before the pins move, the same code can be measured by patching every copy of the
  library and the fork to the trees.
- At four GPUs the latency of a precompile-heavy fixture is its emulation, and rounds differ by
  a second or more: run several rounds, alternate the two sides, and write the pass rule down
  before the numbers.

## 9. #171

Not started. The issue offers two ways to make the Miller loop cheaper: affine coordinates with
one `Fq2` division a step, the inverse taken from a hint; or line coefficients taken from a hint
and checked. Only the first was looked at.

- Today the fork precomputes 87 line coefficients for a G2 point (the issue says 88). By a count
  from the source, a doubling step is 31 field calls and an addition step 23, since #168 moved
  the `Fq2` additions to the `Fq2` precompile; before #168 they were 47 and 32, about 3,756
  calls for a point.
- The issue names `FD_FP_INV` for the inverse. That hook inverts in the base field. The `Fq2`
  inverse hook that #164 added, `FD_FP2_INV` (fd 14), is the one to use: one request for an
  inverse, checked with one `Fq2` multiplication, 87 of them for a G2 point.
- An affine step divides, which the projective step never does: the step has to say what it does
  with a zero denominator before it asks the host for an inverse.
- Two host tests of the fork pin the projective coefficients and have to be rewritten.
- With #169: the equation of section 2 raises `c` to `6x + 2`, 64 squarings and 36
  multiplications in `Fq12`, and the Miller loop walks the same `6x + 2`. Folding the power into
  the loop shares those squarings, which section 4.3.3 of the paper counts as 27 multiplications
  left for the check: about 15,000 calls saved a check against the 9,700 of the first version.
  It rewrites the loop, which is why it was left for #171. A signed expansion of `6x + 2` (65
  squarings, 21 multiplications) needs `1 / c` from the host too, and a check of it.
- Acceptance is `ec_pairing_2_pair`, shared with #168 and #169.
