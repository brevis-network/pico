# Deferred proving on the MLE stack

A guest can claim that some other proof exists — "program `vk` produced output `pv`" — and go on
using that fact. `verify_pico_proof(vk_digest, pv_digest)` is how it says so. Nothing is checked
when it says it: the syscall is a no-op in the emulator (`emulator/riscv/syscalls/verify.rs`), and
the guest merely folds the claim into a running digest, which it commits to its public values just
before halting. Making the claim mean something is the recursion layer's job, and that is what this
document describes.

## The chain

The tree carries a hash chain in two recursion public values, `start_reconstruct_deferred_digest`
and `end_reconstruct_deferred_digest`. Laid out across a tree it looks like this:

```
  0
   ├─ deferred node 1 :  start = 0    , end = D₁ = H(0    ‖ sub₁.riscv_vk_digest ‖ sub₁.cvd)
   ├─ deferred node 2 :  start = D₁   , end = D₂
   │  …
   ├─ deferred node k :  start = D_{k-1}, end = D_k
   ├─ convert leaf 1  :  start = end = W       ← every leaf carries the same W
   │  …
   └─ convert leaf m  :  start = end = W
  root : start_reconstruct == 0  ∧  end_reconstruct == deferred_proofs_digest
```

Three things make it close:

- **Deferred nodes advance it.** Each verifies one COMPLETE recursion root of a *sub-program* and
  hashes that proof's identity and output into the chain — the same preimage and sponge as the
  guest's `hash_deferred_proof`, which is what makes the two comparable at all
  (`ConvertVerifierCircuit::build_deferred_program`). A node also requires its child's own
  `deferred_proofs_digest` to be zero: a sub-proof that itself deferred would ride its unverified
  claims into this chain, and nothing below would check them.
- **Leaves are transparent.** A convert leaf witnesses one value and writes it to *both* ends, so
  it neither creates nor consumes a step. Cross-child continuity forces every leaf in one tree to
  the same value.
- **The root closes both ends.** `start_reconstruct == 0` and
  `end_reconstruct == deferred_proofs_digest` (`Builder::assert_root_complete`). Together with the
  chain that means: the digest the guest committed equals the chain the nodes actually built.

A program that defers nothing needs no node: its digest is zero, the leaves carry zero, and the two
ends agree. A program that commits a digest with no node to back it cannot close — which is the
fail-closed property the old per-chunk `deferred_proofs_digest == 0` assert used to provide
directly.

## Where a deferred node may sit, and why

Only at the head. A node publishes `start_chunk == next_chunk == 1`, while every convert leaf sets
`next_chunk = chunk + 1`. Nothing local bounds a leaf's `chunk` from below — the in-circuit range
check only decomposes it into bits — but the root pins `start_chunk == 1` and cross-child
continuity (`next_chunk` of one child against `start_chunk` of the next) numbers the leaves up from
there, so in a tree that can close no leaf leaves the cursor at 1 for a node to follow. A node is
therefore admitted before the chunk-1 leaf or beside another node, and nowhere else.
`CombineMachine::prove_tree` checks the same thing host-side, only so the failure is a sentence
rather than a root proof that does not verify.

The node is otherwise transparent to everything the tree chains: no execution chunk, memory cursors
closed, `exit_code` zero, the global LogUp passing through, `flag_complete` zero so it can never pose as a
root. Three of its fields are free witnesses — the main program's `riscv_vk_digest`, its entry pc
and the value of the global LogUp's chain it passes from its left neighbour to its right — and
continuity pins all three against its neighbours.

One consequence worth knowing before touching the continuity links: with a node leading the tree,
the root's `start_chunk == 1` and `previous_*_addr == 0` read that node's baked constants rather
than a leaf's trace-bound values. Those asserts become tautologies and the real binding moves onto
continuity. The property survives; continuity is then the only thing holding it.

## Two facts that are easy to get wrong

**The carrier is not one vector.** Two airs declare `RISCV_NUM_PVS` public values — `CpuChip` and
`EcallChip` — and each gets its own vector in the proof, which the verifier observes separately and
never equates. They pin disjoint fields: Cpu takes `execution_chunk` and the pc ends, Ecall takes
`exit_code` and both commit digests. The convert layer ties the (otherwise unconstrained) Global
carrier to *every* present air of that count, and requires Cpu and Ecall to be present together;
tying only the first would leave everything Ecall owns free in the copy the whole tree reads.

**The digest comes from one chunk.** The Ecall air binds `deferred_proofs_digest` only on the
eight COMMIT_DEFERRED_PROOFS rows the SDK's halt runs, and the prover chooses where chunks end — so
every other chunk's copy is free, including a halting chunk cut to hold nothing but HALT, and for
a program that defers nothing a free copy cannot be told apart from an honest zero. Ecall
therefore also publishes how many of those rows its chunk ran and the sum of `2^word_index` over
them. A convert leaf requires the count to be 0 or 8, with all eight indices distinct, and
contributes the chunk's digest only when it is 8; every other chunk contributes zero, whatever its
copy says. The merge sums the contributions. The emulator holds the chunk cut while the run is in flight (the commit-tail
hold in `chunk_split`, up to 2048 clk), so an honest execution has exactly one such chunk.

A guest that halts without the SDK has to commit the same way: all eight words, once, in one run.
One that commits some words, or the digest of its claims twice, cannot be proved; one that never
commits leaves its `verify_pico_proof` claims unchecked, because a claim binds only once the digest
carrying it is committed.

## Using it

### Through the SDK

`pico-prover` proves a program together with the sub-proofs its guest claims. A sub-proof is the
complete root of the sub-program, which `Prover::prove` returns; the run that claims it takes one
per `verify_pico_proof` call, in the order of the calls:

```rust
// The sub-program, proved to its complete root (`Phase::Combine`).
let leaf: Proof = leaf_prover.prove(leaf_stdin)?;
// The program that claims it, to any phase from `Phase::Combine` on.
let proof = prover.prove_to_with_sub_proofs(stdin, Phase::Compress, [&leaf])?;
// Or to the wrap proof, which `pico-gnark` proves with Groth16 or with PLONK.
let bundle = prover.prove_evm_with_sub_proofs(stdin, [&leaf])?;
```

The result is what `prove_to` and `prove_evm` return for a guest that claims nothing: a root of
one of the standard shapes, so the compress key, the embed key, the wrap circuit and every
verifier are the ones of any other proof. `pico_verifier::verify_compress` reads nothing of the
chain; what it accepts is that the program it pins ran to its end and committed these bytes, and
the program's own code is what makes a claim part of that statement.

**To a Groth16 or PLONK proof.** `prove_evm_with_sub_proofs` returns the `EvmBundle` that
`prove_evm` returns, and `pico-gnark` takes it the same way ([`gnark/README.md`](../gnark/README.md)):

```rust
let bundle = prover.prove_evm_with_sub_proofs(stdin, &sub_proofs)?;
bundle.write_to(out)?;   // out/wrap_constraints.json and out/wrap_groth16_witness.json
```

`-cmd verify` computes the two public inputs from an `inputs.json`, which names the program the
verifier pins and the bytes it is given: `{"riscvVKey": "<bundle.program_id()>", "publicValues":
"0x<bundle.committed().as_bytes() in hex>"}`.

```
pico-gnark -system plonk -cmd prove -constraints out/wrap_constraints.json \
  -witness out/wrap_groth16_witness.json -pk K/pk -vk K/vk -ccs K/ccs -manifest K/manifest.json \
  -proof out/proof.plonk
pico-gnark -system plonk -cmd verify -vk K/vk -proof out/proof.plonk -inputs out/inputs.json
```

Groth16 takes the same two files, without `-system plonk`. `K` holds the keys of one setup for
the whitelist, made from the wrap files of any program. The wrap circuit is the same for every
program, and a run with sub-proofs writes the same constraints file, byte for byte, as a run
without (`tests::deferred`'s wrap test holds the two against each other), so no key is made for
it. The two public inputs are the claiming program's id and the digest of its committed bytes.
Nothing of the sub-proofs is a public input: a verifier learns of them through the program it
pins.

A root kept in a file (`Proof::write`) comes back through the prover of the program that claims
it, which needs neither the sub-program's ELF nor a prover for it:

```rust
let leaf: Proof = prover.verify_sub_proof(ProofArtifact::read(path)?)?;   // whitelist mode
assert_eq!(leaf.program_id(), expected_leaf_id);
```

Nothing in the file is trusted: the root is verified against the pinned whitelist, the program id
is read off the verified proof, and the stored output is rebound to it by hash.
`Prover::verify_sub_proof_v3(envelope, committed)` does the same for a root kept as
`Proof::export_v3` gives it.

What is refused, and when:

| | when | as |
|---|---|---|
| a sub-proof that is not a `Phase::Combine` proof (a compress proof, say), was proved in the other mode or under another whitelist root, has a key outside the whitelist, is not complete, or carries a deferred digest that is not zero (its own guest committed claims) | before the guest is emulated | `ProveError::SubProofRefused`, with the sub-proof's index and the reason |
| claims that are not the sub-proofs given | after emulation, before anything is proved | `ProveError::ClaimsMismatch`, whose `ClaimMismatch` names what differs: `MissingSubProof`, `ExtraSubProof`, `WrongOrder`, `AnotherProgram` or `AnotherOutput`, with the claim or sub-proof it is about |
| sub-proofs given to a guest that committed no deferred digest (below) | after emulation, before anything is proved | `ProveError::DeferredDigestNotCommitted` |
| sub-proofs that are the guest's claims, under a whitelist that has no leaf for the deferred node: a stale artifact | after emulation, before anything is proved | `ProveError::DeferredKeyNotWhitelisted` |
| a guest that claims sub-proofs, proved without any (`prove_to` to `Phase::Combine` or past it, `prove_evm`) | after emulation, before anything is proved | `ProveError::SubProofsMissing` |

The second and third rows are the root's own closing condition, checked on the host first: the
guest's committed digest against the fold of the sub-proofs' `riscv_vk_digest` and
`committed_value_digest`. Without that check the run fails at the root, after every chunk is
proved, and nothing there says why. The guest commits one digest over all its claims, so to
name what differs the host reads the claims themselves off the emulated run (the arrays each
`VERIFY_PICO_PROOF` ecall points at) and uses the reading only if it folds to the digest the
guest committed; where it does not, the reason is `ClaimMismatch::Unnamed`, with the two
digests. The reading needs the whole run in the host's memory, so ahead of the GPU pipeline (below)
a run of more than 2^26 cycles is refused as `Unnamed` without it.

In whitelist mode a `cuda` build proves a run to `Phase::Combine` or past it on the GPU pipeline,
with sub-proofs or without. The deferred nodes come first: before the pipeline starts to emulate,
the cards prove them side by side, each from the value the chain has reached at it
(`DeferredMachine::prove_node`), and reduce them to one node, which later joins the global LogUp's.
The deferred keys are off the cards again before the first chunk is on one. Everywhere else the
nodes prove on the host, one after another (`DeferredMachine::prove_chain`).

The pipeline emulates while it proves, so the checks that the table above makes after emulation (its
second to fifth rows) are made there in an emulation of their own, before the pipeline starts: for
every run given sub-proofs, and for a run given none of a guest whose program holds `pico-sdk`'s
`verify_pico_proof` call. The call is recognised by the instruction that loads its syscall number,
`li t0, 27`, so a run without sub-proofs costs one more emulation if its program has that
instruction, whatever it is there for, and none otherwise.

A run on the pipeline needs the memory of every visible card. A card that another process holds
fails it, as a rule while the cards are set up (`ProveError::Gpu`, which does not name the card),
and leaves the process unable to prove on the GPU until it restarts. Where cards are shared,
`CUDA_VISIBLE_DEVICES` has to name the free ones before the process starts.

A chunk the pipeline cannot prove, or a root it does not accept, leaves the process unable to prove
on the GPU until it restarts (`ProveError::GpuPoisoned`). So that a guest's commits do not stop a
proving service this way, the SDK's runs are also stopped inside the pipeline, before a chunk is
proved that commits in one of these ways, and the process goes on proving:

| a chunk that | is refused as |
|---|---|
| commits a deferred digest with a word other than zero in a run given no sub-proof: a guest that makes the ecalls with code of its own | `ProveError::SubProofsMissing` |
| commits some of a digest's eight words, or not each once: of the output's, or of the claims' in a run given no sub-proof (given some, `ProveError::DeferredDigestNotCommitted`, before the pipeline starts) | `ProveError::UnprovableCommits`, with the chunk |
| commits a digest of zeros, the output's or the claims', after an earlier chunk committed one that is not zero, past the run's first 16 chunks or in its last: the run's public values keep the earlier one, and the chunk's do not match its ecalls | `ProveError::UnprovableCommits`, with the chunk; where the guest is emulated first, before the pipeline starts |
| commits the digest of the claims after another chunk did, in a run given sub-proofs | `ProveError::UnprovableCommits`, before the pipeline starts, with the number of chunks |

The words are compared as the guest passed them: one that only reduces to the expected word is
another word, which the Ecall chip does not take either. Nothing else about a guest's commits is
stopped here, so one whose run cannot be proved for another reason does leave the process unable to
prove.

The pipeline hands on a run's first 16 chunks, its last apart, with public values of their own, so
there a chunk that commits a digest of zeros after another proves. Where the guest is emulated
first, that emulation refuses it in any chunk.

Three things the entry point cannot do for a guest:

- **Pin the sub-program.** What binds a claim is what the guest commits. The proof shows that
  every claim the guest made is backed; which claims it made, a verifier knows only from the
  guest's code and from the bytes it committed. So the guest fixes the `vk_digest` of a claim in
  its own code, or commits it, and whoever verifies the outer proof holds the committed id
  against the one they expect (the aggregator example commits the ids it claims). A guest that
  reads the id from its input and does neither attests to a proof of whichever program the
  prover chose.
- **Commit the digest.** A guest that does not end through `pico-sdk`'s halt may never commit its
  deferred digest. Its proof then closes without a node and checks none of its claims, and it
  carries a zero `deferred_proofs_digest`, which is what the proof of a guest without claims
  carries: the two cannot be told apart. Given sub-proofs, such a run is refused (third row);
  given none, it proves as a guest that claims nothing does.
- **Nest.** A sub-proof's own guest may not claim sub-proofs: a node requires its child's deferred
  digest to be zero. By the previous point that digest is also zero for a sub-program that claims
  and never commits, so a sub-program, too, has to end through `pico-sdk`'s halt for its own
  claims to count as made; pinning one that does not takes on claims nobody checked.

### From the machines

`DeferredMachine::new` takes the **main** program's `RiscvVmVk`, not a sub-proof's: every node
publishes the main program's identity and entry pc, and continuity is what pins them.

```rust
let (nodes, digest) = deferred.prove_chain(&sub_proofs)?;  // one node per sub-proof, in order
convert.set_final_deferred_digest(digest);                 // every leaf carries this
// The global LogUp's nodes lead the tree (the image node, then the group nodes), carrying the
// deferred chain at its start, zero; the deferred nodes follow, then the leaves.
let mut children = prove_global_logup_nodes(&riscv_proof, &vm_vk, [Kb::ZERO; DIGEST_SIZE])?;
children.extend(nodes);
children.extend(convert.prove_with_vks(&riscv_proof.chunk_proofs)?);
let root = combine.prove_tree(children)?;
```

A tree without the global LogUp's nodes does not close: its root's chain closure fails
([docs/soundness/README.md](soundness/README.md)).

The `vk_digest` a guest passes to `verify_pico_proof` is the sub-program's **MLE exe identity** —
`RiscvVmVk::digest()`, i.e. `H(DOMAIN ‖ program_commit ‖ pc_start ‖ image_commit ‖ image_tier)`. The removed FRI
stack hashed a verifying key instead, so a caller porting from it is passing the wrong value. The
`pv_digest` is the SHA-256 the sub-program committed, which is what its root carries in
`committed_value_digest`.

## Under the whitelist

With `vk_verification` on, a node checks its sub-proof the way combine checks its children: it
witnesses the whitelist root into its own `vk_root`, requires the sub-proof's `vk_root` to equal it,
and Merkle-checks the sub-proof's VK identity against it. Membership plus `flag_complete == 1`
admits only the complete programs among the whitelist's keys, the complete-root combine shapes and
the compress node; every other recursion program bakes the flag to 0. What keeps a compress proof
out of a deferred node is the child layout the node's program bakes in, the combine tier's, which a
compress proof does not have. The parent's `vk_root` agreement then ties the node, and through it
the sub-proof, to the root the apex pins.

The node pads to the combine tier, so to its parent it is one more B-shaped child: the standard
combine shapes already cover every pair it can sit in, and the whitelist gains exactly one leaf, the
node's own VK, after the combine nodes (`DeferredMachine::preregister`); the compress node's VK
follows it as the last leaf.

**A sub-proof must be proved under the same whitelist as the tree that consumes it.** Each rebuild
of the whitelist changes its root, so sub-proofs made before a rebuild have to be proved again
under the new one. `DeferredMachine::prove_chain` refuses one up front — not a member, not
complete, or proved under another root — so the failure is a sentence rather than a node that
does not verify.

## What is not wired yet

- **The command-line entry points.** `single_node_mle.sh`, the sweep and the distributed resident
  prover give the pipeline no deferred node, and a two-machine run (`MLE_TWO_MACHINE`) refuses
  them.

## Gates

CI runs the nineteen marked CI, on the CPU build; the others are run by hand. The deferred examples
build with `--features cuda` too, which proves their riscv chunks on the GPU (the aggregator's then
exercise the GPU Ecall tally), except `test_mle_deferred_split`, which builds its chunk contexts on
the host and runs on the CPU build only. The last twenty-two rows are `pico-prover`'s tests of its
entry point (`sdk/prover/src/tests/deferred.rs`). One of them proves in CI, in a step of its own
in `CPU · Host prover (core)`: a prover keeps the keys of what it has proved, and the runner's
memory is what bounds a test that proves two runs on one prover. A refusal is tested without a
proof wherever it can be, on sub-proofs built by hand with nothing behind their public values:
what decides it reads a sub-proof's public values, its key and its mode. Four need a root that
verifies, and are tested by hand only, in the whitelist test: a whitelist without the deferred
leaf, a file that names another program, an output that is not the proof's, and a root kept as a
v3 envelope. The by-hand ones run with
`cargo test --release -p pico-prover -- --ignored --test-threads=1 --nocapture tests::deferred`.
What only a `cuda` build does with sub-proofs and with a guest's commits is tested in `tests::gpu`
(`sdk/prover/src/tests/gpu.rs`), by hand on a card: the same command with `--features cuda` and
`tests::gpu`. The rule by which the pipeline stops a guest's commits has its unit tests beside it
(`emulator::riscv::commits` in `pico-vm`), which CI runs with the emulator's.
`pico-vm`'s own unit tests of the apex verifier, whose checks the entry point's file check
shares, run in `CPU · VK whitelist and VM pins`.

| | |
|---|---|
| `test_mle_deferred` (CI) | proves one node over a real root; checks its public values and that its in-circuit chain step equals `hash_deferred_proof` |
| `test_mle_deferred_chain` (by hand) | over fib: a baseline that must prove, plus two cases that must fail at the root — one isolating `end_reconstruct == deferred_proofs_digest`; over the aggregator guest (`perf/bench_data/rv64/aggregator-elf`), claiming fib's root twice: a tree with both nodes must prove, the same leaves carrying no chain must fail, a tree with only the first node must be refused by combine's host-side seam check and, with that check off, fail at the root, while the aggregator claiming fib's root once, one node ahead of its leaves, must prove; a node over the proved two-node tree's root, whose own deferred digest is not zero, must fail to verify, while the same node keygen'd without the zero-digest requirement must prove; with the global LogUp: a node passing a forged value through its chain must be refused by combine's host-side check and, with that check off, fail at the root, a node publishing `(0, 0)` as its fraction must fail at the root, a node handed something that is not a complete root (leaves under a top node that is not a root, or an image node) must fail to verify, and a tree with its deferred node between the image node and the group nodes must prove |
| `test_mle_deferred_split` (by hand) | a halt-only chunk carrying a forged digest behind real nodes, and a cut inside the commit run, must both fail; with the commit-tail hold, the run stays whole across a sweep of chunk sizes and a representative run proves |
| `test_mle_deferred_whitelist` (by hand) | under the whitelist (the shipped artifact via `MLE_VK_MAP`/`MLE_VK_ROOT`, or a self-map): the aggregator tree with two nodes must prove and pass the apex; refused when the sub-proof is unlisted, proved under another root or not complete, when the node's Merkle path is forged or its own VK unlisted, and when the apex pins another root |
| `test_carrier_tie` (CI) | the tie the chain rests on: a carrier that disagrees with Ecall's copy is rejected |
| `test_mle_e2e` (CI) | the regression: an honest tree still proves, the chain degenerating to zero |
| `tests::deferred::a_run_with_sub_proofs_proves_and_a_run_without_them_follows` (CI, a step of its own) | through the SDK, outside whitelist mode, one proof at a time: the aggregator claiming two different roots of fib proves to compress with them given in the order of its claims, and closes on the fold of the two claims, which the other order does not give; that order is refused first, with nothing proved; the root of the run is refused as a sub-proof; the same prover then proves a run without sub-proofs, and that root, of another program than the one claimed, is refused by name |
| `tests::deferred::a_run_that_cannot_close_is_refused_before_proving` (CI) | no proof, outside whitelist mode: a run is refused, each under its own reason, whose sub-proofs are fewer or more than the claims, in another order, of another program or of another output, and one whose sub-proofs are absent, or given to a guest that claims nothing or that never commits its deferred digest, or to a run that stops below the root; a sub-proof that is a compress proof or no root at all, of the other mode, not complete or itself deferring, each before the guest is emulated; one case, a sub-proof missing, on a prover that emulates serially; a file, which nothing authenticates outside whitelist mode |
| `tests::deferred::whitelist_mode_refuses_by_name_on_both_entry_points_without_proving` (CI) | no proof, under the shipped whitelist, through `prove_to_with_sub_proofs` and `prove_evm_with_sub_proofs`: a sub-proof of dev mode, of another whitelist root, with a key outside the whitelist, not complete, itself deferring, or a compress proof; on the wrap path, a sub-proof missing, one too many and none given; a guest that claims given none, to combine and to compress; and the files `verify_sub_proof` refuses: another mode or height, a compress proof, an incomplete root, a key outside the whitelist, a proof that does not verify |
| `tests::deferred::the_guests_claims_are_read_off_the_run` (CI) | emulation only, on the snapshot pipeline and on one interpreter: the claims read off the aggregator's run are the ones it was given, and fold to the digest it committed; a reading that does not fold to it names nothing |
| `tests::deferred::each_kind_of_mismatch_has_its_own_name` (CI) | no run: the reason of a mismatch from the two lists, for a sub-proof missing or too many at the end or in the middle, another order, another program, another output; with the rest in another order as well, what is named is still the claim without a sub-proof or the sub-proof without a claim |
| `tests::deferred::a_claim_pointer_at_the_top_of_the_address_space_is_read_in_bounds` (CI) | no run: the dwords the reader of a guest's claims visits for an array at the top of the address space, where a walk past the last dword would wrap to address zero |
| `tests::deferred::claims_that_are_not_the_sub_proofs_are_refused_before_the_gpu_pipeline_would_start` (CI) | emulation only: what a `cuda` build runs ahead of the GPU pipeline refuses, for a run given sub-proofs, one missing, one too many, another order (without its name in a run too long to be kept), a guest that claims nothing and one that never commits its deferred digest, and lets the guest's claims in order through |
| `tests::deferred::claims_seen_to_differ_are_refused_whatever_the_whole_run_shows` (CI) | no run: once the digest is seen to differ, the reading that names what differs cannot let the run through |
| `tests::deferred::a_guest_without_output_is_refused_for_that_ahead_of_its_claims` (CI) | emulation only: on the on-chain path a guest that never commits its output is refused for that first, given its sub-proofs and given none |
| `tests::deferred::a_digest_committed_in_two_chunks_is_refused_before_the_gpu_pipeline_would_start` (CI) | emulation only, on guests assembled in the test: the digest of the claims in two chunks is refused, and in one chunk with a zero digest in an earlier one it is not; a zero digest in a later chunk, of the output or of the claims, is refused; a part of the digest and another digest are refused by name |
| `tests::deferred::a_guest_that_commits_claims_is_refused_before_the_gpu_pipeline_would_start` (CI) | emulation only: what a `cuda` build runs ahead of the GPU pipeline refuses the aggregator when it commits claims, on both emulation paths, lets it through when it claims nothing or never commits, and does not emulate a guest whose program has no `verify_pico_proof` call |
| `tests::deferred::the_claims_of_a_run_of_many_chunks_are_read_across_its_cuts` (CI) | emulation only, forty claims over chunks of 2^12 cycles: the claims are read with their arrays on both sides of a chunk's end, and the digest off the chunk that commits it, which is not the first |
| `tests::deferred::a_claims_program_is_read_reduced_into_the_field` (CI) | emulation only: a program id whose words the guest writes as themselves plus the modulus is read as the same program |
| `tests::deferred::a_deferred_digest_committed_in_part_is_not_committed` (CI) | emulation only: a guest that commits one, or seven, of the eight words of its deferred digest has not committed it |
| `tests::deferred::below_the_root_a_guest_that_claims_proves_without_sub_proofs` (CI) | below `Phase::Combine` no proof reads the deferred digest: a guest that claims proves its RISC-V chunks, given no sub-proof |
| `tests::deferred::apex::verify_any_program_makes_every_check_but_the_programs` (CI) | on a 32-row proof made in the test: `verify_any_program` makes every check `verify` makes but the program's and returns the program the proof carries; `verify` still holds a root to its own program |
| `tests::deferred::a_guest_that_never_commits_its_deferred_digest_proves_with_its_claim_unchecked` (by hand) | what the entry point cannot see: the aggregator with its commit of the deferred digest removed proves to a complete root without sub-proofs, and that root carries a zero deferred digest |
| `tests::deferred::under_the_whitelist_sub_proofs_from_files_prove_to_compress_and_verify_standalone` (by hand) | under the shipped whitelist: two roots of fib written to files and read back by the aggregator's prover, one of them also taken as the v3 envelope `Proof::export_v3` gives; the run that claims them proves to compress and `pico_verifier::verify_compress` accepts it under the shipped compress key; refused are a file with its output, its program id, a public value, its key or a byte of its proof altered, a compress proof, and a root of dev mode, of another whitelist root or of a guest that claimed sub-proofs; a prover under a whitelist without the deferred leaf refuses a run with sub-proofs before it proves anything; the claims with no sub-proof are refused to combine and to compress, which in a `cuda` build is the emulation ahead of the GPU pipeline; a run without sub-proofs follows |
| `tests::deferred::runs_with_and_without_a_sub_proof_follow_each_other_on_one_prover` (by hand) | under the shipped whitelist, one prover: a run without sub-proofs, one with a single sub-proof and one without again, each closed on its own chain and accepted by `pico_verifier::verify_compress` |
| `tests::deferred::a_zero_digest_beside_the_digest_of_the_claims_proves` (by hand) | under the shipped whitelist, a guest assembled in the test that commits a zero deferred digest in one chunk and the digest of its claims in another |
| `tests::deferred::prove_evm_with_sub_proofs_under_the_shipped_whitelist` (by hand) | the wrap path: the bundle is the whitelist's, under the embed key and embed proof shape of the soundness manifest, and its wrap constraints file is byte for byte the one of fib proved to wrap without sub-proofs, so one Groth16 or PLONK key set serves both |
| `tests::deferred::a_tree_of_sixty_four_deferred_nodes_proves_and_verifies_standalone` (by hand) | one root claimed 64 times: in the CPU build a tree whose layers of odd size carry a node up unpaired, in a `cuda` build 64 nodes that reduce to one ahead of the pipeline |
