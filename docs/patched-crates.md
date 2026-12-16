# Patched crates: what pins what, and how a pin moves

A guest reaches Pico's precompiles through patched versions of the crates it already uses
(`bls12_381`, `substrate-bn`, `k256`, `p256`, `curve25519-dalek`, the hashes and others). They
live in repositories under `brevis-network`, and pins tie those repositories to this one in both
directions. This page says what the pins are, what has to agree across them, and the steps and
checks for moving one.

## What pins what

| who | pins | how | where |
|---|---|---|---|
| a patched crate that uses `pico-patch-libs` | `pico-patch-libs` | a commit of this repository's dev branch (`rev`) | the crate's `Cargo.toml`, and its `Cargo.lock` where it commits one |
| this repository | each patched crate | a commit (`rev`) | `sdk/sdk/Cargo.toml` for the crates `pico-sdk` links, `examples/fibonacci/app/Cargo.toml` for `tiny-keccak`, `perf/bench_apps/Cargo.toml`, and each guest's `Cargo.toml` under `vm/examples/patch-testing/patches/`. The tracked lockfiles are `Cargo.lock`, `perf/bench_apps/Cargo.lock` and `vm/examples/patch-testing/Cargo.lock` |
| `kzg-rs` | `bls12_381` | a commit (`rev`), in its dependencies and its build dependencies | `kzg-rs`'s `Cargo.toml` and `Cargo.lock` |
| `k256` | the patched `ecdsa`, in the `signatures` repository | a branch, `patch-v1.1.0-rv64`: the commit is the one in the guest's lockfile | `k256`'s `Cargo.toml` |
| a guest outside this repository | `pico-sdk`, and through it the crates the SDK links | its own lockfile | the guest's repository. A patched crate the guest uses directly is named in the guest's own `[patch.crates-io]` table, as in `perf/bench_apps/Cargo.toml` |

Not every patched crate uses `pico-patch-libs`: the hash crates make their syscalls themselves. A
guest's `Cargo.lock` shows which crates depend on the library, and on which copy of it. A crate
that has not been moved to a pinned commit of dev takes the library from the `rv64` branch, which
no longer follows dev, or names no branch and so takes the default one, at the commit the guest's
lockfile holds.

One thing does not go through a pin: the two guest workspaces in this repository,
`vm/examples/patch-testing` and `perf/bench_apps`, patch `pico-patch-libs` to the copy in the tree.
Their guests always run the library as it is here, so they do not show whether a patched crate
still builds against the commit it pinned.

Two patched crates depend on another one. `kzg-rs` pins `bls12_381`: when `bls12_381` moves,
`kzg-rs` moves its pin of it, and this repository then moves its pin of `kzg-rs` beside its pin of
`bls12_381`. Otherwise a guest that uses both links two different `bls12_381`. `k256` takes its
`ecdsa` from a branch, so that one follows the guest's lockfile.

A guest without a patch to a single copy of `pico-patch-libs` can link several copies: the one
`pico-sdk` depends on and one for each distinct revision the patched crates pin. External guests
can also override the library source in their workspace.

## What has to agree

1. **The guest and the prover.** A guest that writes to a hook fd the prover does not serve gets a
   warning on the host and then fails when it reads the answer. So a patched crate that starts to
   use a new hook needs a prover that has it.
2. **A patched crate's `pico-patch-libs` and the guest's `pico-sdk`.** The library declares
   syscalls that `pico-sdk` defines, and calls them as that SDK expects. A copy that calls one the
   guest's SDK does not define fails to link, so the SDK has to be at least as new as every copy.
   From the commit where `read_vec` calls `syscall_hint_read_new`, a crate that pins the library
   needs a `pico-sdk` that has it, and a global allocator that takes back a block from
   `sys_alloc_aligned`: `SimpleAlloc`, which `entrypoint!` registers, or std's
   ([Heap](guest-runtime.md#heap)). The other way round holds by design: `pico-sdk` keeps serving
   the calls of older copies.
3. **The copies of `pico-patch-libs` in one guest.** They share the declarations of the syscalls,
   by name and argument layout, and the hook fds in `sdk/patch-libs/src/io.rs`, and must not
   differ in the ones the guest's crates use.

## When a pin moves

Nothing moves by itself: a change that lands here does not reach a patched crate until the crate
moves its pin, and a change in a patched crate does not reach a guest until this repository moves
its pin of the crate.

- A patched crate changes: this repository's pins of it move.
- A patched crate needs something new from `pico-patch-libs` (the fd of a new hook, a syscall
  declaration, a routine such as the double-scalar multiplication): the crate's pin of the library
  moves, and then this repository's pin of the crate.
- `pico-patch-libs` changes in a way the crates should pick up, with no change of their own: the
  same two moves.

## Moving a pin

Each case goes from the side that is depended on to the side that depends on it. A step is
finished when its pull request is merged, since the next one pins the merged commit.

### A patched crate changes and needs nothing new from here

1. In the crate's repository: the change.
2. Here: move the crate's `rev` in every place of the table above, and refresh the three
   lockfiles. If `pico-sdk` changes with it, that goes in the same pull request, with the commit
   that moves the pin first when the later commits need the crate's new code.
3. A guest outside this repository picks the change up when it moves to a Pico that has the pin.

### A patched crate needs something new from here

1. Here: the host side and `pico-patch-libs`, with their tests. A new hook is in three places:
   `default_hook_map()` in `vm/src/emulator/riscv/hook/mod.rs`, which the interpreter, the AOT
   runtime and pure execution share; the fd in `sdk/patch-libs/src/io.rs`; and
   `vm/src/emulator/riscv/hook/tests.rs`, which pins the served fds and holds known answers for
   each.
2. In the crate's repository: move the `pico-patch-libs` rev to a commit of dev that has step 1,
   refresh the crate's lockfile, and add the code that uses it.
3. Here: as step 2 of the case above.

### `pico-patch-libs` changed and a crate only follows

1. In the crate's repository: move the rev and refresh the lockfile.
2. Here: move the pin of the crate.

Following the library can raise the `pico-sdk` a guest needs with no other change in the crate:
see the second point of "What has to agree".

### A crate still on the `rv64` branch moves to a pinned commit of dev

1. Compare what the crate uses between `rv64` and dev: the syscall declarations, the functions of
   `io`, the routines of `utils` and `ecdsa`.
2. Then as the case above. Put a comment over the dependency in the crate's `Cargo.toml` that
   points at this page.

## Checks

Before a move, answer the three questions of "What has to agree" for the commit about to be
pinned: which prover the crate now needs, which `pico-sdk`, and whether the copies of
`pico-patch-libs` still agree (`git diff <pinned rev>..<the SDK's commit> -- sdk/patch-libs`).

In the patched crate, after its rev moved:

- The crate's host tests.
- The crate for the guest target, against the pinned commit and with no `[patch]` table:
  `cargo +pico check --target riscv64im-pico-zkvm-elf --lib` (`cargo pico install` links the
  `pico` toolchain). This is the check the workspaces here cannot make.
- The lockfile, in the commit that moves the rev.

Here, after the pin of a crate moved:

- The three lockfiles, each refreshed in its own directory. CI runs `cargo metadata --locked` in
  `perf/bench_apps` and `vm/examples/patch-testing`.
- The crate's guests under `vm/examples/patch-testing/patches/`, executed and proved:
  `cargo pico build` in `app`, then `cargo run --release` in `prover`.
- In `perf/bench_apps/Cargo.lock`, one `bls12_381`: the commit `kzg-rs` pins is the one
  `pico-sdk` pins.
- An entry in `docs/release-notes/unreleased.md` when the move changes which prover or SDK a guest
  needs.

Rebuild the checked-in guest ELFs separately when testing a pin change with those guests. For an
ELF in the [record-parity guest list](../vm/tests/common/record_parity.rs), regenerate the recorded
digests with `RECORD_DIGESTS_REWRITE=1 cargo test --release -p pico-vm --test serial_checks`.

## Conventions

- **Which commit to pin.** Of the commits of dev that have what the crate needs, the newest, so
  that it does not have to move again for a change already there.
- **One commit for all crates** where that is possible: every distinct pinned commit is one more
  copy of the library in a guest.
- **A new pin of a patched crate here is by `rev`**, not by branch: with a branch, the commit is
  whatever the lockfile holds. Two older pins by branch are left, `crypto-bigint` in the
  coprocessor guest and `sha2` in `examples/aggregator`.
- **Choose a revision from the fork's `pico` branch** for `bls12_381`, `bn`, `curve25519-dalek-ng`,
  `elliptic-curves`, `hashes` and `tiny-keccak`. Keep `k256` and `p256` at the same commit of
  `elliptic-curves`. Likewise, move the `sha2` and `sha3` revisions from `hashes` together.
  The branch identifies where to look for updates. Cargo resolves the explicit `rev`.
  The benchmark and patch-test workspaces also pin `kzg-rs` from its `pico` branch.
- **The `rv64` branch of this repository gets no new changes.** A change to `pico-patch-libs`
  goes to dev, and a crate that needs it moves to a pinned commit of dev.
- **Before a release is tagged**, for each patched crate: `git diff <its pinned rev>..dev --
  sdk/patch-libs`. If something there is for the crate, move its pin first.
