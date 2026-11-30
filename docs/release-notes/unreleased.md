# Unreleased changes on `main`

What `main` carries past `v3.2.0`. The version stays `3.2.0` until the next release is tagged.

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
  into a block of the global allocator, still works: the patched curve crates (k256, p256,
  bls12_381, bn) read their hints through one. The new `syscall_hint_read_new` lands a hint
  directly, in new memory from `sys_alloc_aligned`; `read_vec` and `read_input` now read so.
  `sys_alloc_aligned` makes its block as large as the allocator makes one for the same request,
  so that the allocator can take it back, and at least 8-aligned. Every hint so takes new memory,
  as before.
- `pico-patch-libs`'s `read_vec` now calls `syscall_hint_read_new`, which only this `pico-sdk`
  defines, so the two must move together: a guest that takes this `pico-patch-libs`, through a
  patched crate say, on an older `pico-sdk` fails to link.
- `read_vec` and `pico_sdk::io::read` now need `SimpleAlloc` as the global allocator, or std's,
  which frees nothing: their buffer comes from `sys_alloc_aligned`, and another allocator would be
  handed a block it did not make. A guest on std's allocator gets its blocks in `SimpleAlloc`'s
  sizes, up to a quarter larger between 1 KiB and 1 MiB.
- **The static library registers the same allocator** for its own Rust code: memory the
  accelerators free in a C guest is used again too.
- A guest rebuilt with this SDK has a new ELF, and so a new program key.
- **`perf/bench_data/rv64/reth-elf` is rebuilt** with this SDK. It commits the same bytes and
  retires about 4% fewer instructions on the p99 blocks, and its heap peaks 23–32% lower (32 MiB
  on 24600825, was 48). The whitelist is unchanged; an ethproofs VK bundle built from it must be
  regenerated.

## Added

- **Host hooks for `Fp2` inverses and square roots**: fds 14 (`FD_FP2_INV`) and 15
  (`FD_FP2_SQRT`), for `Fp[u] / (u^2 + 1)` over any prime that is 3 mod 4, which covers BN254 and
  BLS12-381. A guest asks them as it asks `FD_FP_INV` and `FD_FP_SQRT`, and checks the answer in
  proven code. A guest that writes to these fds needs a prover with them: an older prover logs a
  warning for an fd it does not know, and the guest fails when it reads the answer.

## Changed

- Guest toolchain `pico-4e34c34`: the `riscv64im-pico-zkvm-elf` target spec enables
  `unaligned-scalar-mem`, so the prebuilt `std` uses misaligned word accesses like the guest's own
  crates. Every guest's ELF and program vk change; rerun `cargo pico install`.
- `cargo pico build` warns when the installed `pico` toolchain is not the one `cargo pico install`
  installs, and builds `std` from source when `--rustflags` turn `unaligned-scalar-mem` off.

## Performance

- The double-scalar multiplication of `pico-patch-libs`, which ECDSA recovery and verification on
  secp256k1 and secp256r1 run, keeps one accumulator and reads both scalars four bits at a time:
  at most 408 curve precompile calls for two 256-bit scalars, where it made about 767. It reaches
  a guest once the patched curve crates pin a commit that has it.
