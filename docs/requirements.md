# Requirements

The default build of Pico 3.3 (`v3.3.0`) is the CPU prover. The `cuda` feature adds the GPU
prover. For an earlier release, see this page at its tag.

## Host platform

`cargo pico install` ships prebuilt guest toolchains for two hosts only:

- `aarch64-apple-darwin` (Apple silicon macOS)
- `x86_64-unknown-linux-gnu` (x86-64 Linux)

On any other host it refuses to install and asks you to build the toolchain from source. The default
build runs on both; the GPU build (`cuda` feature) needs x86-64 Linux. See the
[support matrix](./support-matrix.md).

## CUDA and GPU (only for the `cuda` feature)

The default build is the CPU prover and needs none of this.

- The [CUDA Toolkit](https://developer.nvidia.com/cuda-downloads), with `nvcc` on `PATH`, to build
  with `--features pico-vm/cuda,distributed-vm/cuda`. CI builds with 12.3 and the GPU runs used
  12.8; pico-gpu is also tested with 13 on an RTX 5090.
- For the GPU prover's binaries (`distributed-vm`): `protoc` 21.x from an official release, with its
  includes, and `libssl-dev`, `m4` and `google-perftools` (`libtcmalloc.so`).
  [`how-to-setup-gpu-machine.md`](./how-to-setup-gpu-machine.md) walks through a fresh Ubuntu host,
  including generating the AOT crates `single_node_mle.sh` needs.
- An NVIDIA GPU and its driver to run a `cuda` build; without one it exits at start.
- The GPU prover's memory thresholds are calibrated on 32 GB cards (RTX 5090); `PICO_GPU_MEM=4090`
  selects the 24 GB tier.

## Always

- [Git](https://git-scm.com/book/en/v2/Getting-Started-Installing-Git)
- [Rust via rustup](https://www.rust-lang.org/tools/install), with the nightly the repository pins in
  [`rust-toolchain`](../rust-toolchain): `nightly-2026-09-27`. The CLI and host code (`pico-prover`)
  build with it. `cargo pico install` installs it as well, with its `rust-src` and `cargo`
  components: Rust guests link the guest toolchain's prebuilt `std`, but a static library, a guest
  that turns `unaligned-scalar-mem` off, or a toolchain without a prebuilt `std`, builds `std` from
  those sources.

Once the `v3.3.0` tag is published, install the CLI and the guest toolchain with these commands.

```bash
rustup toolchain install nightly-2026-09-27
cargo +nightly-2026-09-27 install --git https://github.com/brevis-network/pico --tag v3.3.0 --locked pico-cli
cargo pico install
```

For a local checkout, run `cargo install --path sdk/cli --locked` and then `cargo pico install`.
Before the tag exists, set `PICO_SOURCE` to that checkout for `cargo pico lib` and the CLI's AOT
commands.
`cargo install --list` shows `?tag=v3.3.0` for a CLI installed from the release tag.

## Only for the EVM path (`cargo pico prove --evm`)

`--evm` runs gnark for the Groth16 proof. Provide **one** of:

- a `pico-gnark` binary (`PICO_GNARK_BIN`): needs [Go](https://go.dev/doc/install) 1.24 or newer
  and the `field-ffi` library built with Cargo; see [`gnark/README.md`](../gnark/README.md);
- a Docker image built from [`gnark/Dockerfile`](../gnark/Dockerfile) (`PICO_GNARK_IMAGE`): needs
  [Docker](https://docs.docker.com/engine/install/). No prebuilt image is published or pulled by
  default.

[Foundry](https://book.getfoundry.sh/getting-started/installation) is needed to build and test the
verifier contracts in [`contracts/`](../contracts).

## Memory

Proving memory depends on the program. The only figures in this repository are measurements, not
guarantees: the fibonacci laptop row was taken with the 3.0 CPU prover and has not been measured
again with the 128-bit parameters; the Groth16 rows are 3.1's. The emulation in them is serial
(`ProverBuilder::serial_emulation`, `--serial-emulation`); the default snapshot pipeline, which
emulates with up to 16 replay workers, has not been measured on them:

| what | machine | peak memory | wall clock |
|---|---|---|---|
| fibonacci, `prove` (RISC-V phase) | Apple M4 laptop, 10 cores, 24 GB | 6.7 GB | 25 s |
| tendermint, prover defaults (16.3 M cycles) | 124-core server, 920 GB | 116 GB | 2 min 19 s |
| Groth16 setup of the wrap circuit | 124-core server | 15.5 GB | 3 min 48 s |
| Groth16 prove of the wrap circuit | 124-core server | 11.2 GB | 23 s |
| fibonacci to the compress proof, one chunk at a time | 16 cores of that server | 6.1 GB | 2 min 17 s |
| fibonacci to the compress proof, two chunks at a time | 124-core server | 9.4 GB | 1 min 3 s |

The tendermint row and the last two rows were measured with Pico 3.2. Each chunk commits
its cross-chunk events as a table of 2^22 rows at the default stacked height, whatever the
program: a chunk being proved holds about 2 GB for it, and fibonacci's whole run peaks near
6 GB with one proof at a time. Left to itself the prover proves up to four chunks at once, and
fewer on a small host: one below 12 GiB of memory (or of its container's limit), two below 16,
three below 20. The count is sized for the smallest program on 16 threads. More threads take
more: two chunks at a time peak under 8 GB on 16 threads and at 9.4 GB on 124 (the last row).
A chunk full of rows takes many times a small one's memory (the tendermint row proves all its
chunks at once), so set the count for such a program:
`ProverBuilder::concurrency`, and `PROVE_CONCURRENCY` for the CLI. On the CPU the same count
bounds the recursion proofs that follow, the convert proof of each chunk and the nodes of each
layer of the tree, so a program of many chunks peaks at that many proofs' working sets, not at
one per chunk.

Sources: [`examples/README.md`](../examples/README.md) (including how a lower stacked height
trades time for memory) and [`gnark/README.md`](../gnark/README.md).
