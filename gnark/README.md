# Pico gnark CLI

The BN254 Groth16 outer layer for the MLE/WHIR pipeline. It takes the `wrap` artifacts that
`pico-vm` emits for an **embed** proof and turns them into a Groth16 proof plus a Solidity
verifier. The same circuit can be proved with [PLONK](#plonk) instead, for proofs verified off
chain.

This tree is KoalaBear-only: the MLE pipeline commits under BN254-Poseidon2 at the embed layer and
range checks with log-derivative lookups.

## Where this sits

```
pico-vm (Rust, KoalaBear)
  riscv -> convert -> combine        KoalaBear-Poseidon2
    -> compress                      the root re-proved at the compress preset: the final
                                     proof handed out
      -> embed                       the compress proof re-proved under BN254-Poseidon2
        -> wrap                      wrap_constraints.json + wrap_groth16_witness.json
                                     |
gnark (Go, BN254) ------------------ v
  koalabear_verifier   replays the opcode stream as a circuit
  koalabear            KoalaBear arithmetic in BN254 with lazy reduction
  poseidon2            BN254 width-3 (native) and KoalaBear width-16 (emulated)
  sdk                  setup / prove / verify / solve / exportSolidity, for Groth16 or PLONK
  plonkwrap            PLONK over KZG for the same circuit: keys from an SRS directory
  srs                  the SRS directories: the Ignition ceremony's, and an unsafe one for tests
```

The circuit verifies the **embed** proof, which verifies the compress proof, not the combine root
or the compress proof directly.
The embed layer exists to move the hash domain: a native BN254 width-3 permutation costs ~240 R1CS constraints against
~7,858 for an emulated KoalaBear width-16 one, and verifying a KoalaBear-hashed proof directly
would not fit.

## Build the field FFI

The circuit's hint functions call into Rust for KoalaBear inversion.

```
# From the repo root
cargo build --release --package field-ffi
export CGO_LDFLAGS="-L$(pwd)/target/release"
# Linux
export LD_LIBRARY_PATH=$(pwd)/target/release:$LD_LIBRARY_PATH
# macOS
export DYLD_LIBRARY_PATH=$(pwd)/target/release:$DYLD_LIBRARY_PATH
```

`libfield_ffi.so` on Linux, `libfield_ffi.dylib` on macOS.

Note: gnark's `go.mod` needs Go 1.24+. A 1.18 `go` on `PATH` fails to parse it.

## End to end

`cargo pico prove --evm` runs the whole chain: a whitelist-mode proof to wrap, then this CLI for the
Groth16 proof. It finds the CLI as a binary (`PICO_GNARK_BIN`) or as the image below
(`PICO_GNARK_IMAGE`), and the keys as the directory a setup wrote (`--keys`, or `--setup` to make
one). Beside the wrap files it writes `proof.data`, and `inputs.json` with what the verifier
contract is called with; `contracts/` checks both.

```
# Here, with the field FFI built as above
go build -o pico-gnark ./sdk/main

VK_VERIFICATION=true MLE_VK_MAP=vm/src/mle/shape_vk_bins/mle_vk_map_kb.bin \
MLE_VK_ROOT="<the eight numbers on the MLE_VK_ROOT= line of mle_vk_root.txt>" PICO_GNARK_BIN=gnark/pico-gnark \
  cargo pico prove --elf <elf> --input u32:10 --evm --setup --keys <keys> --output <out>
```

By hand, with the wrap files from `cargo pico prove --phase wrap` (or `test_mle_e2e --step wrap`):

```
# Groth16 setup: pk, vk, ccs, the verifier contract, and manifest.json
./pico-gnark -cmd setup \
  -constraints ../wrap_constraints.json -witness ../wrap_groth16_witness.json \
  -pk ./data/pk -vk ./data/vk -ccs ./data/ccs -sol ./data/Groth16Verifier.sol \
  -manifest ./data/manifest.json

# prove, with the keys and the ccs the setup saved
./pico-gnark -cmd prove \
  -constraints ../wrap_constraints.json -witness ../wrap_groth16_witness.json \
  -pk ./data/pk -vk ./data/vk -ccs ./data/ccs -manifest ./data/manifest.json \
  -proof ./data/proof.data

# verify a proof file against the verifying key, as the contract does: the two public inputs are
# computed from inputs.json (the program vkey and the public values `cargo pico prove --evm` writes),
# and a proof file whose own copy of them differs is refused
./pico-gnark -cmd verify -vk ./data/vk -proof ./data/proof.data -inputs ./data/inputs.json
```

A setup samples its randomness locally: whoever runs it can forge proofs for its keys, so keys from
`-cmd setup` are for testing, and the keys behind a deployed verifier need a setup whose provenance
is settled.

`setup` (and `setupAndProve`) only takes wrap files proved in whitelist mode. There the wrap
constraints pin the whitelist root in one `AssertVkRoot` op; outside it they pin none, and keys
made from them would verify a wrap of any program with the same layout. The setup reads the
constraints file it compiles: one `AssertVkRoot` is the root the keys attest, more than one is
refused, and none is refused unless `PICO_GNARK_ALLOW_UNPINNED_SETUP=1` is set, which is for tests
only. `prove`, `solve` and `verify` do not check it.

`prove` proves against the ccs the setup saved rather than compiling the constraints file again:
the compile was most of a prove's wall time, and only the saved ccs is certain to be the circuit the
proving key was made for. With a `manifest.json` beside the keys, the `-constraints` file has to be
the circuit they were made for (`circuit_sha256`), or `prove` refuses before loading them; keys with
no manifest are used with a warning. The prover solves the constraint system itself, so no separate
solve runs; `-cmd solve` still runs the circuit in gnark's test engine without proving, which is the
fast way to check that a new opcode stream is satisfiable.

`manifest.json` records the SHA-256 of the constraints file, the constraint and public-input counts,
the gnark version, the SHA-256 of each file the setup wrote (`pk`, `vk`, `ccs`, `solidity`), and
`vk_root`, the eight KoalaBear limbs of the whitelist root the circuit pins (absent when it pins
none), so a published key set can be checked against the circuit and the whitelist it claims to be
for.

`proof.data` is 14 comma-separated 32-byte hex fields:

```
[0:8]    A, B, C            the Groth16 proof
[8:10]   commitment         Pedersen commitment (the log-derivative lookup argument needs it)
[10:12]  commitmentPok      its proof of knowledge
[12:14]  vkey_hash, committed_values_digest    the two public inputs
```

which is exactly the argument order of the exported

```solidity
function verifyProof(uint256[8] proof, uint256[2] commitments,
                     uint256[2] commitmentPok, uint256[2] input) view
```

## PLONK

`-system plonk` runs `setup`, `prove`, `setupAndProve` and `verify` with gnark's PLONK over KZG
on the same circuit and the same two wrap files. Groth16 remains the default, and its commands,
files and keys are unchanged. PLONK proofs are verified with `-cmd verify`: there is no Solidity
export for them.

From nothing, with the field FFI and `pico-gnark` built as above (run in `gnark/`; outputs go
under `./data`, as for Groth16):

```
# 1. Once: the SRS directory (network, 2.26 GB; see "The Ignition SRS" below)
./pico-gnark -cmd srsIgnition -srs ./data/srs

# 2. The two wrap files, proved in whitelist mode, from the repository root. The circuit is the
#    same for every program, so any program serves for the setup. <out> is an absolute path:
#    this step runs in the repository root and the next in gnark/.
VK_VERIFICATION=true MLE_VK_MAP=vm/src/mle/shape_vk_bins/mle_vk_map_kb.bin \
MLE_VK_ROOT="<the eight numbers on the MLE_VK_ROOT= line of mle_vk_root.txt>" \
  cargo pico prove --elf <elf> --input u32:10 --phase wrap --output <out>
#    It prints the program id and the committed bytes: what a verifier is given.
echo '{"riscvVKey":"<program id>","publicValues":"0x<committed bytes>"}' > <out>/inputs.json

# 3. Keys, a proof, and its verification (bash or zsh)
mkdir -p data/plonk
K=(-pk ./data/plonk/pk -vk ./data/plonk/vk -ccs ./data/plonk/ccs
   -manifest ./data/plonk/manifest.json)
W=(-constraints <out>/wrap_constraints.json -witness <out>/wrap_groth16_witness.json)
./pico-gnark -system plonk -cmd setup  "${W[@]}" "${K[@]}" -srs ./data/srs
./pico-gnark -system plonk -cmd prove  "${W[@]}" "${K[@]}" -proof ./data/plonk/proof.plonk
./pico-gnark -system plonk -cmd verify -vk ./data/plonk/vk -proof ./data/plonk/proof.plonk \
  -inputs <out>/inputs.json
```

The directories a command writes into have to exist: `setup` and `prove` refuse a key, manifest or
proof path whose directory is missing or cannot be written before they start, not after the work.

What differs from Groth16:

- **The setup samples nothing.** The keys are a function of the circuit and of the SRS in
  `-srs`, so the same inputs give the same `vk`, byte for byte, on any machine, and they are as
  trustworthy as that SRS. For the same reason `setup` makes no trial proof: recomputing a key
  to compare it costs a setup, not a proof. The rule about the whitelist root is the same:
  constraints with no `AssertVkRoot` are refused unless `PICO_GNARK_ALLOW_UNPINNED_SETUP=1`.
- **`prove` always asks gnark for statistical zero knowledge; no flag turns it off.** With that
  option gnark also randomizes the three parts of the quotient; the wire and permutation
  polynomials are blinded either way, and the range checker's commitment is hiding. It passes no
  hash-to-field option (the Keccak one of the Groth16 path exists for its Solidity verifier).
  With the option on, every witness for the same public inputs gives the same distribution of
  proofs, up to a negligible statistical error; without it, the parts of the quotient carry no
  randomness of their own. `-cmd capabilities` prints `capability: plonk-statistical-zk` for a
  build whose prover has the option, for a caller that wants to check the binary it runs.
- **The manifest binds more.** It adds `proof_system: "plonk"`, `srs` (kind, domain, [tau]_2 and
  the SHA-256 of the two SRS files) and, for test keys, `test_only: true`. `prove` requires it,
  and refuses keys set up for Groth16, a constraints file other than the manifest's, a `pk`, `vk`
  or `ccs` whose SHA-256 is not the manifest's, a proving key that carries another verifying key,
  and keys whose SRS or domain is not the one the manifest names. A manifest with no
  `proof_system` is a Groth16 one, and Groth16's `prove` refuses a PLONK one. A PLONK setup
  refuses a `-manifest` path that holds the manifest of a Groth16 key set: the two systems share
  their default paths, and a Groth16 key, being sampled, cannot be made again.
- **`verify` knows the SRS from the key, and nothing else about it.** A verifying key carries
  [tau]_2. `verify` accepts a key over the Ignition SRS, refuses one over the unsafe test SRS
  unless given `-allow-test-srs`, and refuses any other. This says nothing about the circuit:
  anyone can make a key over the public SRS for another circuit, and a proof under it verifies.
  Take `vk` from a source you trust, or recompute it with `-cmd setup` and compare. For the
  wrap constraints of the whitelist shipped with this revision (`circuit_sha256`
  `01902e66194c3263ad536a28ea71b232c1259b9bd234691e44676ae23efea451` in the manifest), `vk` has
  SHA-256 `a4b6057c0893effb143962869da3941dcf0d1c4a781d66a1fb7b3b1037728bdc`; a new whitelist
  changes both.
- **The files say what they are.** `vk` and the proof file start with a line naming them, so a
  Groth16 file is never decoded as a PLONK one or the reverse, and a proof file must be exactly
  the encoding of a proof for its verifying key. Unlike `proof.data`, a PLONK proof file carries
  no copy of the public inputs: `verify` computes them from `-inputs` alone.
- **A PLONK flag is never ignored.** `-srs`, `-srs-log2` and `-allow-test-srs` are refused where
  they mean nothing. In particular `-cmd setup -srs DIR` without `-system plonk` is refused: it
  would be a Groth16 setup, with keys sampled on the spot.

### The Ignition SRS

`-cmd srsIgnition -srs DIR` builds the SRS of the AZTEC Ignition ceremony (2019, 176
participants) for the wrap circuit's 2^25 domain. It downloads the first seven files of the
ceremony's *sealed* transcript (2.26 GB) into `DIR/transcripts`, checks them, and writes the
canonical form (the generator and 2^25 + 2 powers of tau times it), the Lagrange form and
`srs.json`. A file already in `DIR/transcripts` with the pinned hash is not fetched again, and
the transcripts can be deleted once the SRS is built. A directory that holds another SRS is
left alone.

What is pinned in the source (`srs/ignition.go`): the SHA-256 of each transcript file, the
ceremony's [tau]_2, and the SHA-256 of the two files written.

What the build establishes:

- the files read are the pinned ones, and each is intact by its own BLAKE2b checksum;
- every point used is on the curve, and the SRS is G, tau·G, tau²·G, … for one tau, from the
  generator on, where [tau]_2 is the pinned value. That value is the `crs.t2` of the ceremony's
  manifest and the constant in AZTEC's verifier contracts, and it determines every point of
  the SRS;
- tau is not a root of unity of the domain's order, which would cancel PLONK's blinding;
- the Lagrange form commits as the canonical form does, and both files are the pinned ones.

What it does not establish:

- that any of the 176 contributors chose a random multiplier and destroyed it. That is the
  ceremony's assumption: one honest contributor is enough, and no check of the files can show it;
- who made each contribution: signatures are not checked, and the files come from the
  ceremony's bucket over TLS;
- anything about the contributions before the sealed one: they are not read.

A setup reads the directory through its `srs.json` and refuses files with another SHA-256, an
`srs.json` that says Ignition without the pinned values, and files that are not the SRS of that
[tau]_2 and size: the generator, the consecutive powers of tau times it, and their Lagrange
form.

`-cmd srsUnsafeTest -srs DIR [-srs-log2 N]` writes a test SRS without network, for a 2^N domain
(2^25 by default). **Its secret is public**, derived from a fixed string, so anyone can forge
proofs for keys made from it. Its files are named `…_UNSAFE_TEST`, its keys are `test_only`, and
its verifying keys are the ones `verify` refuses without `-allow-test-srs`.

### What the PLONK circuit costs

The whitelist-mode circuit of the next section, at 64 threads on a 192-core EPYC 9R14. Memory
is peak resident memory.

| | |
|---|---|
| constraints | 32,300,279 sparse constraints, 96.3% of the 2^25 domain (as R1CS: 7,256,115). 3.9% more needs 2^26, for which no SRS is pinned; `TestCircuitFitsPlonkDomain` reports the margin |
| SRS, once | `srsIgnition`: 10 min and 16 GiB (the download is about 80 s of it, most of the rest the Lagrange form); two files of 1.07 GB. `srsUnsafeTest`: 1.5 min and 15 GiB |
| setup | 3 min and 32 GiB: half a minute to solve in the test engine, a good minute to compile, the rest to read and check the SRS, set up and write the keys. No proof is made |
| prove | 2.5 min and 55 to 66 GiB for the command: reading the keys, solving, and gnark's prover, which alone takes 85 s at 96 threads. `setupAndProve`, one process for both, has peaked at 69 GiB. Groth16's prover takes 9 s and 12 GiB there |
| pk / ccs / vk | 2.15 GB / 0.69 GB / 34 kB |
| proof | 610 bytes |
| verify | milliseconds |

## The image

`Dockerfile` builds both binaries and the field library from the repository root:

```
# From the repo root
docker build -f gnark/Dockerfile -t pico-gnark .
docker run --rm -v "$PWD/pico_out:/out" pico-gnark -cmd verify \
  -vk /out/groth16/vk -proof /out/proof.data -inputs /out/inputs.json
```

`pico-gnark` is the entrypoint; `pico-gnark-server` is beside it for `--entrypoint`. Every path is
the container's, so mount what a run reads and writes; `cargo pico prove --evm` does that itself
with `PICO_GNARK_IMAGE=pico-gnark`, as the owner of the key directory.

The PLONK commands run in the image as well. Only `-cmd srsIgnition` needs the network there (the
image carries root certificates for the download); a setup takes the SRS directory read-only.
`--user` keeps what a run writes into a mounted directory yours:

```
# The key directory, beside the wrap files and inputs.json in pico_out
mkdir -p pico_out/plonk
docker run --rm --network=none --user "$(id -u):$(id -g)" \
  -v "$PWD/pico_out:/out" -v "$PWD/gnark/data/srs:/srs:ro" pico-gnark \
  -system plonk -cmd setupAndProve \
  -constraints /out/wrap_constraints.json -witness /out/wrap_groth16_witness.json -srs /srs \
  -pk /out/plonk/pk -vk /out/plonk/vk -ccs /out/plonk/ccs -manifest /out/plonk/manifest.json \
  -proof /out/plonk/proof.plonk
docker run --rm --network=none -v "$PWD/pico_out:/out" pico-gnark -system plonk -cmd verify \
  -vk /out/plonk/vk -proof /out/plonk/proof.plonk -inputs /out/inputs.json
```

## What the whitelist-mode circuit costs

Measured with the 128-bit parameters (KoalaBear⁵, embed over the compress proof), on one 124-core
machine, under the shipped whitelist (`vm/src/mle/shape_vk_bins`). The wrap circuit is the same for
every program (fib, poseidon2 and ed25519 give byte-identical constraints
files), so one setup and one verifier serve them all.

| | |
|---|---|
| R1CS | 7,256,115, 13.5% under 2^23 (3.0, KoalaBear⁴ over the combine root: 7,751,968, 7.6%) |
| setup | 3 min 48 s, 15.5 GB peak |
| prove | 23 s, 11.2 GB peak (3 s of it the Groth16 prover) |
| pk / ccs / vk | 1.61 GB / 0.64 GB / 560 B |
| `verifyProof` transaction | about 347,000 gas; 359,000–361,000 for `verifyPicoProof` through `PicoVerifier`, depending on the public values |

The setup and prove rows were measured on the 3.1 circuit, 7,243,820 constraints; this one, with
the global LogUp's fields in the embed program's public values, has 0.2% more.

An extension multiplication (`MulE`) costs at most nine multiplications, as KoalaBear⁴'s Karatsuba
did: it evaluates both operands at nine points and interpolates, and takes the pairwise form instead
when that is cheaper, as for a felt lifted into the extension.

Past 2^23 constraints the FFT domain doubles to 2^24, and the setup, the prove time and the proving
key with it. `TestCircuitFitsGroth16Domain` checks the circuit beside it against that bound.

## Tests

```
# Go 1.24 or later
export PATH=/usr/local/go/bin:$PATH
go test ./koalabear/ ./poseidon2/ ./utils/ ./srs/ ./plonkwrap/ ./sdk/
```

`srs` and `plonkwrap` test the PLONK paths on a small circuit and on a ceremony of a few points
served locally: the transcript reader and each thing it refuses, the SRS directory, the keys'
binding to their manifest, the verifier's refusals (other public inputs, a changed proof file,
another system's files, test keys without the acknowledgement), and that the prover's one
proving call makes the proof gnark makes with the statistical zero-knowledge option. `sdk` runs
the PLONK commands on a wrap circuit of thirteen ops, with what each refuses; it links the
field FFI.

`koalabear/canonicality_test.go` and its two audit companions cover the felt-to-integer boundary.
They are mutation-tested: deleting the shifted range check in `proveCanonicalBound` while leaving
the tightened bound behind compiles and passes nine of the ten, and `freepath_audit_test.go` is
the one that catches it. That path discharges 64,900 of 64,900 canonicality obligations on a
representative tape, so do not prune it.

`utils` reads a proof file back and verifies it, changing each of its 14 fields in turn. The
`koalabear_verifier` tests read `constraints.json` and `groth16_witness.json` from their own
directory (copy `test_mle_e2e --step wrap`'s `wrap_constraints.json` and
`wrap_groth16_witness.json` there under those names, as CI's wrap job does), and skip without them:
`TestSolveVerifierCircuit` solves the circuit, `TestTamperedWitnessIsUnsatisfiable` changes one
witness value at a time and requires each change to leave it unsatisfiable,
`TestCircuitFitsGroth16Domain` compiles it and requires at most 2^23 constraints, and
`TestCircuitFitsPlonkDomain` compiles it for PLONK and requires the 2^25 domain the Ignition SRS
is pinned for.
