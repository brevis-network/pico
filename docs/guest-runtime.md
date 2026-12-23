# Guest runtime: `_start`, memory layout and exit codes

What a Pico guest runs before and after its own code, and where it lives in memory, as the
zkevm-standards guest interface asks for: a static library, `_start`, a linker script and a memory
layout.

## Linker script

`sdk/sdk/pico.ld` describes the layout below. `cargo pico build` links every Rust guest with it
(it writes a copy to the target directory and passes `-T`); a guest built some other way must
pass it too, since `_start` and the heap allocator read its symbols.

It places code, read-only data and writable data in three `PT_LOAD` segments, `R X`, `R` and
`R W`, so no segment is both writable and executable and the executable one holds only
instructions. It exports `_heap_start` and `_heap_end` for allocators.

## Static library

`cargo pico lib --output <dir>` writes `libpico_zkvm.a` and `pico.ld` to `<dir>`: everything a
guest needs from Pico, for a guest built without `cargo pico build`. The library is `pico-sdk`
compiled as a static library, so a Rust guest and a C guest get the same symbols, with C ABI:

- `_start`;
- `read_input` / `write_output` (`zkvm_io.h` in zkevm-standards);
- the precompiles of `zkvm_accelerators.h` in zkevm-standards (`zkvm_keccak256`,
  `zkvm_bn254_pairing`, ...; `sdk/sdk/src/zkvm_accelerators`), and Pico's own syscalls
  (`syscall_*`) beneath them;
- `memcpy` / `memset`, and in the static library also `memmove`, `memcmp`, `bcmp` and `strlen`
  (see [Memory functions](#memory-functions));
- `abort`, and `__assert_func` / `__assert_fail`, which a failed `assert()` calls in newlib /
  picolibc and in glibc / musl;
- `atexit`, `__cxa_atexit` and `__dso_handle`, through which C++ registers its static
  destructors; `_start` runs the handlers after `main`, latest first, before `.fini_array`.

- `sbrk` / `_sbrk`, through which a C library's `malloc` grows its heap: newlib's, built for
  `rv64im` / `lp64`, works unchanged (`examples/c-guest/malloc.c`). They take the heap from the
  same bump pointer as the Rust allocator and `read_input`'s buffer, between `_heap_start` and
  `_heap_end`, so the two never overlap; a negative increment is refused, as is growth past
  `_heap_end`.

The C-library ones (`abort` through `_sbrk`) are weak, so a C library linked into the
guest that brings its own takes precedence instead of clashing.

The library carries the Rust standard library it is written against; `main` is left for the
guest. A C guest that uses no C library links like this:

```sh
cargo pico lib --output pico-zkvm
clang --target=riscv64-unknown-elf -march=rv64im -mabi=lp64 -mcmodel=medany -O2 \
      -ffreestanding -c main.c -o main.o
ld.lld -T pico-zkvm/pico.ld main.o pico-zkvm/libpico_zkvm.a --gc-sections -o guest.elf
```

GNU ld (`riscv64-unknown-elf-ld`) takes the same arguments, but must be recent: binutils 2.38
(Ubuntu 22.04's) rejects the objects LLVM builds for RV64IM, the library's included, on the `zmmul`
extension their `.riscv.attributes` name. `examples/c-guest` is a complete C and
C++ guest, built with both linkers in CI.

The crate it builds is generated in `~/.pico/lib` (`$PICO_LIB_CACHE`) and takes `pico-sdk` from
this CLI's release, or from the checkout at `$PICO_SOURCE`.

## Memory functions

`memcpy`, `memset` and `memcmp` (with `bcmp`, the same function) are the runtime's assembly
(`sdk/sdk/src/memcpy.s`, `memset.s`, `memcmp.s`), and every guest must link them rather than
another definition: a guest that links another runs correctly but slower. reth's ELF once kept
`compiler_builtins`' `memcpy` and retired 5 % more instructions, and nothing reported it.

**MEMCPY and MEMSET.** A `memcpy` or `memset` of 16 bytes or more is one ecall per 2048 bytes,
MEMCPY (`0x136`) or MEMSET (`0x137`): `a0` the destination, `a1` the source or the fill byte, `a2`
the byte count. The `MemoryCopy` chip proves the call in the chunk that runs it, a control row and
one row per destination dword, whatever the two addresses' offsets, instead of the 30 to 70
instructions the loop below takes per call; every read comes before every write, so the call is
`memmove`. On the EF p99 reth blocks this is about 9 % fewer cells. Shorter calls stay in the
assembly below.

**What they do.** Every load and store in them is naturally aligned. A misaligned access is
proven too ("Misaligned accesses" below), but copy loops of them put up to 1.1 million in one of
the reth guest's chunks, past the 2^19 a chunk holds, for about 1% fewer cells. Under 8 bytes they go one byte at a time. Otherwise `memcpy` and
`memset` align the destination, then move 8-byte words: `memcpy` 64 bytes a step when the source
is aligned too, and otherwise builds each word from the two aligned source words it straddles;
`memset` 64 bytes a step. The last 0 to 7 bytes take one `sw`, `sh` and `sb` at most. `memcmp`
compares 8-byte words when both pointers sit at the same offset within a word, and bytes
otherwise. On the EF p99 reth blocks they retire 6–9 % fewer instructions than the musl
`memcpy` / `memset` and `compiler_builtins`' byte-loop `memcmp` they replace.

**How they win.** They are in the same `global_asm!` as `_start`, so in the same object file,
and every link takes that object because `_start` is the entry point. Their definitions are
strong; `compiler_builtins`', which the guest build enables with `compiler-builtins-mem`, are
weak. So a Rust guest needs no linker flag, and a C guest needs no `--whole-archive`. A C library
linked into the guest that defines its own `memcpy` strongly fails the link with a duplicate
symbol rather than silently replacing Pico's; put `libpico_zkvm.a` before it on the command line,
so that its object is taken first and the C library's `memcpy` is never pulled in.

**The static library.** `cargo pico lib` builds without `compiler-builtins-mem`, and the runtime
adds `memmove` (compiler-builtins' algorithm, in C: `memmove.c`) and musl's `strlen` to the same
object, no slower than `compiler_builtins`' copies. `compiler_builtins`'
copies are hidden, and a C guest takes them in with the other builtins it needs; the linker would
then make the library's `memcpy` and `memset` hidden too, local symbols in the guest, which
zkevm-test-monitor's link check (`mem-link-*`) rejects.

**The check.** The runtime puts an alias on each, `__pico_memcpy` / `__pico_memset`, and
`cargo pico build` fails if the ELF's `memcpy` or `memset` is anywhere but at its alias. An ELF
without a symbol table, or built with a `pico-sdk` from before the aliases, cannot be checked and
only gets a warning.

**The tests.** `vm/examples/patch-testing/guests/memory-functions` checks `memcpy`, `memset`,
`memcmp`, `bcmp` and `memmove` (`compiler_builtins`') against byte-by-byte references at every
source and destination alignment, lengths 0 to 40 and longer ones around the 16-, 32- and 64-byte
steps, `memmove` over overlapping ranges both ways, and `memcmp` / `bcmp` on equal ranges and on
ranges that first differ at the start, the middle or the end.
`sdk/prover/src/tests/memory_functions.rs` runs it, and also requires the run to make no
misaligned access; the guest is built without misaligned word accesses for that. Its input is one
`bool`: `false` is that run. `true` makes the `memcpy`, `memset` and `memmove` calls alone, at 16,
23, 64 and 257 bytes, every one a MEMCPY or MEMSET ecall, at every alignment, and checks nothing:
`sdk/prover/src/tests/precompiles.rs` proves it, small enough for a 16 GiB host.

**Cycle counts.** With cycle tracking on (`EmulatorOpts::cycle_tracker`), the emulator counts the
instructions run inside `memcpy`, `memset`, `memmove`, `memcmp`, `bcmp` and `strlen`, and reports
them in `EmulationReport::cycle_tracker` under the function's name, beside the guest's own
`cycle-tracker-start` / `-end` spans. The ranges come from the ELF's symbol table (profiling only:
the program is the segments), so a stripped ELF reports none, and a function whose work is done by
helpers with other names, such as `compiler_builtins`' `memmove` in a Rust guest, counts only its
own instructions. The memory-function test guest runs 4.3 M cycles in `memcpy`, 2.9 M in `memset`
and 8.8 M in `memcmp` out of 70 M.

## Math functions

A guest has the math functions `compiler_builtins` carries, the ones the Rust standard library
calls: `sin`, `pow`, `lgamma_r` and the like. `pico-sdk`'s `libm` feature, off by default, exports
C math functions implemented with the `libm` crate, under their C names and with their libc
prototypes (`sdk/sdk/src/libm.rs`), so that code calling a function `compiler_builtins` does not
carry, such as `frexp`, `modf`, `sincos` or `remquo`, still links: C code linked into a Rust
guest, for one. Where both define a symbol, as for `lgamma_r`, the feature's definition is the one
linked.

`cargo pico lib` builds the static library without the feature. A C guest gets the functions
`compiler_builtins` carries from it, and the others from its own C library.

**The test.** `vm/examples/patch-testing/guests/math-functions` calls the ten that return a second
value through a pointer, `frexp`, `modf`, `sincos`, `remquo`, `lgamma_r` and their `f32` forms, by
their libc prototypes, and checks the value returned and the value written.
`sdk/prover/src/tests/math_functions.rs` runs it.

## Misaligned accesses

A load or store whose address is not a multiple of its width runs (Zicclsm), and `cargo pico
build` compiles guests with `-C target-feature=+unaligned-scalar-mem`, so the compiler reads and
writes a whole word where it would otherwise put the value together a byte at a time: a 32-byte
hash at an odd offset in RLP, a `U256` swapped on the EVM stack, a small `memcpy` it inlines. The
reth guest of the EF p99 benchmark runs about 19% fewer instructions with it, and its chunks have
13–15% fewer cells. rustc warns that the feature is unstable; it is LLVM's. From toolchain
`pico-4e34c34` the target spec carries it too, so the prebuilt `std` is compiled with it; the flag
stays for older toolchains, and `cargo pico build` warns when the installed toolchain is not the
one `cargo pico install` installs.

Each misaligned access is a row of the `MemoryUnaligned` chip. A CPU chunk proves its accesses at
the smallest of 2^10, 2^16, 2^17, 2^18 and 2^19 rows that holds them (`MLE_MEMORY_UNALIGNED_LOG_HEIGHTS`),
and the chunk split closes a chunk at 2^19 of them. The reth guest makes 65,000–95,000 a chunk at
the median and 326,000 at most.

To build without it, pass `--rustflags="-C target-feature=-unaligned-scalar-mem"` (with the `=`:
the value starts with a hyphen): it comes after the default, and the last setting of a feature
wins. The prebuilt `std` of that toolchain has it built in, so with it off `cargo pico build`
builds `std` from source (`-Z build-std`) and says so. A guest built so makes next to no misaligned
accesses and proves them at 2^10.

## Memory layout

| address | region |
|---|---|
| `0x0000_0000`–`0x0001_0000` | unusable: no access below `2^16` is provable, and one ends the run (`NullAccess`). The registers' event addresses, `[0, 32)`, are not guest memory and do not count as using it |
| `0x0020_0800` | code, which a store may not touch (`StoreToCode`), then read-only data, then `.data` / `.bss` |
| `_heap_start` | heap, growing up: the first 16-byte-aligned address after `.bss` |
| `_heap_end` = `0x777f_0000` | stack guard, 64 KiB: an access ends the run (`StackOverflow`) |
| `0x7780_0000` | stack, 8 MiB, growing down |
| `0x7800_0000` | `_stack_top`, the end of guest memory |

Every address stays below `0x7800_0000` so that it is a single KoalaBear element (the prime is
`0x7f00_0001`).

The values have one definition, `vm/src/primitives/layout.rs`, used by the emulator and the ELF
loader. The linker script carries its own copy, and `layout::tests::pico_ld_matches_this_layout`
fails if the two differ.

**The stack size is fixed**, the same for every program, so a check of the guard needs no
per-program input. 8 MiB is about 160 times the deepest stack reth reaches (51 KiB, on blocks
17106222, 18884864, 24004465, 24005809 and 24600825); its heap peaks at 32 MiB on 24600825.

## Heap

A Rust guest allocates through `pico_sdk::heap::SimpleAlloc`, which `pico_sdk::entrypoint!`
registers, as the static library does for its own Rust code. New memory comes from one bump
pointer, between `_heap_start` and `_heap_end`, which only moves up and which `sbrk` moves too. A
freed block goes on a free list, and a later request of its size takes it from there:

- Up to 1 KiB, a request takes a block of its size rounded up to 8 bytes, and up to 1 MiB one of
  the next of four sizes an octave (1280, 1536, 1792, 2048, 2560, ...): it wastes less than a
  fifth of the block. Each size has a list, and the block freed last is taken first.
- Above 1 MiB, a block keeps its own size, on one list. A request takes the smallest that holds
  it, and what is left over goes back on the lists.
- With no block listed, a request takes new memory; with the heap used up, it splits a block of a
  larger size. Only then does the run end as `OutOfMemory`.
- `realloc` keeps the block when the new size takes the same one, gives back the tail when it
  shrinks, and grows the block in place when it is the last the bump pointer handed out.

So, hints aside (below), the heap runs out when what a guest holds at once does not fit in it, not
when everything it has ever allocated does not. A guest that registers no allocator of its own
gets std's for the zkVM target, which takes every block from `sys_alloc_aligned`, in the sizes
above, and frees none. A C library's `malloc` keeps its own heap, which grows through `sbrk`.

**A hint lands in new memory.** `HINT_READ` writes a hint as the initial value of the memory it
lands in, and fails the run (`InvalidHintRead`) if that memory was written before, as a freed
block was. So `syscall_hint_read` lands the hint in new memory of its own, from
`sys_alloc_aligned`, copies it to the destination it was given and frees the landing block: it
takes any destination, as a `read_vec` of an older `pico-patch-libs` needs, which reads into a
block of the global allocator (a patched crate that pins the library from before
`syscall_hint_read_new` reads its hints through one; the curve crates `pico-sdk` links do not).
`syscall_hint_read_new` lands a hint where it is told, which must be new memory from
`sys_alloc_aligned`; `read_vec` and `read_input` read so, without the copy. A block from
`sys_alloc_aligned` is as large as the allocator makes one for the same request, so `read_vec`'s
vector, once dropped, goes on a list like any other block. That needs `SimpleAlloc` as the global
allocator, or std's, which frees nothing: a guest that registers another must not use `read_vec`
or `pico_sdk::io::read`, whose dropped buffer would hand that allocator a block it did not make,
nor what reads its hints with `read_vec`: the patched curve crates `pico-sdk` links, and the
`zkvm_*` accelerators built on them.

Every hint takes new memory, so all the hints a guest reads must fit in the heap together, though
a hint's block, once freed, can serve any request that is not another hint. An empty hint takes
none. With a global allocator other than
`SimpleAlloc`, std's included, nothing takes a block back from the lists, so the landing blocks of
`syscall_hint_read` are not used again.

**Memory nothing has written has no value the proof fixes.** Outside the program image, which
includes `.bss`, a word's first value is the prover's to choose (a hint's is), so a guest must not
read memory it has not written. The allocator writes a free block's link when the block is freed,
and `alloc_zeroed` writes its zeros.

## ELF loading

The loader (`vm/src/compiler/riscv/disassembler/elf.rs`) takes the image from the `PT_LOAD`
segments alone, never the section headers, and rejects an ELF before anything runs or is proved
unless (zkevm-standards: ELF loading and validation):

- it is ELF64, little-endian, `EM_RISCV`, `ET_EXEC`;
- every segment is 4-aligned, at or above `0x0001_0000`, inside guest memory, and segments do not
  overlap and are in ascending address order;
- no segment is both writable and executable (W^X);
- every executable segment is `PF_X | PF_R` (below);
- the executable segments form one gapless run, ascending: together they are the instruction
  table, which indexes an instruction by its distance from the first one;
- `e_entry` is 4-aligned and inside that run.

**Permission model: execute-and-read.** Pico accepts executable segments flagged `PF_X | PF_R`
and rejects execute-only (`PF_X` alone) ones. Code bytes are in the memory image, so a load from
an executable segment returns the byte that executes there, and read-only data may share the
segment with code. `pico.ld` gives code its own `R X` segment and read-only data a separate `R`
one anyway.

## `_start`

1. Sets `gp` (`__global_pointer$`) and `sp` (`_stack_top`).
2. Initialises IO: the public-values hasher and the deferred-proof digest.
3. Runs `.preinit_array` and `.init_array`: C++ static constructors.
4. Calls `int main(void)`.
5. Runs the `atexit` / `__cxa_atexit` handlers, latest first: C++'s static destructors.
6. Runs `.fini_array` in reverse.
7. Halts with `main`'s return value.

The loader zeroes `.bss`; `_start` does not.

A Rust guest declares its entry function with `pico_sdk::entrypoint!`. It may return `()`, which
is success, or an `i32` exit code.

## IO: `read_input` and `write_output`

The runtime exports the zkevm-standards IO interface (`zkvm_io.h`) with C ABI, from
`sdk/sdk/src/zkvm_io.rs`.

| | guest | host (`pico_prover`) |
|---|---|---|
| input | `read_input(&ptr, &size)`, or `pico_sdk::io::input()` in Rust | `Stdin::from_input(block)` |
| output | `write_output(ptr, size)`, or `pico_sdk::io::commit_bytes` | `Execution::committed_bytes`, `Proof::committed()` |

- **The input is one block, handed over unchanged:** no length prefix, no encoding. On the host
  it is one element of the input stream.
- **The first `read_input` call reads it.** It reads the next element into new memory from the
  heap's bump pointer (see [Heap](#heap)), and every later call returns the same pointer and
  length.
- **`_start` does not read it.** A guest that never calls `read_input` keeps its stream intact:
  a Rust guest on `pico_sdk::io::read_vec` reads from the first element as before.
- **The input can be as large as the heap left when `read_input` first runs.**
- **An empty input is still one element**, which `read_input` returns with size 0. A run with no
  element left fails at `read_input` (`InsufficientInput`).
- **The output is the concatenation of every `write_output` call.** `write_output` writes to the
  public-values descriptor, so the bytes go into the SHA-256 that `_start` commits at the halt,
  and the proof binds them. `write_output(NULL, 0)` writes nothing.

## Exit codes and abnormal termination

`main` returns a C `int`; the halt takes it as a 32-bit value. Zero is success. Anything else
ends the run abnormally, and no proof of it verifies: Pico is a Type 1 zkVM under the
zkevm-standards termination semantics.

The host sees the 32-bit two's complement of the value, so the full `int` range survives:
`return 256` arrives as 256, and `return -1` as `4294967295`.

Every abnormal end reaches the host as one error, `EmulationError::AbnormalTermination`: a
reason and an exit code. Guest halts and faults the emulator detects both report through it, the
same way in the interpreter and the AOT emulator:

| what happened | reason | exit code |
|---|---|---|
| `main` returned non-zero, or `syscall_halt(n)` | `Exit` | `n` |
| Rust panic | `Panic` | 101, as a panicking Rust process exits |
| C `abort()`, or a failed `assert()` | `Abort` | 134 (128 + SIGABRT) |
| heap exhausted | `OutOfMemory` | 134 (128 + SIGABRT) |
| `unimp`, which is also what Rust's `std::process::abort` and a panic with a non-string payload end in | `IllegalInstruction { pc }` | 132 (128 + SIGILL) |
| `ebreak` | `Breakpoint { pc }` | 133 (128 + SIGTRAP) |
| a load or store below `0x1_0000`, as through a null pointer | `NullAccess { opcode, addr }` | 139 (128 + SIGSEGV) |
| a load or store in the stack guard: the stack ran past its 8 MiB, or the heap past `_heap_end` | `StackOverflow { opcode, addr }` | 139 (128 + SIGSEGV) |
| a store into the code | `StoreToCode { opcode, addr }` | 139 (128 + SIGSEGV) |
| a load or store past the top of memory, `0x7800_0000` | `InvalidMemoryAccess { opcode, addr }` | 139 (128 + SIGSEGV) |
| a jump or taken branch to an address that is not 4-aligned (after `JALR` clears bit 0) | `MisalignedJumpTarget { pc, target }`, at the jump | 135 (128 + SIGBUS) |
| a jump or taken branch out of the program, 0 included, or running past its last instruction | `OutsideProgram { pc }` | 139 (128 + SIGSEGV) |

Faults the emulator detects take the code a native process gets for the same signal. An access
faults if any of its bytes lands in a forbidden range, and a syscall's access faults the same way,
with `ecall` as its opcode; a syscall that reads or writes nothing, such as an empty `WRITE`, may
pass any pointer. A run ends only at `HALT`: a jump to 0 is not one, and neither is running off
the end of the program. A misaligned target is never rounded down (zkevm-standards:
instruction-address-misaligned exception semantics). A runtime failure passes its reason to `HALT`
in `a1` (`error::halt_reason`); a guest's own non-zero exit leaves it `0`. The tags carry a prefix,
so whatever an older runtime left in `a1` reads as a plain `Exit`.

`cargo pico execute` exits with status 1 when the guest fails and 2 when the run cannot be
executed; `--exit-code-file <file>` writes the exit code in decimal (0 for a successful halt).

### What a proof says about termination

On the last real row of a CPU chunk, `next_pc == 0` if and only if the instruction
executes `HALT`. A chunk that continues must publish a nonzero next PC. Chunks without
CPU rows pass the PC through unchanged in recursion.

The circuit takes the exit code from `HALT`: the Ecall chip reduces the operand into the field
and binds it to the public `exit_code`. It first proves the operand canonical: a 32-bit value
below the KoalaBear modulus `p`. So an operand `v >= p` cannot pass for the exit code `v mod p`,
and `p` cannot pass for 0.

How much a verified proof says depends on what was verified:

| proof | what it binds | exit code |
|---|---|---|
| a raw `verify_riscv` bundle | each chunk is valid, and the chunks' cross-chunk events balance against the program's memory image. Nothing ties them into one run that started at the entry point and ended at `HALT`. | not checked |
| an SDK `Phase::Riscv` artifact | as the raw bundle | 0 in every chunk; anything else fails with `NonZeroExitCode`. |
| an SDK proof from `Phase::Combine` on | one whole run: starts at chunk 1, ends with `next_pc == 0` (a `HALT`), memory closed | 0 in every chunk, asserted in the circuit |

A caller that needs "this program ran to completion and succeeded" checks
`binds_complete_execution()`, true from `Phase::Combine` on, rather than comparing the phase
itself. A `Phase::Riscv` artifact and a raw bundle are chunk proofs, for pipelines that go on to
recurse.
