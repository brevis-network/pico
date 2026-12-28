//! Guests assembled here, for what no guest built on `pico-sdk` does. `pico-sdk`'s halt commits
//! both digests whole, in one chunk, once; the guests assembled here need not.

use pico_vm::primitives::layout::TEXT_START;

/// One step of an assembled guest.
pub(super) enum Step<'a> {
    /// `COMMIT_DEFERRED_PROOFS` for each `(word index, word)`. The emulator closes no chunk inside
    /// a run of these.
    CommitDeferred(&'a [(u32, u32)]),
    /// `COMMIT` for each `(word index, word)`, held in one chunk the same way.
    CommitOutput(&'a [(u32, u32)]),
    /// At least this many cycles of nothing.
    Spin(u32),
}

/// The eight ecalls that commit all of `digest`.
pub(super) fn whole(digest: [u32; 8]) -> [(u32, u32); 8] {
    std::array::from_fn(|i| (i as u32, digest[i]))
}

/// The ELF of a guest that takes `steps` and halts with exit code 0. It reads nothing, writes no
/// output, and makes no `verify_pico_proof` call.
pub(super) fn guest(steps: &[Step]) -> Vec<u8> {
    const T0: u32 = 5;
    const T1: u32 = 6;
    const A0: u32 = 10;
    const A1: u32 = 11;
    const ECALL: u32 = 0x73;
    const HALT: u32 = 0;
    const COMMIT: u32 = 0x10;
    const COMMIT_DEFERRED_PROOFS: u32 = 0x1a;
    let addi = |rd: u32, rs: u32, imm: i32| ((imm as u32) << 20) | (rs << 15) | (rd << 7) | 0x13;
    // `lui` and `addi`, for a value below 2^31 whose upper part rounds up to less than that.
    let load = |rd: u32, value: u32| {
        assert!(value < 0x7fff_f800);
        let upper = value.wrapping_add(0x800) >> 12;
        let lower = value.wrapping_sub(upper << 12) as i32;
        [(upper << 12) | (rd << 7) | 0x37, addi(rd, rd, lower)]
    };

    let mut code = Vec::new();
    for step in steps {
        match step {
            Step::CommitDeferred(words) | Step::CommitOutput(words) => {
                let ecall = match step {
                    Step::CommitOutput(_) => COMMIT,
                    _ => COMMIT_DEFERRED_PROOFS,
                };
                for &(index, word) in *words {
                    code.push(addi(T0, 0, ecall as i32));
                    code.push(addi(A0, 0, index as i32));
                    code.extend(load(A1, word));
                    code.push(ECALL);
                }
            }
            Step::Spin(cycles) => {
                code.extend(load(T1, cycles.div_ceil(2)));
                code.push(addi(T1, T1, -1));
                // `bne t1, zero, -4`.
                code.push(0xfe03_1ee3);
            }
        }
    }
    code.extend([addi(T0, 0, HALT as i32), addi(A0, 0, 0), ECALL]);
    elf(&code)
}

/// `code` as an ELF with one segment, readable and executable, that starts at the entry point.
fn elf(code: &[u32]) -> Vec<u8> {
    const HEADER: usize = 64;
    const PROGRAM_HEADER: usize = 56;
    let at = TEXT_START;
    let size = (code.len() * 4) as u64;
    let mut out = Vec::new();
    // Magic, 64-bit, little-endian, version 1; then ET_EXEC, EM_RISCV, version 1.
    out.extend([0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend([2u16, 243].map(u16::to_le_bytes).concat());
    out.extend(1u32.to_le_bytes());
    // The entry point, the program headers' offset, no section headers, no flags.
    out.extend([at, HEADER as u64, 0].map(u64::to_le_bytes).concat());
    out.extend(0u32.to_le_bytes());
    let sizes = [HEADER as u16, PROGRAM_HEADER as u16, 1, 64, 0, 0];
    out.extend(sizes.map(u16::to_le_bytes).concat());
    assert_eq!(out.len(), HEADER);
    // PT_LOAD, PF_R | PF_X; offset, virtual and physical address, file and memory size, alignment.
    out.extend([1u32, 5].map(u32::to_le_bytes).concat());
    let offset = (HEADER + PROGRAM_HEADER) as u64;
    out.extend(
        [offset, at, at, size, size, 4]
            .map(u64::to_le_bytes)
            .concat(),
    );
    out.extend(code.iter().flat_map(|word| word.to_le_bytes()));
    out
}
