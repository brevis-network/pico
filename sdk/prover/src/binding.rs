//! Binding the guest's committed bytes to the proof that attests to them.
//!
//! A proof commits to `committed_value_digest`, the SHA-256 the guest accumulated over everything
//! it wrote to the public-values file descriptor. It does **not** commit to the bytes themselves,
//! so bytes stored beside a proof prove nothing about it until this module rehashes them.

use std::borrow::Borrow;

use pico_mle_core::p3_field::{PrimeCharacteristicRing, PrimeField32};
use pico_verifier::public_values;
use pico_vm::{
    chips::chips::{riscv_ecall::traces::commit_tally, riscv_memory::event::MemoryRecordEnum},
    compiler::word::Word,
    emulator::{
        recursion::public_values::RECURSION_PUBLIC_VALUES_COL_MAP,
        riscv::{public_values::PublicValues, record::EmulationRecord, syscalls::SyscallCode},
    },
    mle::machine::riscv::air_id,
    primitives::{
        consts::{DIGEST_SIZE, PV_DIGEST_NUM_WORDS, RISCV_NUM_PVS, WORD_SIZE},
        hash_deferred_proof,
    },
};

use crate::{
    error::ProveError,
    phase::Phase,
    types::{InnerProof, Kb},
};

/// SHA-256 is 32 bytes; the AIR carries them one byte per field element.
const DIGEST_BYTES: usize = PV_DIGEST_NUM_WORDS * WORD_SIZE;

/// Read the digest out of a public-value vector at `indices`, each element holding one byte.
fn digest_at(
    pvs: &[Kb],
    indices: impl Iterator<Item = usize>,
    phase: Phase,
) -> Result<[u8; 32], ProveError> {
    let mut out = [0u8; DIGEST_BYTES];
    for (slot, index) in out.iter_mut().zip(indices) {
        let raw = pvs
            .get(index)
            .ok_or_else(|| ProveError::verification(phase, "public values too short for a digest"))?
            .as_canonical_u32();
        *slot = u8::try_from(raw).map_err(|_| {
            ProveError::verification(phase, format!("digest limb {index} is {raw}, not a byte"))
        })?;
    }
    Ok(out)
}

/// Fold one more proof's digest into what a set of proofs attests to.
///
/// A proof covering only chunks before the guest's COMMIT ecalls carries zero. Among RISC-V chunk
/// proofs, every chunk from the committing one on carries the final digest; among recursion proofs,
/// only the one covering the committing chunk does, since the convert leaf takes the digest only
/// from the chunk that committed all eight words and the merge sums. Either way a set is read by
/// taking the nonzero copies and requiring them to agree. Taking any one proof's copy would read
/// zero on a run whose first chunk precedes the commit.
fn agree(seen: [u8; 32], next: [u8; 32], phase: Phase) -> Result<[u8; 32], ProveError> {
    const ZERO: [u8; 32] = [0u8; 32];
    match (seen, next) {
        (_, ZERO) => Ok(seen),
        (ZERO, _) => Ok(next),
        _ if seen == next => Ok(seen),
        _ => Err(ProveError::verification(
            phase,
            "proofs disagree on committed_value_digest",
        )),
    }
}

/// Give every record that carries a nonzero digest the run's final one.
///
/// The guest's COMMIT ecalls write the digest one word per call. The emulator holds the chunk cut
/// while a run of them is in flight, but a chunk that reaches its clk ceiling first is still cut
/// between two of them, leaving the earlier record a partial digest that [`agree`] would read as a
/// disagreement. Replacing it is sound: a chunk's constraints bind only the words committed inside
/// it, and those already equal the final digest's. Such a run still does not prove past the RISC-V
/// layer: the convert leaf takes a digest only from a chunk that ran all eight of its words.
pub(crate) fn backfill_final_digests(records: &mut [EmulationRecord]) {
    let Some(last) = records.last() else {
        return;
    };
    let committed = last.public_values.committed_value_digest;
    let deferred = last.public_values.deferred_proofs_digest;
    for pvs in records.iter_mut().map(|record| &mut record.public_values) {
        if pvs.committed_value_digest.iter().any(|&w| w != 0) {
            pvs.committed_value_digest = committed;
        }
        if pvs.deferred_proofs_digest.iter().any(|&w| w != 0) {
            pvs.deferred_proofs_digest = deferred;
        }
    }
}

/// Whether the guest ran the COMMIT ecall: some record carries a nonzero digest.
#[cfg(feature = "multi-field-transcript")]
pub(crate) fn commits(records: &[EmulationRecord]) -> bool {
    records.iter().any(|record| {
        record
            .public_values
            .committed_value_digest
            .iter()
            .any(|&w| w != 0)
    })
}

/// The deferred digest the guest wrote, word by word, with `COMMIT_DEFERRED_PROOFS`: the fold of
/// its `verify_pico_proof` claims, zero if it made none. Whether a proof binds it is
/// [`deferred_digest_committed`].
///
/// It is the last nonzero one a record holds, which is the emulator's own rule for carrying it
/// forward: a record after the chunk that wrote it holds it too when its public values are the
/// run's accumulated ones, and zero when they are its own, as a record handed on while the run
/// is still in flight can be.
pub(crate) fn deferred_digest_written(records: &[EmulationRecord]) -> [u32; DIGEST_SIZE] {
    records
        .iter()
        .rev()
        .map(|record| record.public_values.deferred_proofs_digest)
        .find(|digest| *digest != [0; DIGEST_SIZE])
        .unwrap_or([0; DIGEST_SIZE])
}

/// Whether some chunk of the run ran all eight `COMMIT_DEFERRED_PROOFS` words, which is what
/// makes a convert leaf take that chunk's deferred digest; from every other chunk it takes zero,
/// whatever the chunk's public values hold (`docs/deferred.md`, "The digest comes from one
/// chunk"). A guest that ends through `pico-sdk`'s halt always does, with the zero digest when it
/// claimed nothing; one that never does has a proof whose deferred digest is zero, so none of its
/// `verify_pico_proof` claims is checked.
///
/// The Ecall chip publishes, per chunk, the sum of `2^word_index` over its
/// `COMMIT_DEFERRED_PROOFS` ecalls as the low byte of the commit mask. It is read here from the
/// records' events, which is where proving takes it from.
pub(crate) fn deferred_digest_committed(records: &[EmulationRecord]) -> bool {
    records.iter().any(commits_deferred_digest)
}

/// Whether this chunk ran all eight `COMMIT_DEFERRED_PROOFS` words.
fn commits_deferred_digest(record: &EmulationRecord) -> bool {
    const ALL_EIGHT_WORDS: u32 = 0xFF;
    record.is_cpu_chunk && commit_tally(record).1 & ALL_EIGHT_WORDS == ALL_EIGHT_WORDS
}

/// [`commits`], [`deferred_digest_written`] and [`deferred_digest_committed`] of a run whose
/// records are seen one at a time, in order, and not kept.
#[cfg(any(feature = "cuda", test))]
#[derive(Default)]
pub(crate) struct Commits {
    /// Whether the guest committed its output.
    #[cfg(feature = "multi-field-transcript")]
    pub(crate) output: bool,
    /// The deferred digest the guest wrote.
    pub(crate) written: [u32; DIGEST_SIZE],
    /// Whether some chunk committed all of a deferred digest.
    pub(crate) deferred: bool,
    /// How many chunks committed all of a deferred digest other than zero.
    pub(crate) claiming_chunks: usize,
    /// Whether some chunk committed a digest that is not the one the run's public values hold for
    /// it: zeros after another, or, where every record carries the run's last digests
    /// (`ProverBuilder::serial_emulation`), one of two.
    pub(crate) mismatched: bool,
}

#[cfg(any(feature = "cuda", test))]
impl Commits {
    pub(crate) fn see(&mut self, record: &EmulationRecord) {
        #[cfg(feature = "multi-field-transcript")]
        {
            self.output |= commits(std::slice::from_ref(record));
        }
        let digest = record.public_values.deferred_proofs_digest;
        let committed = commits_deferred_digest(record);
        let matches = !record.is_cpu_chunk
            || pico_vm::emulator::riscv::commits::commits_match_public_values(record);
        self.mismatched |= !matches;
        self.deferred |= committed;
        if digest != [0; DIGEST_SIZE] {
            self.written = digest;
            self.claiming_chunks += usize::from(committed && matches);
        }
    }

    /// The digest of the claims the run committed; `None` for a run that committed none, the
    /// zero digest of a guest without claims among them.
    pub(crate) fn claims(&self) -> Option<[u32; DIGEST_SIZE]> {
        (self.deferred && self.written != [0; DIGEST_SIZE]).then_some(self.written)
    }
}

/// Whether `program` has a call site of the `VERIFY_PICO_PROOF` ecall as `pico-sdk` makes it: an
/// instruction that loads the syscall's number into `t0`, which is where an ecall takes it from.
///
/// `pico-sdk`'s wrapper loads this number so, and the linker drops the wrapper from a guest that
/// never calls `verify_pico_proof`: of the guests this repository ships, only the aggregator has
/// the instruction. So a program without it makes no claim through `pico-sdk`. The converse
/// does not hold: any `li t0, 27` counts as a site, whatever it is there for, and a guest that
/// puts the number in the register another way is not seen.
#[cfg(any(feature = "cuda", test))]
pub(crate) fn has_claim_site(program: &pico_vm::compiler::riscv::program::Program) -> bool {
    use pico_vm::compiler::riscv::opcode::Opcode;
    const T0: u8 = 5;
    program.instructions.iter().any(|instruction| {
        // `li t0, n` is `addi t0, zero, n`.
        instruction.opcode == Opcode::ADD
            && instruction.op_a == T0
            && !instruction.imm_b
            && instruction.op_b == 0
            && instruction.imm_c
            && instruction.op_c == SyscallCode::VERIFY_PICO_PROOF as u64
    })
}

/// One `verify_pico_proof` claim: a program, and the SHA-256 of the bytes it committed. Also what
/// a sub-proof attests to, which is the claim it backs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Claim {
    /// The program's id, each word reduced into the field as the chain's hash reduces it.
    pub(crate) program: [u32; DIGEST_SIZE],
    pub(crate) output_digest: [u8; DIGEST_BYTES],
}

/// The digest a guest that makes `claims`, in that order, folds them into: the chain the
/// deferred nodes build over sub-proofs that back them.
pub(crate) fn fold_claims(claims: &[Claim]) -> [u32; DIGEST_SIZE] {
    claims
        .iter()
        .fold([Kb::ZERO; DIGEST_SIZE], |digest, claim| {
            hash_deferred_proof(
                &digest,
                &claim.program.map(Kb::from_u32),
                &claim.output_digest.map(Kb::from_u8),
            )
        })
        .map(|x| x.as_canonical_u32())
}

/// The claims the guest made, in the order it made them, read off the run's records; `None` if
/// they cannot be read. **A reading, not a fact**: a caller holds its fold against the digest
/// the guest committed before it says anything about a claim ([`fold_claims`]).
///
/// `verify_pico_proof` makes one `VERIFY_PICO_PROOF` ecall, whose two operands point at the
/// program id (eight words) and the output digest (32 bytes), and then reads both to fold them
/// into its digest. The emulator records nothing of the call but the ecall itself, so the two
/// arrays are read here from the memory accesses that follow it: the first access to a dword
/// after the ecall holds what the dword was when the ecall ran. A guest that makes its claims
/// another way than through `pico-sdk` may read them otherwise, and then this returns `None` or
/// claims whose fold is not its digest.
pub(crate) fn guest_claims(records: &[EmulationRecord]) -> Option<Vec<Claim>> {
    // The guest reads its arrays at once; a claim not read within this many loads and stores of
    // its ecall is not read the way `pico-sdk` reads it.
    const MOST_ACCESSES: usize = 1 << 14;
    // Every operand here is the guest's, the number of ecalls included, so the whole reading is
    // bounded too: a guest that makes its claims through `pico-sdk` spends some tens of accesses
    // on each, and one that makes a run of ecalls it never reads is not worth an hour of this.
    const MOST_ACCESSES_IN_ALL: usize = 1 << 24;
    let chunks: Vec<&EmulationRecord> = records.iter().filter(|r| r.is_cpu_chunk).collect();
    let mut claims = Vec::new();
    let mut accesses_in_all = 0;
    for (at, chunk) in chunks.iter().enumerate() {
        let ecalls = chunk.cpu_steps().ecalls();
        for index in 0..ecalls.len() {
            let Some(MemoryRecordEnum::Write(code)) = ecalls.records(index).a else {
                return None;
            };
            if (code.prev_value & 0xFF) as u32 != SyscallCode::VERIFY_PICO_PROOF.syscall_id() {
                continue;
            }
            let ecall = ecalls.get(index);
            let regions = [ecall.b, ecall.c];
            // The dwords the two arrays lie in, each with its content once an access gives it.
            let mut dwords = std::collections::BTreeMap::new();
            for start in regions {
                dwords.extend(region_dwords(start)?.map(|dword| (dword, None)));
            }
            let mut unread = dwords.len();
            let mut accesses = 0;
            'chunks: for (later, chunk) in chunks[at..].iter().enumerate() {
                let memory = chunk.cpu_steps().memory();
                // The first load or store after the ecall; in a later chunk, the first of all.
                let first = if later == 0 {
                    let (mut low, mut high) = (0, memory.len());
                    while low < high {
                        let middle = low + (high - low) / 2;
                        if memory.get(middle).clk > ecall.clk {
                            high = middle;
                        } else {
                            low = middle + 1;
                        }
                    }
                    low
                } else {
                    0
                };
                for step in first..memory.len() {
                    if unread == 0 || accesses == MOST_ACCESSES {
                        break 'chunks;
                    }
                    if accesses_in_all == MOST_ACCESSES_IN_ALL {
                        return None;
                    }
                    accesses += 1;
                    accesses_in_all += 1;
                    let event = memory.get(step);
                    let dword = event.b.wrapping_add(event.c) & !(DWORD - 1);
                    let Some(content) = dwords.get_mut(&dword) else {
                        continue;
                    };
                    if content.is_some() {
                        continue;
                    }
                    // What the dword held before this access: a load's value, a store's old one.
                    *content = Some(match memory.records(step).memory? {
                        MemoryRecordEnum::Read(read) => read.value,
                        MemoryRecordEnum::Write(write) => write.prev_value,
                    });
                    unread -= 1;
                }
            }
            if unread != 0 {
                return None;
            }
            // `region_dwords` held both arrays inside the address space, so no address below
            // overflows, and every dword an address lies in is among the ones read.
            let region = |start: u64| -> [u8; DIGEST_BYTES] {
                std::array::from_fn(|i| {
                    let address = start + i as u64;
                    let dword = dwords[&(address & !(DWORD - 1))].expect("every dword was read");
                    dword.to_le_bytes()[(address % DWORD) as usize]
                })
            };
            let [program, output_digest] = regions.map(region);
            let (words, _) = program.as_chunks::<4>();
            claims.push(Claim {
                program: std::array::from_fn(|word| {
                    Kb::from_u32(u32::from_le_bytes(words[word])).as_canonical_u32()
                }),
                output_digest,
            });
        }
    }
    Some(claims)
}

/// A memory cell of the guest: eight bytes, at an address that is a multiple of eight.
const DWORD: u64 = 8;

/// The dwords the [`DIGEST_BYTES`] bytes from `start` lie in, in order; `None` if the array would
/// run past the end of the address space. `start` is a register of the guest's and can be any
/// value, so the last byte's address is formed with a check and the walk ends on its dword: a
/// walk that stepped past it would wrap to address zero and go on.
pub(crate) fn region_dwords(start: u64) -> Option<impl Iterator<Item = u64>> {
    let last = start.checked_add(DIGEST_BYTES as u64 - 1)? & !(DWORD - 1);
    Some((start & !(DWORD - 1)..=last).step_by(DWORD as usize))
}

/// What a deferred node requires of the root it verifies, read off that root's public values.
pub(crate) struct RootFacts {
    pub(crate) complete: bool,
    /// The program the root attests to.
    pub(crate) program: [u32; DIGEST_SIZE],
    /// The whitelist root the proof was made under; zero outside whitelist mode.
    pub(crate) vk_root: [u32; DIGEST_SIZE],
    /// The root's own deferred digest: non-zero when its guest claimed sub-proofs itself.
    pub(crate) deferred_proofs_digest: [u32; DIGEST_SIZE],
}

/// [`RootFacts`] of a recursion proof; `None` if it carries no recursion public values.
pub(crate) fn root_facts(pv_sets: &[Vec<Kb>]) -> Option<RootFacts> {
    let pvs = public_values::recursion_public_values(pv_sets).ok()?;
    let col = RECURSION_PUBLIC_VALUES_COL_MAP;
    let words = |at: [usize; DIGEST_SIZE]| at.map(|index| pvs[index].as_canonical_u32());
    Some(RootFacts {
        complete: pvs[col.flag_complete] == Kb::ONE,
        program: words(col.riscv_vk_digest),
        vk_root: words(col.vk_root),
        deferred_proofs_digest: words(col.deferred_proofs_digest),
    })
}

/// The AIRs `build_ctx` hands a copy of the chunk's RISC-V public values, besides the Global AIR,
/// which carries one in every chunk.
const RISCV_PV_AIRS: [usize; 4] = [
    air_id::CPU,
    air_id::ECALL,
    air_id::MEM_INIT,
    air_id::MEM_FINAL,
];

/// Refuse a RISC-V bundle any of whose chunks carries a non-zero exit code.
///
/// Every chunk, and every copy of the RISC-V public values in it, is read: which copies a chunk
/// carries depends on its shape, so no one copy stands for the run.
pub(crate) fn ensure_exit_code_zero<'a>(
    chunks: impl Iterator<Item = &'a [Vec<Kb>]>,
) -> Result<(), ProveError> {
    for (chunk, pv_sets) in chunks.enumerate() {
        let global = pv_sets
            .get(air_id::GLOBAL)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let others = RISCV_PV_AIRS
            .iter()
            .filter_map(|&id| pv_sets.get(id))
            .filter(|pvs| !pvs.is_empty())
            .map(Vec::as_slice);
        for copy in std::iter::once(global).chain(others) {
            let exit_code = exit_code_of(copy).ok_or_else(|| {
                ProveError::verification(
                    Phase::Riscv,
                    format!("chunk {chunk}: a copy of the RISC-V public values has no exit code"),
                )
            })?;
            if exit_code != 0 {
                return Err(ProveError::NonZeroExitCode { chunk, exit_code });
            }
        }
    }
    Ok(())
}

/// `exit_code`, read through the VM's own public-value layout; `None` if `copy` is shorter than it.
fn exit_code_of(copy: &[Kb]) -> Option<u32> {
    let pvs: &PublicValues<Word<Kb>, Kb> = copy.get(..RISCV_NUM_PVS)?.borrow();
    Some(pvs.exit_code.as_canonical_u32())
}

/// Each proof's public-value sets, the form every check here reads.
pub(crate) fn public_values(proofs: &[InnerProof]) -> impl Iterator<Item = &[Vec<Kb>]> {
    proofs.iter().map(|p| p.public_values.as_slice())
}

/// The digest a RISC-V chunk bundle attests to.
pub(crate) fn riscv_committed_digest(chunks: &[InnerProof]) -> Result<[u8; 32], ProveError> {
    riscv_committed_digest_over(public_values(chunks))
}

/// The digest a RISC-V bundle attests to, read from the Ecall air's copy of the public values: it
/// is the one copy the digest is constrained in, the others (Cpu's among them) being free there.
/// Only chunks that executed instructions carry that air — a deferred-split record has no Ecall
/// trace, so its vector is empty and is passed over. An all-zero result means the guest never
/// committed.
fn riscv_committed_digest_over<'a>(
    chunks: impl Iterator<Item = &'a [Vec<Kb>]>,
) -> Result<[u8; 32], ProveError> {
    let mut found = [0u8; 32];
    let mut saw_ecall = false;
    for pv_sets in chunks {
        let Some(ecall) = pv_sets
            .get(air_id::ECALL)
            .filter(|pvs| pvs.len() >= DIGEST_BYTES)
        else {
            continue;
        };
        saw_ecall = true;
        found = agree(
            found,
            digest_at(ecall, 0..DIGEST_BYTES, Phase::Riscv)?,
            Phase::Riscv,
        )?;
    }
    if !saw_ecall {
        return Err(ProveError::verification(
            Phase::Riscv,
            "no chunk proof carries Ecall public values",
        ));
    }
    Ok(found)
}

/// The digest a set of recursion proofs attests to. See [`agree`]: reading `proofs[0]` would return
/// zero on any run whose halting chunk is not the first.
pub(crate) fn recursion_committed_digest_over<'a>(
    pv_sets: impl Iterator<Item = &'a [Vec<Kb>]>,
    phase: Phase,
) -> Result<[u8; 32], ProveError> {
    let mut found = [0u8; 32];
    for set in pv_sets {
        found = agree(found, recursion_committed_digest(set, phase)?, phase)?;
    }
    Ok(found)
}

/// The digest one recursion proof attests to.
pub(crate) fn recursion_committed_digest(
    pv_sets: &[Vec<Kb>],
    phase: Phase,
) -> Result<[u8; 32], ProveError> {
    let refused = |e: pico_verifier::VerifyError| ProveError::verification(phase, e.to_string());
    let pvs = public_values::recursion_public_values(pv_sets).map_err(refused)?;
    public_values::committed_value_digest(pvs).map_err(refused)
}

/// Output bytes [`rebind`] accepted against the digest a proof attests to. Only `rebind` makes
/// one, so a [`crate::Proof`] built from it cannot carry bytes its proof does not cover.
pub(crate) struct Bound {
    committed: Vec<u8>,
    digest: [u8; 32],
}

impl Bound {
    pub(crate) fn into_parts(self) -> (Vec<u8>, [u8; 32]) {
        (self.committed, self.digest)
    }
}

/// Accept `committed` as this proof's output, or reject it.
///
/// An all-zero digest is a guest that never ran the COMMIT ecall: it attests to no output, so the
/// only bytes it can be paired with are none.
pub(crate) fn rebind(committed: Vec<u8>, digest: [u8; 32]) -> Result<Bound, ProveError> {
    if public_values::committed_values_bound(&committed, &digest) {
        Ok(Bound { committed, digest })
    } else {
        Err(ProveError::CommittedValuesUnbound)
    }
}

/// The complete-root flag, read before anything expensive runs.
pub(crate) fn is_complete_root(pv_sets: &[Vec<Kb>]) -> bool {
    public_values::recursion_public_values(pv_sets)
        .is_ok_and(|pvs| pvs[public_values::RECURSION_PV_OFFSETS.flag_complete] == Kb::ONE)
}

#[cfg(test)]
mod tests {
    use pico_vm::{
        emulator::recursion::public_values::RECURSION_PUBLIC_VALUES_COL_MAP,
        primitives::consts::RECURSION_NUM_PVS,
    };
    use sha2::{Digest, Sha256};

    use super::*;

    #[test]
    fn rebinding_accepts_only_the_bytes_the_digest_covers() {
        let bytes = b"the guest wrote this".to_vec();
        let digest: [u8; 32] = Sha256::digest(&bytes).into();

        rebind(bytes.clone(), digest).expect("honest bytes must bind");

        let mut forged = bytes.clone();
        forged[0] ^= 1;
        assert!(matches!(
            rebind(forged, digest),
            Err(ProveError::CommittedValuesUnbound)
        ));
        assert!(matches!(
            rebind(Vec::new(), digest),
            Err(ProveError::CommittedValuesUnbound)
        ));
    }

    /// The fold takes the nonzero copies whatever order they arrive in, and refuses a set whose
    /// nonzero copies disagree.
    #[test]
    fn the_fold_reads_the_only_chunk_that_carries_the_digest() {
        let zero = [0u8; 32];
        let a: [u8; 32] = Sha256::digest(b"a").into();
        let b: [u8; 32] = Sha256::digest(b"b").into();

        let p = Phase::Convert;
        assert_eq!(
            agree(zero, a, p).unwrap(),
            a,
            "the halting chunk arrived last"
        );
        assert_eq!(agree(a, zero, p).unwrap(), a, "it arrived first");
        assert_eq!(agree(a, a, p).unwrap(), a);
        assert_eq!(agree(zero, zero, p).unwrap(), zero, "nothing was committed");
        assert!(matches!(
            agree(a, b, p),
            Err(ProveError::Verification {
                phase: Phase::Convert,
                ..
            })
        ));
    }

    /// A guest that never committed attests to nothing, and bytes cannot be attached to it.
    #[test]
    fn a_zero_digest_admits_no_bytes() {
        rebind(Vec::new(), [0u8; 32]).expect("no output, no bytes");
        assert!(matches!(
            rebind(b"forged".to_vec(), [0u8; 32]),
            Err(ProveError::CommittedValuesUnbound)
        ));
    }

    /// The digest is read from the Ecall copy, the one it is constrained in: a Cpu copy carrying
    /// a different digest does not move it.
    #[test]
    fn the_riscv_digest_is_read_from_the_ecall_copy() {
        let honest: [u8; 32] = Sha256::digest(b"honest").into();
        let forged: [u8; 32] = Sha256::digest(b"forged").into();
        let with_digest = |d: [u8; 32]| -> Vec<Kb> {
            let mut pvs = vec![Kb::ZERO; RISCV_NUM_PVS];
            for (slot, byte) in pvs.iter_mut().zip(d) {
                *slot = Kb::from_u8(byte);
            }
            pvs
        };
        let mut sets = vec![Vec::new(); air_id::ECALL + 1];
        sets[air_id::CPU] = with_digest(forged);
        sets[air_id::ECALL] = with_digest(honest);
        assert_eq!(
            riscv_committed_digest_over([sets.as_slice()].into_iter()).unwrap(),
            honest
        );

        let no_ecall = vec![Vec::new(); air_id::ECALL + 1];
        assert!(riscv_committed_digest_over([no_ecall.as_slice()].into_iter()).is_err());
    }

    /// A chunk's RISC-V public values with `exit_code` set, as the VM writes them.
    fn riscv_pvs(exit_code: u32) -> Vec<Kb> {
        PublicValues::<u32, u32> {
            exit_code,
            ..Default::default()
        }
        .to_vec()
    }

    /// A chunk that ran the CPU and an ecall, each copy with its own exit code.
    fn cpu_chunk(global: u32, cpu: u32, ecall: u32) -> Vec<Vec<Kb>> {
        let mut sets = vec![Vec::new(); air_id::ECALL + 1];
        sets[air_id::GLOBAL] = riscv_pvs(global);
        sets[air_id::CPU] = riscv_pvs(cpu)[..RISCV_NUM_PVS].to_vec();
        sets[air_id::ECALL] = riscv_pvs(ecall)[..RISCV_NUM_PVS].to_vec();
        sets
    }

    /// A chunk with no CPU rows: memory finalization only.
    fn memory_chunk(global: u32, finalize: u32) -> Vec<Vec<Kb>> {
        let mut sets = vec![Vec::new(); air_id::GLOBAL + 1];
        sets[air_id::GLOBAL] = riscv_pvs(global);
        sets[air_id::MEM_FINAL] = riscv_pvs(finalize);
        sets
    }

    fn check(chunks: &[Vec<Vec<Kb>>]) -> Result<(), ProveError> {
        ensure_exit_code_zero(chunks.iter().map(Vec::as_slice))
    }

    #[test]
    fn a_run_whose_every_chunk_exits_zero_is_accepted() {
        check(&[cpu_chunk(0, 0, 0), cpu_chunk(0, 0, 0), memory_chunk(0, 0)])
            .expect("every copy of every chunk says 0");
    }

    /// Refused whichever copy says so, including one that disagrees with the other two.
    #[test]
    fn a_non_zero_exit_on_the_halting_chunk_is_refused() {
        for (case, halting) in [
            ("every copy", cpu_chunk(3, 3, 3)),
            ("the ecall copy only", cpu_chunk(0, 0, 3)),
            ("the carrier only", cpu_chunk(3, 0, 0)),
        ] {
            let err = check(&[cpu_chunk(0, 0, 0), halting, memory_chunk(0, 0)]).expect_err(case);
            assert!(
                matches!(
                    err,
                    ProveError::NonZeroExitCode {
                        chunk: 1,
                        exit_code: 3
                    }
                ),
                "{case}: {err}"
            );
        }
    }

    /// A chunk with no CPU rows is checked too, copy by copy.
    #[test]
    fn a_non_zero_exit_on_a_chunk_without_cpu_rows_is_refused() {
        for (case, memory) in [
            ("both copies", memory_chunk(1, 1)),
            ("the carrier only", memory_chunk(1, 0)),
            ("the finalize copy only", memory_chunk(0, 1)),
        ] {
            let err = check(&[cpu_chunk(0, 0, 0), memory]).expect_err(case);
            assert!(
                matches!(
                    err,
                    ProveError::NonZeroExitCode {
                        chunk: 1,
                        exit_code: 1
                    }
                ),
                "{case}: {err}"
            );
        }
    }

    /// A chunk carrying no Global copy has no exit code to read, which is a refusal, not a pass.
    #[test]
    fn a_chunk_without_the_global_copy_is_refused() {
        let mut chunk = cpu_chunk(0, 0, 0);
        chunk[air_id::GLOBAL].clear();
        let err = check(&[chunk]).expect_err("no exit code to read");
        assert!(
            matches!(&err, ProveError::Verification { phase: Phase::Riscv, message } if message.starts_with("chunk 0:")),
            "{err}"
        );
    }

    #[test]
    fn the_complete_flag_is_read_from_the_recursion_public_values() {
        let one_set = |flag: Kb| {
            let mut pvs = vec![Kb::ZERO; RECURSION_NUM_PVS];
            pvs[RECURSION_PUBLIC_VALUES_COL_MAP.flag_complete] = flag;
            vec![pvs]
        };

        assert!(is_complete_root(&one_set(Kb::ONE)));
        assert!(!is_complete_root(&one_set(Kb::ZERO)));
        assert!(!is_complete_root(&[]));
        assert!(
            !is_complete_root(&[vec![Kb::ONE; RECURSION_NUM_PVS - 1]]),
            "a set of another width is not the recursion layer's"
        );
    }

    /// A record left with a partial digest takes the final one, a record with none keeps none, and
    /// the deferred-proofs digest is treated alike.
    #[test]
    fn the_backfill_gives_every_committing_record_the_final_digests() {
        let digests = |committed: u32, deferred: u32| {
            let mut record = EmulationRecord::default();
            record.public_values.committed_value_digest = [committed; 8];
            record.public_values.deferred_proofs_digest = [deferred; 8];
            record
        };
        let mut records = vec![digests(1, 0), digests(0, 2), digests(3, 4)];
        backfill_final_digests(&mut records);
        let read: Vec<_> = records
            .iter()
            .map(|r| {
                let pvs = r.public_values;
                (pvs.committed_value_digest, pvs.deferred_proofs_digest)
            })
            .collect();
        assert_eq!(
            read,
            vec![([3; 8], [0; 8]), ([0; 8], [4; 8]), ([3; 8], [4; 8])]
        );

        backfill_final_digests(&mut []);
    }

    /// A recursion proof's digest is read from its recursion public values, a byte per element:
    /// the set of the wrong width is passed over, and a limb past a byte is refused.
    #[test]
    fn the_recursion_digest_is_read_byte_by_byte_from_the_recursion_public_values() {
        let digest: [u8; 32] = Sha256::digest(b"output").into();
        let with_digest = |bytes: [u32; 32]| {
            let mut pvs = vec![Kb::ZERO; RECURSION_NUM_PVS];
            let slots = RECURSION_PUBLIC_VALUES_COL_MAP
                .committed_value_digest
                .iter()
                .flat_map(|w| w.0);
            for (slot, byte) in slots.zip(bytes) {
                pvs[slot] = Kb::from_u32(byte);
            }
            vec![vec![Kb::ONE; RECURSION_NUM_PVS - 1], pvs]
        };
        let honest = with_digest(digest.map(u32::from));
        let p = Phase::Combine;

        assert_eq!(recursion_committed_digest(&honest, p).unwrap(), digest);
        let none = with_digest([0; 32]);
        assert_eq!(
            recursion_committed_digest_over([none.as_slice(), honest.as_slice()].into_iter(), p)
                .unwrap(),
            digest
        );

        let mut wide = digest.map(u32::from);
        wide[5] = 256;
        let err = recursion_committed_digest(&with_digest(wide), p).expect_err("not a byte");
        assert!(
            matches!(&err, ProveError::Verification { phase: Phase::Combine, message } if message.contains("not a byte")),
            "{err}"
        );
        assert!(recursion_committed_digest(&honest[..1], p).is_err());
    }

    /// The early refusal of a guest that never commits reads the emulated records.
    #[cfg(feature = "multi-field-transcript")]
    #[test]
    fn a_run_commits_when_any_record_carries_a_digest() {
        let mut records = vec![EmulationRecord::default(); 3];
        assert!(!commits(&records));
        records[1].public_values.committed_value_digest[5] = 1;
        assert!(commits(&records));
    }
}
