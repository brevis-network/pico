//! What a guest's commits of its two digests have to be for its run to be proved, read off the
//! run's records, chunk by chunk, ahead of the proving.

use std::fmt;

use p3_field::PrimeField32;
use p3_koala_bear::KoalaBear;

use crate::{
    chips::chips::riscv_ecall::traces::{commit_tally, EcallWords},
    emulator::riscv::{record::EmulationRecord, syscalls::SyscallCode},
};

/// How a guest committed its digests in a way that cannot be proved. Chunks count from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnprovableCommit {
    /// The chunk ran some of a digest's eight commit ecalls, and not each of them once.
    Partial { chunk: usize },
    /// The chunk commits a digest of zeros, and an earlier one committed the same digest other than
    /// zero, which the run's public values keep.
    ZeroAfterAnother { chunk: usize },
    /// The digest of the guest's claims is not the one its sub-proofs come to; `expected` is zero
    /// in a run without sub-proofs.
    OtherDigest {
        chunk: usize,
        committed: [u32; 8],
        expected: [u32; 8],
    },
    /// Two chunks each committed the digest of the guest's claims, and the root adds them up.
    Twice { chunks: [usize; 2] },
}

impl fmt::Display for UnprovableCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Partial { chunk } => write!(
                f,
                "chunk {chunk} commits a digest in part: a proof takes the output's digest, and \
                 the claims', from a chunk that commits all eight of its words"
            ),
            Self::ZeroAfterAnother { chunk } => write!(
                f,
                "chunk {chunk} commits a digest of zeros after an earlier chunk committed one that \
                 is not zero"
            ),
            Self::OtherDigest {
                chunk,
                committed,
                expected,
            } => write!(
                f,
                "chunk {chunk} commits the deferred digest {committed:?}, and the run's deferred \
                 nodes end on {expected:?}"
            ),
            Self::Twice {
                chunks: [first, second],
            } => write!(
                f,
                "chunks {first} and {second} each commit the deferred digest, and a proof takes it \
                 from one chunk"
            ),
        }
    }
}

/// Which of the guest's two digests a chunk committed, each in all eight words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DigestsCommitted {
    /// The output's, with `COMMIT`.
    pub output: bool,
    /// The `verify_pico_proof` claims', with `COMMIT_DEFERRED_PROOFS`.
    pub deferred: bool,
}

/// Reads a chunk's [`commit_tally`] as its convert leaf does (`ConvertVerifierCircuit`): `None` for
/// a tally the leaf does not accept, of a chunk that ran some of a digest's words and not each of
/// them once.
pub fn digests_committed((count, mask): (u32, u32)) -> Option<DigestsCommitted> {
    let (output, deferred) = match (count, mask) {
        (0, 0) => (false, false),
        (8, 0xFF00) => (true, false),
        (8, 0xFF) => (false, true),
        (16, 0xFFFF) => (true, true),
        _ => return None,
    };
    Some(DigestsCommitted { output, deferred })
}

/// Whether the words the chunk's COMMIT and COMMIT_DEFERRED_PROOFS ecalls passed are the ones its
/// public values hold at their indices, which the air requires on each of those rows. A run's
/// public values keep a digest other than zero in every later chunk, so a later chunk that commits
/// zeros does not hold its own words, and cannot be proved; except the first chunks of a pipeline
/// run, which are handed on with their own.
pub fn commits_match_public_values(record: &EmulationRecord) -> bool {
    let public = &record.public_values;
    record
        .cpu_steps()
        .ecalls()
        .par_record_runs(|records, others: &mut u32| {
            let words = EcallWords::of(records);
            let code = (words.code & 0xFF) as u32;
            let digest = if code == SyscallCode::COMMIT.syscall_id() {
                &public.committed_value_digest
            } else if code == SyscallCode::COMMIT_DEFERRED_PROOFS.syscall_id() {
                &public.deferred_proofs_digest
            } else {
                return;
            };
            let held = digest.get((words.b & 0xFFFF_FFFF) as usize);
            *others += u32::from(held != Some(&(words.c as u32)));
        })
        .into_iter()
        .all(|others| others == 0)
}

/// What a CPU chunk commits.
pub struct ChunkCommits {
    /// The chunk's [`commit_tally`].
    tally: (u32, u32),
    /// Whether the words it committed are the ones its public values hold
    /// ([`commits_match_public_values`]).
    matches_public_values: bool,
    /// The deferred digest in its public values, which counts only if the chunk committed all of
    /// it.
    deferred_digest: [u32; 8],
}

impl ChunkCommits {
    /// Reads them off the chunk's record.
    pub fn of(record: &EmulationRecord) -> Self {
        Self {
            tally: commit_tally(record),
            matches_public_values: commits_match_public_values(record),
            deferred_digest: record.public_values.deferred_proofs_digest,
        }
    }
}

/// Holds the commits of a run's chunks to what proving takes. The chunk's own proof takes a digest
/// whole, and as the chunk's public values hold it; the root adds the chunks' deferred digests up,
/// and closes only if they come to the digest the deferred nodes end on. The root takes any output.
///
/// A run that breaks one of these fails by the panic of a stage, which leaves the process unable to
/// prove. The GPU pipeline stops an embedded run instead at the chunk that shows it, before that
/// chunk is proved.
///
/// Stricter than the root in one case: deferred digests other than zero that add up to the expected
/// one. A guest that commits no deferred digest at all is not seen here: the caller has checked
/// that.
pub struct RunCommits {
    /// What the deferred nodes end on: zero in a run without sub-proofs.
    expected: [u32; 8],
    /// The first chunk seen to commit a deferred digest other than zero.
    committed: std::sync::Mutex<Option<usize>>,
}

impl RunCommits {
    pub fn new(expected: [KoalaBear; 8]) -> Self {
        Self {
            expected: expected.map(|word| word.as_canonical_u32()),
            committed: Default::default(),
        }
    }

    /// Takes in the commits of the run's CPU chunk `index`, which counts from 0.
    pub fn add(&self, index: usize, commits: ChunkCommits) -> Result<(), UnprovableCommit> {
        let chunk = index + 1;
        let Some(run) = digests_committed(commits.tally) else {
            return Err(UnprovableCommit::Partial { chunk });
        };
        if !commits.matches_public_values {
            return Err(UnprovableCommit::ZeroAfterAnother { chunk });
        }
        let digest = commits.deferred_digest;
        // Zero adds nothing at the root. It is what a guest without claims commits.
        if !run.deferred || digest == [0; 8] {
            return Ok(());
        }
        // The words as the guest passed them: the chunk's proof takes none that is not below the
        // field's order, so one that only reduces to the expected word is another word.
        if digest != self.expected {
            return Err(UnprovableCommit::OtherDigest {
                chunk,
                committed: digest,
                expected: self.expected,
            });
        }
        let mut committed = self.committed.lock().unwrap_or_else(|e| e.into_inner());
        match *committed {
            None => {
                *committed = Some(chunk);
                Ok(())
            }
            Some(other) => Err(UnprovableCommit::Twice {
                chunks: [other.min(chunk), other.max(chunk)],
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::chips::chips::riscv_ecall::traces::tests::{calls, history};

    const NONE: (u32, u32) = (0, 0);
    const OUTPUT: (u32, u32) = (8, 0xFF00);
    const DEFERRED: (u32, u32) = (8, 0xFF);
    const BOTH: (u32, u32) = (16, 0xFFFF);
    const ZERO: [u32; 8] = [0; 8];
    const W: [u32; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn with_sub_proofs() -> RunCommits {
        RunCommits::new(W.map(KoalaBear::from_u32))
    }

    fn without_sub_proofs() -> RunCommits {
        RunCommits::new(ZERO.map(KoalaBear::from_u32))
    }

    /// The commits of a chunk whose public values hold what it committed.
    fn commits(tally: (u32, u32), deferred_digest: [u32; 8]) -> ChunkCommits {
        ChunkCommits {
            tally,
            matches_public_values: true,
            deferred_digest,
        }
    }

    #[test]
    fn an_honest_run_goes_on() {
        // One chunk commits both digests, or each its own; chunks around them commit nothing,
        // whatever digest their public values carry.
        for (run, digest) in [(with_sub_proofs(), W), (without_sub_proofs(), ZERO)] {
            assert_eq!(run.add(0, commits(NONE, ZERO)), Ok(()));
            assert_eq!(run.add(2, commits(BOTH, digest)), Ok(()));
            assert_eq!(run.add(1, commits(NONE, digest)), Ok(()));
        }
        let split = with_sub_proofs();
        assert_eq!(split.add(3, commits(OUTPUT, W)), Ok(()));
        assert_eq!(split.add(4, commits(DEFERRED, W)), Ok(()));
    }

    /// The root adds the chunks' digests up, so a zero one beside the claims' changes nothing, in a
    /// chunk whose own public values hold it.
    #[test]
    fn a_zero_digest_beside_the_expected_one_goes_on() {
        for order in [[ZERO, W], [W, ZERO]] {
            let run = with_sub_proofs();
            for (chunk, digest) in order.into_iter().enumerate() {
                assert_eq!(run.add(chunk, commits(DEFERRED, digest)), Ok(()));
            }
        }
    }

    /// Of either digest: the chunk's public values hold the one committed before.
    #[test]
    fn a_zero_digest_the_public_values_do_not_hold_stops() {
        for tally in [OUTPUT, DEFERRED, BOTH] {
            for run in [with_sub_proofs(), without_sub_proofs()] {
                let commits = ChunkCommits {
                    matches_public_values: false,
                    ..commits(tally, W)
                };
                assert_eq!(
                    run.add(20, commits),
                    Err(UnprovableCommit::ZeroAfterAnother { chunk: 21 })
                );
            }
        }
    }

    #[test]
    fn the_expected_digest_twice_stops_at_the_second() {
        let run = with_sub_proofs();
        assert_eq!(run.add(5, commits(BOTH, W)), Ok(()));
        assert_eq!(
            run.add(3, commits(DEFERRED, W)),
            Err(UnprovableCommit::Twice { chunks: [4, 6] })
        );
    }

    #[test]
    fn another_digest_stops() {
        const P: u32 = KoalaBear::ORDER_U32;
        let mut other = W;
        other[7] += 1;
        // Words that reduce to the expected ones are not the expected ones.
        let mut unreduced = W;
        unreduced[0] += P;
        for committed in [other, unreduced] {
            assert_eq!(
                with_sub_proofs().add(1, commits(DEFERRED, committed)),
                Err(UnprovableCommit::OtherDigest {
                    chunk: 2,
                    committed,
                    expected: W
                })
            );
        }
        // Without sub-proofs any digest but zero is another one, one that reduces to zero with it.
        for committed in [W, [P, 0, 0, 0, 0, 0, 0, 0], [2 * P; 8]] {
            assert_eq!(
                without_sub_proofs().add(0, commits(BOTH, committed)),
                Err(UnprovableCommit::OtherDigest {
                    chunk: 1,
                    committed,
                    expected: ZERO
                })
            );
        }
    }

    #[test]
    fn a_digest_committed_in_part_stops() {
        for tally in [(7, 0x7F), (8, 0xFE), (15, 0xFF7F), (9, 0x1FF), (1, 0)] {
            for run in [with_sub_proofs(), without_sub_proofs()] {
                assert_eq!(
                    run.add(2, commits(tally, ZERO)),
                    Err(UnprovableCommit::Partial { chunk: 3 })
                );
            }
        }
    }

    /// The words of both digests are held to the public values, each at its index, and a chunk that
    /// commits nothing holds whatever they carry.
    #[test]
    fn a_zero_word_matches_only_where_the_public_values_hold_zero() {
        // Every call passes the word zero.
        let calls = calls();
        assert!(commits_match_public_values(&history(&calls)));
        let carried = |calls: &[(SyscallCode, u64)], output: bool| {
            let mut record = history(calls);
            let public = &mut record.public_values;
            let digest = if output {
                &mut public.committed_value_digest
            } else {
                &mut public.deferred_proofs_digest
            };
            digest[3] = 5;
            commits_match_public_values(&record)
        };
        assert!(!carried(&calls, true));
        assert!(!carried(&calls, false));
        assert!(!carried(&calls[..8], true));
        assert!(carried(&calls[..8], false));
        assert!(carried(&calls[..3], true));
        assert!(carried(&[], true));
    }

    /// Whole digests only: nothing is read of a part of one, or of two halves that add up to eight
    /// words.
    #[test]
    fn a_tally_is_read_as_the_convert_leaf_reads_it() {
        let calls = calls();
        let read = |calls: &[(SyscallCode, u64)]| digests_committed(commit_tally(&history(calls)));
        let whole = |output, deferred| Some(DigestsCommitted { output, deferred });
        assert_eq!(read(&calls), whole(true, true));
        assert_eq!(read(&calls[..8]), whole(true, false));
        assert_eq!(read(&calls[8..]), whole(false, true));
        assert_eq!(read(&[]), whole(false, false));
        assert_eq!(read(&calls[..7]), None);
        assert_eq!(read(&calls[4..12]), None);
        assert_eq!(digests_committed((8, 0xFE)), None);
    }
}
