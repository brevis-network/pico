//! Custom recursion programs: the public surface for a program that is not one of Pico's own
//! layers.
//!
//! Pico's layers (convert, combine, compress, embed) are built inside this module from the private
//! `Builder`. An application that aggregates its own proofs needs the same vocabulary for programs
//! of its own: verify child recursion proofs, compute on what they publish, publish a result.
//! [`ProgramBuilder`] is that vocabulary and nothing more. It carries no application rule: which
//! children a program takes, how their public values are combined and what is published are the
//! caller's, and so is any lowering from a format of the caller's own. It keeps one guard: a
//! program that never uses a verified child's program commitment is refused when it commits (see
//! [`ChildPublics::program`]).
//!
//! A value is an address ([`Addr`]) holding one base-field element; a [`BlockAddr`] holds a block
//! of `EXTENSION_DEGREE` lanes: one extension element, or the four lanes of a Poseidon2 state
//! block. A base value is the block whose other lanes are zero. Each method emits the recursion
//! instructions of the `Builder` method it names and nothing else, so memory multiplicities are
//! backfilled by [`ProgramBuilder::finish`] exactly as for Pico's own layers. Programs built here
//! are proved with the recursion machine like any other, and executed with
//! `machine::recursion::setup_for_custom_program` when they verify children.

use super::*;
use crate::compiler::recursion::types::{SelectInstr, SelectIo};

pub use crate::emulator::recursion::emulator::{BaseAluOpcode, ExtAluOpcode};

/// The address of a base-field value.
pub type Addr = u32;
/// The address of a block.
pub type BlockAddr = u32;

/// What a verified child publishes.
pub struct ChildPublics {
    /// Its recursion public values, one address per slot (`RECURSION_NUM_PVS`).
    pub public_values: Vec<Addr>,
    /// Its program: the merged preprocessed commitment the proof was verified against. A witness
    /// of the proof, not a constant: the program has to bind it (publish it, hash it into what it
    /// publishes, or assert it against a known commitment), or any program of the child's layout
    /// would do. [`ProgramBuilder::commit`] panics if a word of it was never read after the
    /// verification. That catches a forgotten binding; whether the reads bind is the caller's
    /// design.
    pub program: [Addr; DIGEST_SIZE],
}

/// A verified child's program commitment: each word's address and its read count when the
/// verification finished.
struct ChildProgram {
    child: usize,
    words: [(Addr, u32); DIGEST_SIZE],
}

/// Builds one custom recursion program.
pub struct ProgramBuilder<F> {
    b: Builder<F>,
    child_spans: Vec<(usize, usize)>,
    child_programs: Vec<ChildProgram>,
    committed: bool,
}

impl<F: PrimeField32 + TwoAdicField> Default for ProgramBuilder<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: PrimeField32 + TwoAdicField> ProgramBuilder<F> {
    pub fn new() -> Self {
        let mut b = Builder::<F>::new();
        b.addr_zero = b.init_constants();
        Self {
            b,
            child_spans: Vec::new(),
            child_programs: Vec::new(),
            committed: false,
        }
    }

    /// The constant zero.
    pub fn zero(&self) -> Addr {
        self.b.addr_zero
    }

    /// The constant one.
    pub fn one(&self) -> Addr {
        self.b.addr_one
    }

    /// Verify a child recursion proof of this layout, read from the witness stream. Children are
    /// verified in call order, which is the order their proofs are streamed in. Panics for a
    /// layout that is not a merged-preprocessed recursion proof publishing recursion public
    /// values: such a child would publish zeros. The returned public values are bound to the
    /// child's public-value digest.
    ///
    /// The child's vk pre-hash is the layout's, a constant of the program, as for a recursion
    /// child in whitelist mode (`verify_one_of_row`): a key of other heights or parameters is not
    /// read under this layout. The pre-hash covers the machine and its shape, not the child's
    /// program; that is the returned `program`, which the caller holds to what it expects.
    /// Children are verified before the public values are committed.
    pub fn verify_child(&mut self, layout: &RecursionVkLayout) -> ChildPublics {
        assert!(
            !self.committed,
            "children are verified before the public values are committed"
        );
        assert!(
            layout.merged_preprocessed_commit.is_some(),
            "a custom program's children are recursion (merged-preprocessed) proofs"
        );
        assert!(
            !layout.external_logup,
            "a custom program's children draw their own LogUp challenges"
        );
        assert!(
            layout
                .per_air
                .iter()
                .any(|a| a.is_present && a.num_public_values == RECURSION_NUM_PVS),
            "a custom program's children publish recursion public values"
        );
        if !self.child_spans.is_empty() {
            self.b.reset_sponge();
        }
        let start = self.b.instructions.len();
        let child = self.b.verify_one_of_row(layout);
        // The child's PublicValues AIR constrains its digest slots only; re-hash the other slots
        // and hold them to that digest, or a prover could claim public values the child never
        // published.
        self.b.assert_child_pv_digests(std::slice::from_ref(&child));
        self.child_spans.push((start, self.b.instructions.len()));
        let program = child.merged_commit.expect("checked above");
        self.child_programs.push(ChildProgram {
            child: self.child_spans.len() - 1,
            words: program.map(|a| (a, self.reads(a))),
        });
        ChildPublics {
            public_values: child.pv,
            program,
        }
    }

    /// `n` blocks read from the witness stream by one hint instruction. A hinted block is
    /// whatever the prover streams: nothing constrains it, its upper lanes included.
    ///
    /// The caller fills the stream for its own hints, in program order, and runs the program
    /// itself. `setup_for_custom_program` streams the children's proofs and nothing else, so it
    /// refuses a program that also takes hints of its own.
    pub fn hint(&mut self, n: usize) -> Vec<BlockAddr> {
        self.b.hint_fs(n)
    }

    /// A base-field constant; one address per distinct value.
    pub fn constant(&mut self, c: u32) -> Addr {
        self.b.const_f(c)
    }

    /// A constant block; lanes beyond the given ones are zero.
    pub fn const_block(&mut self, lanes: &[u32]) -> BlockAddr {
        assert!(
            lanes.len() <= EXTENSION_DEGREE,
            "a block has {EXTENSION_DEGREE} lanes"
        );
        let mut block = [F::ZERO; EXTENSION_DEGREE];
        for (lane, &v) in block.iter_mut().zip(lanes) {
            *lane = F::from_u32(v);
        }
        self.b.write_const(Block(block))
    }

    /// `a + b` over the base field.
    pub fn add(&mut self, a: Addr, b: Addr) -> Addr {
        self.b.base_add(a, b)
    }

    /// One base-field operation. The division chip checks `b · out = a`, which leaves `out` free
    /// when both are zero.
    pub fn base_op(&mut self, opcode: BaseAluOpcode, a: Addr, b: Addr) -> Addr {
        self.b.base_alu_op(opcode, a, b)
    }

    /// One extension-field operation; the division is as in [`Self::base_op`].
    pub fn ext_op(&mut self, opcode: ExtAluOpcode, a: BlockAddr, b: BlockAddr) -> BlockAddr {
        self.b.ext_alu_op(opcode, a, b)
    }

    /// Assert that an extension element is zero.
    pub fn assert_zero(&mut self, a: BlockAddr) {
        self.b.assert_ext_zero(a)
    }

    /// `(bit ? b : a, bit ? a : b)` over base values. The select chip constrains `bit` to 0 or 1.
    pub fn swap(&mut self, bit: Addr, a: Addr, b: Addr) -> (Addr, Addr) {
        let (out1, out2) = (self.b.alloc(), self.b.alloc());
        self.b.mark_read(bit);
        self.b.mark_read(a);
        self.b.mark_read(b);
        self.b.instructions.push(Instruction::Select(SelectInstr {
            addrs: SelectIo {
                bit: Address(F::from_u32(bit)),
                out1: Address(F::from_u32(out1)),
                out2: Address(F::from_u32(out2)),
                in1: Address(F::from_u32(a)),
                in2: Address(F::from_u32(b)),
            },
            mult1: F::ZERO, // backfilled
            mult2: F::ZERO, // backfilled
        }));
        (out1, out2)
    }

    /// The canonical 31-bit decomposition of a base value, least significant bit first.
    pub fn bits_le(&mut self, a: Addr) -> Vec<Addr> {
        let (_, bits) = self.b.exp_bits_len(F::TWO, a, 0);
        bits.to_vec()
    }

    /// Pack four base values into a Poseidon2 state block.
    pub fn pack(&mut self, lanes: [Addr; PACK_LANES]) -> BlockAddr {
        self.b.pack_block(lanes)
    }

    /// The four lanes of a Poseidon2 state block.
    pub fn unpack(&mut self, block: BlockAddr) -> [Addr; PACK_LANES] {
        let outs = self.b.unpack_block(block);
        std::array::from_fn(|i| outs[i])
    }

    /// Base values as the extension element with these coefficients.
    pub fn pack_ext(&mut self, lanes: [Addr; EXTENSION_DEGREE]) -> BlockAddr {
        self.b.pack_ef(lanes)
    }

    /// Every lane of a block, each a base value.
    pub fn unpack_ext(&mut self, block: BlockAddr) -> [Addr; EXTENSION_DEGREE] {
        self.b.unpack_block(block)
    }

    /// One Poseidon2 permutation (width 16, the recursion machine's) over four state blocks.
    pub fn permute(&mut self, state: [BlockAddr; 4]) -> [BlockAddr; 4] {
        self.b.permute_packed(state)
    }

    /// Commit `public_values` (one address per recursion public-value slot; the digest slots are
    /// filled here). Once per program: a second call panics, and so does [`Self::finish`]
    /// without one.
    ///
    /// Panics if a word of a verified child's program commitment was never read after its
    /// verification, by the program or by this commit (a slot in the hashed prefix is read; one
    /// outside it is not bound by the digest and does not count).
    pub fn commit(&mut self, mut public_values: Vec<Addr>) {
        assert!(!self.committed, "a program commits its public values once");
        self.committed = true;
        assert_eq!(
            public_values.len(),
            RECURSION_NUM_PVS,
            "one address per public-value slot"
        );
        self.b.finalize_pv_digest_and_commit(&mut public_values);
        for program in &self.child_programs {
            for (k, &(addr, at_verify)) in program.words.iter().enumerate() {
                assert!(
                    self.reads(addr) > at_verify,
                    "child {}'s program commitment (word {k}) is never used: bind it by \
                     publishing it, hashing it into what is published, or asserting it against a \
                     known commitment",
                    program.child
                );
            }
        }
    }

    /// Finish the program.
    pub fn finish(self) -> RecursionProgram<F> {
        assert!(self.committed, "a program commits its public values");
        let mut program = self.b.finish();
        program.child_spans = self.child_spans;
        program
    }

    /// [`Self::commit`], then [`Self::finish`].
    pub fn publish(mut self, public_values: Vec<Addr>) -> RecursionProgram<F> {
        self.commit(public_values);
        self.finish()
    }

    fn reads(&self, addr: Addr) -> u32 {
        self.b.read_counts.get(&addr).copied().unwrap_or(0)
    }
}

/// A pad shape from per-chip log2 heights. Programs padded to one shape prove to one layout, so a
/// program over children of that layout can take its own outputs as children.
pub fn pad_shape(
    log_heights: &[(String, usize)],
) -> crate::instances::compiler::shapes::recursion_shape::RecursionPadShape {
    crate::instances::compiler::shapes::recursion_shape::RecursionPadShape {
        inner: log_heights.iter().cloned().collect(),
    }
}
