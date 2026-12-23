use super::super::{columns::CpuCols, CpuChip};
use crate::{
    compiler::{addr::Pc, word::Word},
    emulator::riscv::public_values::PublicValues,
    machine::builder::{ChipBuilder, ChipWordBuilder},
};
use p3_air::AirBuilder;
use p3_field::{Field, PrimeCharacteristicRing};

impl<F: Field> CpuChip<F> {
    /// Constraints related to the public values.
    pub(crate) fn eval_public_values<CB: ChipBuilder<F>>(
        &self,
        builder: &mut CB,
        local: &CpuCols<CB::Var>,
        public_values: &PublicValues<Word<CB::Expr>, CB::Expr>,
    ) {
        // No chunk equation: the chip has no committed chunk column. Every lookup message that
        // names the chunk carries `public_values.execution_chunk` itself (`eval_registers`, the
        // memory dispatch, `eval_ecall`).

        // PV start_pc/next_pc are [T; 3] u16 limbs while a `Pc` has two: the low two limbs are
        // pinned to the row's pc and the third is pinned to zero. The recursion circuit sums all
        // three PV limbs (`mle/compiler/recursion/lowering.rs`), so the PV shape stays [T; 3].
        {
            let pv_start_pc = Pc([
                public_values.start_pc[0].clone(),
                public_values.start_pc[1].clone(),
            ]);
            builder.when_first_row().assert_pc_eq(pv_start_pc, local.pc);
            builder
                .when_first_row()
                .assert_zero(public_values.start_pc[2].clone());

            let pv_next_pc = Pc([
                public_values.next_pc[0].clone(),
                public_values.next_pc[1].clone(),
            ]);
            // The last real row hands its `next_pc` to the public values. That row is named by
            // the `is_last` column, which the row chain defines as the end of the real-row
            // prefix (`eval_row_chain`: N4 on transition rows, N5 on the last row), so exactly
            // one real row carries it. Because that definition is split across the two row
            // selectors, this hand-off relies on `is_transition + is_last_row == 1` holding on
            // every evaluator; `eval_row_chain` names where each one guarantees it.
            builder
                .when(local.is_last)
                .assert_pc_eq(pv_next_pc, local.next_pc);
            builder
                .when(local.is_last)
                .assert_zero(public_values.next_pc[2].clone());

            // Two u16 limbs sum to less than the field modulus, so only a zero PC
            // has zero sum. A continuing chunk must supply its inverse.
            let pc_sum = local.next_pc[0] + local.next_pc[1];
            let inv = public_values.next_pc_sum_inv().clone();
            builder
                .when(local.is_last)
                .assert_eq(pc_sum * inv.clone(), CB::Expr::ONE - local.is_halt);
            builder.when(local.is_halt).assert_zero(inv);
        }
    }
}

#[test]
fn terminal_pc_requires_halt() {
    use crate::machine::debug_folder::DebugConstraintFolder;
    use p3_air::RowWindow;
    use p3_field::extension::QuinticTrinomialExtensionField;
    use p3_koala_bear::KoalaBear as F;

    let chip = CpuChip::<F>::default();
    for padded in [false, true] {
        let next = CpuCols {
            is_real: F::from_bool(!padded),
            ..Default::default()
        };
        for pc in [[0, 0], [4, 0], [0, 1]] {
            let pv = PublicValues::<u32, u32> {
                next_pc: [pc[0], pc[1], 0],
                ..Default::default()
            };
            let pv = PublicValues::<Word<F>, F>::from(pv);
            for halt in [false, true] {
                let local = CpuCols {
                    is_real: F::ONE,
                    is_last: F::ONE,
                    is_halt: F::from_bool(halt),
                    next_pc: Pc(pc.map(F::from_u32)),
                    ..Default::default()
                };
                let mut folder = DebugConstraintFolder::<F, QuinticTrinomialExtensionField<F>> {
                    preprocessed: RowWindow::from_two_rows(&[F::ZERO], &[F::ZERO]),
                    main: RowWindow::from_two_rows(&[F::ZERO], &[F::ZERO]),
                    is_first_row: F::ZERO,
                    is_last_row: F::from_bool(!padded),
                    is_transition: F::from_bool(padded),
                    public_values: &[],
                    failures: vec![],
                    scopes: vec![],
                    constraint_count: 0,
                };
                chip.eval_row_chain(&mut folder, &local, &next);
                chip.eval_halt_unimpl(&mut folder, &local);
                chip.eval_public_values(&mut folder, &local, &pv);
                let valid = halt == (pc == [0, 0]);
                assert_eq!(folder.failures.is_empty(), valid, "{pc:?} {halt} {padded}");
            }
        }
    }
}
