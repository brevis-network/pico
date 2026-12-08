use core::fmt::Debug;

use num::{bigint::Sign, BigInt, BigUint, Integer, Zero};
use p3_air::AirBuilder;
use p3_field::{Field, PrimeField32};
use pico_derive::AlignedBorrow;
use serde::{Deserialize, Serialize};
use typenum::Unsigned;

use crate::{
    chips::{
        chips::byte::event::ByteRecordBehavior,
        gadgets::{
            field::utils::{compute_root_quotient_and_shift, inverse_mod_prime},
            utils::{field_params::FieldParameters, limbs::Limbs, polynomial::Polynomial},
        },
    },
    machine::builder::{ChipBuilder, ChipRangeBuilder},
};

/// This is an arithmetic operation for emulating modular arithmetic.
#[derive(Default, PartialEq, Copy, Clone, Debug, Serialize, Deserialize)]
pub enum FieldOperation {
    /// Addition.
    #[default]
    Add,
    /// Multiplication.
    Mul,
    /// Subtraction.
    Sub,
    /// Division.
    Div,
}

/// A set of columns to compute an emulated modular arithmetic operation.
///
/// *Safety* The input operands (a, b) (not included in the operation columns) are assumed to be
/// elements within the range `[0, 2^{P::num_bits()})`. the result is also assumed to be within the
/// same range. Let `M = P:modulus()`. The constraints of the function [`FieldOpCols::eval`] assert
/// that:
/// * When `op` is `FieldOperation::Add`, then `result = a + b mod M`.
/// * When `op` is `FieldOperation::Mul`, then `result = a * b mod M`.
/// * When `op` is `FieldOperation::Sub`, then `result = a - b mod M`.
/// * When `op` is `FieldOperation::Div`, then `result * b = a mod M`.
///
/// **Warning**: The constraints do not check for division by zero. The caller is responsible for
/// ensuring that the division operation is valid.
#[derive(Clone, AlignedBorrow, Eq, PartialEq)]
#[repr(C)]
pub struct FieldOpCols<T, P: FieldParameters> {
    /// The result of `a op b`, where a, b are field elements
    pub result: Limbs<T, P::Limbs>,
    pub(crate) carry: Limbs<T, P::Limbs>,
    pub(crate) witness: Limbs<T, P::Witness>,
}

impl<T: Debug, P: FieldParameters> Debug for FieldOpCols<T, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FieldOpCols {{ result: {:?}, carry: {:?}, witness: {:?}}}",
            self.result, self.carry, self.witness
        )
    }
}

impl<F: PrimeField32, P: FieldParameters> FieldOpCols<F, P> {
    #[allow(clippy::too_many_arguments)]
    /// Populate result and carry columns from the equation (a*b + c) % modulus
    pub fn populate_mul_and_carry(
        &mut self,
        record: &mut impl ByteRecordBehavior,
        a: &BigUint,
        b: &BigUint,
        c: &BigUint,
        modulus: &BigUint,
    ) -> (BigUint, BigUint) {
        let p_a: Polynomial<F> = P::to_limbs_field::<F, _>(a).into();
        let p_b: Polynomial<F> = P::to_limbs_field::<F, _>(b).into();
        let p_c: Polynomial<F> = P::to_limbs_field::<F, _>(c).into();

        let mul_add = a * b + c;
        let result = &mul_add % modulus;
        let carry = (mul_add - &result) / modulus;
        debug_assert!(&result < modulus);
        debug_assert!(&carry < modulus);
        debug_assert_eq!(&carry * modulus, a * b + c - &result);

        let p_modulus_limbs = modulus
            .to_bytes_le()
            .iter()
            .map(|x| F::from_u8(*x))
            .collect::<Vec<F>>();
        let p_modulus: Polynomial<F> = p_modulus_limbs.iter().into();
        let p_result: Polynomial<F> = P::to_limbs_field::<F, _>(&result).into();
        let p_carry: Polynomial<F> = P::to_limbs_field::<F, _>(&carry).into();

        let p_op = &p_a * &p_b + &p_c;
        let p_vanishing = &p_op - &p_result - &p_carry * &p_modulus;

        let mut p_witness = compute_root_quotient_and_shift(
            &p_vanishing,
            P::WITNESS_OFFSET,
            P::NUM_BITS_PER_LIMB as u32,
            P::NUM_WITNESS_LIMBS,
        );

        self.result = p_result.into();
        self.carry = p_carry.into();

        p_witness.resize(P::Witness::USIZE, F::ZERO);
        self.witness = Limbs((&*p_witness).try_into().unwrap());

        record.add_u8_range_checks_field(&self.result.0);
        record.add_u8_range_checks_field(&self.carry.0);
        record.add_u16_range_checks_field(&self.witness.0);

        (result, carry)
    }

    pub fn populate_carry_and_witness(
        &mut self,
        a: &BigUint,
        b: &BigUint,
        op: FieldOperation,
        modulus: &BigUint,
    ) -> BigUint {
        let p_a: Polynomial<F> = P::to_limbs_field::<F, _>(a).into();
        let p_b: Polynomial<F> = P::to_limbs_field::<F, _>(b).into();
        let (result, carry) = match op {
            FieldOperation::Add => ((a + b) % modulus, (a + b - (a + b) % modulus) / modulus),
            FieldOperation::Mul => ((a * b) % modulus, (a * b - (a * b) % modulus) / modulus),
            FieldOperation::Sub | FieldOperation::Div => unreachable!(),
        };
        debug_assert!(&result < modulus);
        // The carry has the result's limbs. It stays below the modulus when the operands do, but
        // the uint256 chip takes operands at or above it, so what has to hold is that it fits.
        debug_assert!(carry.bits() <= (P::NUM_BITS_PER_LIMB * P::NUM_LIMBS) as u64);
        match op {
            FieldOperation::Add => debug_assert_eq!(&carry * modulus, a + b - &result),
            FieldOperation::Mul => debug_assert_eq!(&carry * modulus, a * b - &result),
            FieldOperation::Sub | FieldOperation::Div => unreachable!(),
        }

        // Here we have special logic for p_modulus because to_limbs_field only works for numbers in
        // the field, but modulus can == the field modulus so it can have 1 extra limb (ex.
        // uint256).
        let p_modulus_limbs = modulus
            .to_bytes_le()
            .iter()
            .map(|x| F::from_u8(*x))
            .collect::<Vec<F>>();
        let p_modulus: Polynomial<F> = p_modulus_limbs.iter().into();
        let p_result: Polynomial<F> = P::to_limbs_field::<F, _>(&result).into();
        let p_carry: Polynomial<F> = P::to_limbs_field::<F, _>(&carry).into();

        // Compute the vanishing polynomial.
        let p_op = match op {
            FieldOperation::Add => &p_a + &p_b,
            FieldOperation::Mul => &p_a * &p_b,
            FieldOperation::Sub | FieldOperation::Div => unreachable!(),
        };
        let p_vanishing: Polynomial<F> = &p_op - &p_result - &p_carry * &p_modulus;

        let mut p_witness = compute_root_quotient_and_shift(
            &p_vanishing,
            P::WITNESS_OFFSET,
            P::NUM_BITS_PER_LIMB as u32,
            P::NUM_WITNESS_LIMBS,
        );

        self.result = p_result.into();
        self.carry = p_carry.into();

        p_witness.resize(P::Witness::USIZE, F::ZERO);
        self.witness = Limbs((&*p_witness).try_into().unwrap());

        result
    }

    /// Populate these columns with a specified modulus. This is useful in the `mulmod` precompile
    /// as an example.
    #[allow(clippy::too_many_arguments)]
    pub fn populate_with_modulus(
        &mut self,
        record: &mut impl ByteRecordBehavior,
        a: &BigUint,
        b: &BigUint,
        modulus: &BigUint,
        op: FieldOperation,
    ) -> BigUint {
        if b == &BigUint::zero() && op == FieldOperation::Div {
            // Division by 0 is allowed only when dividing 0 so that padded rows can be all 0.
            assert_eq!(
                *a,
                BigUint::zero(),
                "division by zero is allowed only when dividing zero"
            );
        }

        let result = match op {
            // If doing the subtraction operation, a - b = result, equivalent to a = result + b.
            FieldOperation::Sub => {
                let result = (modulus.clone() + a - b) % modulus;
                // We populate the carry, witness_low, witness_high as if we were doing an addition
                // with result + b. But we populate `result` with the actual result
                // of the subtraction because those columns are expected to contain
                // the result by the user. Note that this reversal means we have to
                // flip result, a correspondingly in the `eval` function.
                self.populate_carry_and_witness(&result, b, FieldOperation::Add, modulus);
                self.result = P::to_limbs_field::<F, _>(&result);
                result
            }
            // a / b = result is equivalent to a = result * b.
            FieldOperation::Div => {
                // The modulus is prime, so `b^(p - 2)` is the inverse of `b`.
                let result = (a * inverse_mod_prime(b, modulus)) % modulus;
                // We populate the carry, witness_low, witness_high as if we were doing a
                // multiplication with result * b. But we populate `result` with the
                // actual result of the multiplication because those columns are
                // expected to contain the result by the user. Note that this
                // reversal means we have to flip result, a correspondingly in the `eval`
                // function.
                self.populate_carry_and_witness(&result, b, FieldOperation::Mul, modulus);
                self.result = P::to_limbs_field::<F, _>(&result);
                result
            }
            _ => self.populate_carry_and_witness(a, b, op, modulus),
        };

        // Range checks
        record.add_u8_range_checks_field(&self.result.0);
        record.add_u8_range_checks_field(&self.carry.0);
        record.add_u16_range_checks_field(&self.witness.0);

        result
    }

    /// Populate these columns without a specified modulus (will use the modulus of the field
    /// parameters).
    pub fn populate(
        &mut self,
        record: &mut impl ByteRecordBehavior,
        a: &BigUint,
        b: &BigUint,
        op: FieldOperation,
    ) -> BigUint {
        self.populate_with_modulus(record, a, b, &P::modulus(), op)
    }
}

impl<V: Copy, P: FieldParameters> FieldOpCols<V, P> {
    /// Allows an evaluation over opetations specified by boolean flags.
    #[allow(clippy::too_many_arguments)]
    pub fn eval_variable<F: Field, CB: ChipBuilder<F, Var = V>>(
        &self,
        builder: &mut CB,
        a: &(impl Into<Polynomial<CB::Expr>> + Clone),
        b: &(impl Into<Polynomial<CB::Expr>> + Clone),
        modulus: &(impl Into<Polynomial<CB::Expr>> + Clone),
        is_add: impl Into<CB::Expr> + Clone,
        is_sub: impl Into<CB::Expr> + Clone,
        is_mul: impl Into<CB::Expr> + Clone,
        is_div: impl Into<CB::Expr> + Clone,
        is_real: impl Into<CB::Expr> + Clone,
    ) where
        V: Into<CB::Expr>,
        Limbs<V, P::Limbs>: Copy,
    {
        let p_a_param: Polynomial<CB::Expr> = (a).clone().into();
        let p_b: Polynomial<CB::Expr> = (b).clone().into();
        let p_res_param: Polynomial<CB::Expr> = self.result.into();

        let is_add: CB::Expr = is_add.into();
        let is_sub: CB::Expr = is_sub.into();
        let is_mul: CB::Expr = is_mul.into();
        let is_div: CB::Expr = is_div.into();

        let p_result = p_res_param.clone() * (is_add.clone() + is_mul.clone())
            + p_a_param.clone() * (is_sub.clone() + is_div.clone());

        let p_add = p_a_param.clone() + p_b.clone();
        let p_sub = p_res_param.clone() + p_b.clone();
        let p_mul = p_a_param.clone() * p_b.clone();
        let p_div = p_res_param * p_b.clone();
        let p_op = p_add * is_add + p_sub * is_sub + p_mul * is_mul + p_div * is_div;

        self.eval_with_polynomials(builder, p_op, modulus.clone(), p_result, is_real);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn eval_mul_and_carry<F: Field, CB: ChipBuilder<F, Var = V>>(
        &self,
        builder: &mut CB,
        a: &(impl Into<Polynomial<CB::Expr>> + Clone),
        b: &(impl Into<Polynomial<CB::Expr>> + Clone),
        c: &(impl Into<Polynomial<CB::Expr>> + Clone),
        modulus: &(impl Into<Polynomial<CB::Expr>> + Clone),
        is_real: impl Into<CB::Expr> + Clone,
    ) where
        V: Into<CB::Expr>,
        Limbs<V, P::Limbs>: Copy,
    {
        let p_a: Polynomial<CB::Expr> = (a).clone().into();
        let p_b: Polynomial<CB::Expr> = (b).clone().into();
        let p_c: Polynomial<CB::Expr> = (c).clone().into();

        let p_result: Polynomial<_> = self.result.into();
        let p_op = p_a * p_b + p_c;

        self.eval_with_polynomials(builder, p_op, modulus.clone(), p_result, is_real);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn eval_with_modulus<F: Field, CB: ChipBuilder<F, Var = V>>(
        &self,
        builder: &mut CB,
        a: &(impl Into<Polynomial<CB::Expr>> + Clone),
        b: &(impl Into<Polynomial<CB::Expr>> + Clone),
        modulus: &(impl Into<Polynomial<CB::Expr>> + Clone),
        op: FieldOperation,
        is_real: impl Into<CB::Expr> + Clone,
    ) where
        V: Into<CB::Expr>,
        Limbs<V, P::Limbs>: Copy,
    {
        let p_a_param: Polynomial<CB::Expr> = (a).clone().into();
        let p_b: Polynomial<CB::Expr> = (b).clone().into();

        let (p_a, p_result): (Polynomial<_>, Polynomial<_>) = match op {
            FieldOperation::Add | FieldOperation::Mul => (p_a_param, self.result.into()),
            FieldOperation::Sub | FieldOperation::Div => (self.result.into(), p_a_param),
        };
        let p_op: Polynomial<<CB as AirBuilder>::Expr> = match op {
            FieldOperation::Add | FieldOperation::Sub => p_a + p_b,
            FieldOperation::Mul | FieldOperation::Div => p_a * p_b,
        };
        self.eval_with_polynomials(builder, p_op, modulus.clone(), p_result, is_real);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn eval_with_polynomials<F: Field, CB: ChipBuilder<F, Var = V>>(
        &self,
        builder: &mut CB,
        op: impl Into<Polynomial<CB::Expr>>,
        modulus: impl Into<Polynomial<CB::Expr>>,
        result: impl Into<Polynomial<CB::Expr>>,
        is_real: impl Into<CB::Expr> + Clone,
    ) where
        V: Into<CB::Expr>,
        Limbs<V, P::Limbs>: Copy,
    {
        let p_op: Polynomial<CB::Expr> = op.into();
        let p_result: Polynomial<CB::Expr> = result.into();
        let p_modulus: Polynomial<CB::Expr> = modulus.into();
        let p_carry: Polynomial<<CB as AirBuilder>::Expr> = self.carry.into();
        let p_op_minus_result: Polynomial<CB::Expr> = p_op - &p_result;
        let p_vanishing = p_op_minus_result - &(&p_carry * &p_modulus);
        let p_witness: Polynomial<CB::Expr> = self.witness.0.iter().into();
        eval_field_operation::<F, CB, P>(builder, &p_vanishing, &p_witness);

        // Range checks for the result, carry, and witness columns.
        builder.slice_range_check_u8(&self.result.0, is_real.clone());
        builder.slice_range_check_u8(&self.carry.0, is_real.clone());
        builder.slice_range_check_u16(p_witness.coefficients(), is_real);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn eval<F: Field, CB: ChipBuilder<F, Var = V>>(
        &self,
        builder: &mut CB,
        a: &(impl Into<Polynomial<CB::Expr>> + Clone),
        b: &(impl Into<Polynomial<CB::Expr>> + Clone),
        op: FieldOperation,
        is_real: impl Into<CB::Expr> + Clone,
    ) where
        V: Into<CB::Expr>,
        Limbs<V, P::Limbs>: Copy,
    {
        let p_limbs = Polynomial::from_iter(P::modulus_field_iter::<CB::F>().map(CB::Expr::from));
        self.eval_with_modulus::<F, CB>(builder, a, b, &p_limbs, op, is_real);
    }
}

/// The witness offset of an equation ([`FieldOpCols::eval_equation`]): each witness limb lies in
/// `(-2^15, 2^15)` and is stored plus `2^15`, a u16.
pub const EQUATION_WITNESS_OFFSET: usize = 1 << 15;

/// An integer and the polynomial in limbs it is the value of at `x = 2^8`, built in step, so that
/// an equation's trace is populated from the very expression its AIR evaluates.
#[derive(Clone, Debug)]
pub struct LimbExpr<F> {
    pub value: BigInt,
    pub poly: Polynomial<F>,
}

impl<F: PrimeField32> LimbExpr<F> {
    /// `x` in `P::NUM_LIMBS` byte limbs, as the AIR reads a field element.
    pub fn limbs<P: FieldParameters>(x: &BigUint) -> Self {
        Self {
            value: BigInt::from(x.clone()),
            poly: P::to_limbs_field::<F, F>(x).into(),
        }
    }

    /// The modulus in byte limbs, the polynomial the carry multiplies.
    pub fn modulus<P: FieldParameters>() -> Self {
        Self {
            value: BigInt::from(P::modulus()),
            poly: Polynomial::from_iter(P::modulus_field_iter::<F>()),
        }
    }

    /// A small constant, a polynomial of one coefficient.
    pub fn constant(c: u32) -> Self {
        Self {
            value: BigInt::from(c),
            poly: Polynomial::from_coefficients(&[F::from_u32(c)]),
        }
    }
}

impl<F: PrimeField32> core::ops::Add for &LimbExpr<F> {
    type Output = LimbExpr<F>;
    fn add(self, other: Self) -> LimbExpr<F> {
        LimbExpr {
            value: &self.value + &other.value,
            poly: &self.poly + &other.poly,
        }
    }
}

impl<F: PrimeField32> core::ops::Sub for &LimbExpr<F> {
    type Output = LimbExpr<F>;
    fn sub(self, other: Self) -> LimbExpr<F> {
        LimbExpr {
            value: &self.value - &other.value,
            poly: &self.poly - &other.poly,
        }
    }
}

impl<F: PrimeField32> core::ops::Mul for &LimbExpr<F> {
    type Output = LimbExpr<F>;
    fn mul(self, other: Self) -> LimbExpr<F> {
        LimbExpr {
            value: &self.value * &other.value,
            poly: &self.poly * &other.poly,
        }
    }
}

impl<F: PrimeField32> core::ops::Mul<u32> for &LimbExpr<F> {
    type Output = LimbExpr<F>;
    fn mul(self, c: u32) -> LimbExpr<F> {
        LimbExpr {
            value: &self.value * c,
            poly: &self.poly * F::from_u32(c),
        }
    }
}

impl<F: PrimeField32, P: FieldParameters> FieldOpCols<F, P> {
    /// Populates an equation's columns: `result` is the value its own limbs hold, and `lhs`,
    /// which uses it, is a multiple of the modulus, `carry` times it. The caller writes `lhs` so
    /// that it is not negative, adding a multiple of the modulus where a term is subtracted, and
    /// [`FieldOpCols::eval_equation`] constrains the same expression.
    pub fn populate_equation(
        &mut self,
        record: &mut impl ByteRecordBehavior,
        result: &BigUint,
        lhs: &LimbExpr<F>,
    ) {
        let modulus = BigInt::from(P::modulus());
        let (carry, rem) = lhs.value.div_rem(&modulus);
        assert!(
            rem.is_zero() && carry.sign() != Sign::Minus,
            "an equation's left-hand side is a nonnegative multiple of the modulus"
        );
        let carry = carry.to_biguint().unwrap();
        // The top limb of the carry is a u16, the others bytes.
        assert!(
            carry.bits() <= (P::NUM_BITS_PER_LIMB * (P::NUM_LIMBS + 1)) as u64,
            "an equation's carry fits its limbs"
        );
        let mut carry_bytes = carry.to_bytes_le();
        carry_bytes.resize(P::NUM_LIMBS + 1, 0);
        let mut carry_limbs: Vec<F> = carry_bytes[..P::NUM_LIMBS]
            .iter()
            .map(|b| F::from_u8(*b))
            .collect();
        carry_limbs[P::NUM_LIMBS - 1] += F::from_u32(u32::from(carry_bytes[P::NUM_LIMBS]) << 8);

        let p_carry = Polynomial::from_coefficients(&carry_limbs);
        let p_modulus: Polynomial<F> = Polynomial::from_iter(P::modulus_field_iter::<F>());
        let p_vanishing = &lhs.poly - &(&p_carry * &p_modulus);
        let mut p_witness = compute_root_quotient_and_shift(
            &p_vanishing,
            EQUATION_WITNESS_OFFSET,
            P::NUM_BITS_PER_LIMB as u32,
            P::NUM_WITNESS_LIMBS,
        );
        assert!(
            p_witness.iter().all(|w| w.as_canonical_u32() < 1 << 16),
            "an equation's witness fits its offset"
        );
        p_witness.resize(P::Witness::USIZE, F::ZERO);

        self.result = P::to_limbs_field::<F, F>(result);
        self.carry = Limbs((&*carry_limbs).try_into().unwrap());
        self.witness = Limbs((&*p_witness).try_into().unwrap());

        record.add_u8_range_checks_field(&self.result.0);
        record.add_u8_range_checks_field(&self.carry.0[..P::NUM_LIMBS - 1]);
        record.add_u16_range_checks_field(&self.carry.0[P::NUM_LIMBS - 1..]);
        record.add_u16_range_checks_field(&self.witness.0);
    }
}

impl<V: Copy, P: FieldParameters> FieldOpCols<V, P> {
    /// Constrains `lhs = carry * modulus` as integers, `lhs` being a polynomial in limbs that is
    /// read at `x = 2^8`: so `lhs` is zero modulo the modulus. The result's limbs, which `lhs`
    /// may use, are range checked as bytes, the carry's as bytes but its top limb as a u16, and
    /// the witness as u16s about [`EQUATION_WITNESS_OFFSET`].
    ///
    /// The carry's top limb is wider than a byte because an equation with a product on each side
    /// spans about `2 * modulus^2`, a carry of about `2 * modulus`, which for a modulus near
    /// `2^{8 * NUM_LIMBS}` needs a bit more than `NUM_LIMBS` bytes.
    pub fn eval_equation<F: Field, CB: ChipBuilder<F, Var = V>>(
        &self,
        builder: &mut CB,
        lhs: Polynomial<CB::Expr>,
        is_real: impl Into<CB::Expr> + Clone,
    ) where
        V: Into<CB::Expr>,
        Limbs<V, P::Limbs>: Copy,
    {
        let p_modulus = Polynomial::from_iter(P::modulus_field_iter::<CB::F>().map(CB::Expr::from));
        let p_carry: Polynomial<CB::Expr> = self.carry.into();
        let p_vanishing = lhs - &(&p_carry * &p_modulus);
        let p_witness: Polynomial<CB::Expr> = self.witness.0.iter().into();

        let limb: CB::Expr = CB::F::from_u32(1 << P::NUM_BITS_PER_LIMB).into();
        let offset: CB::Expr = CB::F::from_u32(EQUATION_WITNESS_OFFSET as u32).into();
        let len = p_witness.coefficients().len();
        let p_witness = p_witness - &Polynomial::new(vec![offset; len]);
        let root_monomial = Polynomial::new(vec![-limb, CB::F::ONE.into()]);
        for constraint in (p_vanishing - &(p_witness * root_monomial)).as_coefficients() {
            builder.assert_zero(constraint);
        }

        builder.slice_range_check_u8(&self.result.0, is_real.clone());
        builder.slice_range_check_u8(&self.carry.0[..P::NUM_LIMBS - 1], is_real.clone());
        builder.slice_range_check_u16(&self.carry.0[P::NUM_LIMBS - 1..], is_real.clone());
        builder.slice_range_check_u16(&self.witness.0, is_real);
    }
}

#[inline]
pub fn eval_field_operation<F: Field, CB: ChipBuilder<F>, P: FieldParameters>(
    builder: &mut CB,
    p_vanishing: &Polynomial<CB::Expr>,
    p_witness: &Polynomial<CB::Expr>,
) {
    // Shift down the witness polynomial. Shifting is needed to range check that each
    // coefficient w_i of the witness polynomial satisfies |w_i| < 2^WITNESS_OFFSET.
    let limb: CB::Expr = CB::F::from_u32(2u32.pow(P::NUM_BITS_PER_LIMB as u32)).into();
    let offset: CB::Expr = CB::F::from_u32(P::WITNESS_OFFSET as u32).into();
    let len = p_witness.coefficients().len();
    let p_witness = p_witness - &Polynomial::new(vec![offset; len]);

    // Multiply by (x-2^NUM_BITS_PER_LIMB) and make the constraint
    let root_monomial = Polynomial::new(vec![-limb, CB::F::ONE.into()]);

    let constraints = p_vanishing - &(p_witness * root_monomial);
    for constraint in constraints.as_coefficients() {
        builder.assert_zero(constraint);
    }
}
