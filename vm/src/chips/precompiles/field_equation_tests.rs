//! The field equations of the Weierstrass add and double chips and of Fp2 multiplication
//! ([`FieldOpCols::eval_equation`]).
//!
//! Each equation is a polynomial in byte limbs, `lhs`, constrained to equal `carry * p` through a
//! witness `w` with `lhs - carry * p = w * (x - 2^8)`. Three things have to hold, and each has a
//! test here:
//!
//! - **Sound:** every constraint, an integer combination of columns, stays below the KoalaBear
//!   modulus in absolute value for any assignment the range checks admit, so it vanishes as an
//!   integer, the identity holds over the integers, and `lhs(2^8) = carry * p`.
//! - **Complete:** for operands below `p`, `lhs` is not negative, the carry fits its limbs (the
//!   top one a u16) and every witness limb lies in `(-2^15, 2^15)`. Shown in the worst case
//!   from the limb bounds, and run at the operands at the edges of the field.
//! - **The chips:** rows of real calls satisfy the AIR, and a row whose result, slope or inverse
//!   is changed does not.

use super::code_range_tests::{dwords_of, failures, one_syscall, point_dwords, put, EF};
use crate::{
    chips::{
        gadgets::{
            curves::{
                weierstrass::{
                    bls381::Bls381BaseField, bn254::Bn254BaseField, secp256k1::Secp256k1BaseField,
                    secp256r1::Secp256r1BaseField, Bls12381, Bn254, Secp256k1, Secp256r1,
                    WeierstrassParameters,
                },
                EllipticCurve,
            },
            field::{
                bls381::Bls381BaseField as Bls381Fp, bn254::Bn254BaseField as Bn254Fp,
                field_op::EQUATION_WITNESS_OFFSET,
            },
            utils::{
                field_params::{FieldParameters, NumLimbs},
                limbs::Limbs,
                RandBigUint,
            },
        },
        precompiles::{
            fptower::fp2_mul::{Fp2MulChip, Fp2MulCols},
            weierstrass::{
                weierstrass_add::{WeierstrassAddAssignChip, WeierstrassAddAssignCols},
                weierstrass_double::{WeierstrassDoubleAssignChip, WeierstrassDoubleAssignCols},
            },
        },
        tests::test_rv64_emulate,
    },
    compiler::riscv::program::Program,
    configs::stark_config::KoalaBearPoseidon2,
    emulator::{
        riscv::{record::EmulationRecord, syscalls::SyscallCode},
        stdin::EmulatorStdin,
    },
    machine::chip::ChipBehavior,
};
use core::borrow::BorrowMut;
use num::{BigUint, One, Zero};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_matrix::Matrix;
use rand::{rngs::StdRng, SeedableRng};
use std::{collections::BTreeMap, sync::Arc};

type F = KoalaBear;

// ---- The bounds ----

/// A term of an equation, `k` times one of these, added or subtracted.
#[derive(Clone, Copy)]
enum Kind {
    /// A product of two field elements, e.g. `λ * q.x`.
    Product,
    /// A field element, e.g. `p.y`, or the result `x3`.
    Element,
    /// The modulus, as its bytes.
    Modulus,
    /// The modulus squared, as the product of its bytes with themselves.
    ModulusSquared,
    /// A constant, one coefficient.
    One,
}

use Kind::*;

/// `(sign, k, kind)`: `sign * k * kind`.
type Term = (i64, u64, Kind);

/// The equations the chips constrain, in `populate_field_ops`' order.
fn equations() -> Vec<(&'static str, Vec<Term>)> {
    vec![
        // inverse * q.x + p^2 - inverse * p.x - 1
        (
            "add inverse",
            vec![
                (1, 1, Product),
                (1, 1, ModulusSquared),
                (-1, 1, Product),
                (-1, 1, One),
            ],
        ),
        // λ * q.x + p.y + p^2 - λ * p.x - q.y
        (
            "add slope",
            vec![
                (1, 1, Product),
                (1, 1, Element),
                (1, 1, ModulusSquared),
                (-1, 1, Product),
                (-1, 1, Element),
            ],
        ),
        // λ * λ + 3p - p.x - q.x - x3
        (
            "add x3",
            vec![(1, 1, Product), (1, 3, Modulus), (-1, 3, Element)],
        ),
        // λ * p.x + p^2 - λ * x3 - p.y - y3
        (
            "add y3",
            vec![
                (1, 1, Product),
                (1, 1, ModulusSquared),
                (-1, 1, Product),
                (-1, 2, Element),
            ],
        ),
        // 2 * inverse * p.y + p - 1
        (
            "double inverse",
            vec![(1, 2, Product), (1, 1, Modulus), (-1, 1, One)],
        ),
        // 2 * λ * p.y + 4p - 3 * p.x^2 - a
        (
            "double slope",
            vec![(1, 2, Product), (1, 4, Modulus), (-1, 4, Element)],
        ),
        // λ * λ + 3p - 2 * p.x - x3
        (
            "double x3",
            vec![(1, 1, Product), (1, 3, Modulus), (-1, 3, Element)],
        ),
        // λ * p.x + p^2 - λ * x3 - p.y - y3: the add's y3
        (
            "double y3",
            vec![
                (1, 1, Product),
                (1, 1, ModulusSquared),
                (-1, 1, Product),
                (-1, 2, Element),
            ],
        ),
        // a0 * b0 + p^2 - a1 * b1 - c0
        (
            "fp2 mul c0",
            vec![
                (1, 1, Product),
                (1, 1, ModulusSquared),
                (-1, 1, Product),
                (-1, 1, Element),
            ],
        ),
        // a0 * b1 + a1 * b0 + p - c1
        (
            "fp2 mul c1",
            vec![(1, 2, Product), (1, 1, Modulus), (-1, 1, Element)],
        ),
    ]
}

/// The largest each coefficient of `a * b` can be, for nonnegative `a` and `b`.
fn product(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut c = vec![0; a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            c[i + j] += x * y;
        }
    }
    c
}

/// Checks `equations()` over the modulus `p` of `n` byte limbs: soundness and completeness, as
/// the module's comment has them.
fn check_bounds(field: &str, p: &BigUint, n: usize) {
    let p_bytes: Vec<u64> = {
        let mut b = p.to_bytes_le();
        b.resize(n, 0);
        b.into_iter().map(u64::from).collect()
    };
    let element = vec![255u64; n];
    let len = 2 * n - 1;
    let pad = |mut v: Vec<u64>| {
        v.resize(len, 0);
        v
    };
    let p_max = p - 1u32;

    for (name, terms) in equations() {
        // Coefficient by coefficient, the most the added and the subtracted terms can be, and the
        // most and the least the value can be with every element below `p`.
        let (mut pos, mut neg) = (vec![0u64; len], vec![0u64; len]);
        let (mut value_max, mut value_min) = (BigUint::zero(), BigUint::zero());
        let mut value_sub = BigUint::zero();
        for &(sign, k, kind) in &terms {
            let (coefficients, max, min) = match kind {
                Product => (
                    product(&element, &element),
                    &p_max * &p_max,
                    BigUint::zero(),
                ),
                Element => (pad(element.clone()), p_max.clone(), BigUint::zero()),
                Modulus => (pad(p_bytes.clone()), p.clone(), p.clone()),
                ModulusSquared => (product(&p_bytes, &p_bytes), p * p, p * p),
                One => (pad(vec![1]), BigUint::one(), BigUint::one()),
            };
            let side = if sign > 0 { &mut pos } else { &mut neg };
            for (s, c) in side.iter_mut().zip(coefficients) {
                *s += k * c;
            }
            if sign > 0 {
                value_max += k * max;
                value_min += k * min;
            } else {
                value_sub += k * max;
            }
        }

        // Complete: not negative, and a carry that fits, its top limb a u16.
        assert!(
            value_min >= value_sub,
            "{field} {name}: the left-hand side can be negative"
        );
        let carry_max = &value_max / p;
        let top_shift = 8 * (n - 1);
        assert!(
            carry_max.bits() <= (top_shift + 16) as u64,
            "{field} {name}: the carry can pass its limbs"
        );
        let top = |carry_top: u64| {
            let mut carry = vec![255u64; n];
            carry[n - 1] = carry_top;
            product(&carry, &p_bytes)
        };
        let honest_top: u64 = (&carry_max >> top_shift).try_into().unwrap();
        let honest_neg: Vec<u64> = neg
            .iter()
            .zip(top(honest_top))
            .map(|(a, b)| a + b)
            .collect();

        // The witness: `w_j = -sum_{i <= j} v_i / 2^{8 (j - i + 1)}`, with `v_i` between
        // `-honest_neg[i]` and `pos[i]`.
        let bound = |side: &[u64]| {
            (0..len)
                .map(|j| {
                    (0..=j)
                        .map(|i| side[i] as f64 / 256f64.powi((j - i + 1) as i32))
                        .sum::<f64>()
                })
                .fold(0f64, f64::max)
        };
        let witness = bound(&pos).max(bound(&honest_neg));
        assert!(
            witness < EQUATION_WITNESS_OFFSET as f64,
            "{field} {name}: a witness limb can reach {witness}"
        );

        // Sound: the largest constraint, `v_i - w_{i-1} + 2^8 w_i`, with every limb at the most
        // its range check admits: a carry's top limb a u16, a witness limb `2^15` either way.
        let adversary_neg: Vec<u64> = neg
            .iter()
            .zip(top(u16::MAX.into()))
            .map(|(a, b)| a + b)
            .collect();
        let largest = (0..len)
            .map(|i| pos[i].max(adversary_neg[i]))
            .max()
            .unwrap()
            + (EQUATION_WITNESS_OFFSET as u64) * 257;
        assert!(
            largest < u64::from(KoalaBear::ORDER_U32),
            "{field} {name}: a constraint can reach {largest}, past the field"
        );
    }
}

#[test]
fn equations_are_sound_and_complete_in_the_worst_case() {
    check_bounds("secp256k1", &Secp256k1BaseField::modulus(), 32);
    check_bounds("secp256r1", &Secp256r1BaseField::modulus(), 32);
    check_bounds("bn254", &Bn254BaseField::modulus(), 32);
    check_bounds("bls12-381", &Bls381BaseField::modulus(), 48);
}

// ---- The edges of the field ----

/// Operands at the edges of the field below `p`, and two random ones.
fn edges(p: &BigUint, rng: &mut StdRng) -> Vec<BigUint> {
    let mut all_ff = (BigUint::one() << p.bits()) - 1u32;
    while &all_ff >= p {
        all_ff >>= 1;
    }
    vec![
        BigUint::zero(),
        BigUint::one(),
        BigUint::from(2u32),
        p >> 1,
        all_ff,
        p - 2u32,
        p - 1u32,
        rng.random_biguint(p.bits()) % p,
        rng.random_biguint(p.bits()) % p,
    ]
}

/// Every equation populates, its asserts included, for operands at the edges, as they would be in
/// a call on points that need not be on the curve.
fn edges_populate<E: EllipticCurve + WeierstrassParameters>() {
    let p = E::BaseField::modulus();
    let mut rng = StdRng::seed_from_u64(170);
    let values = edges(&p, &mut rng);
    let mut add = vec![F::ZERO; size_of::<WeierstrassAddAssignCols<u8, E::BaseField>>()];
    let mut double = vec![F::ZERO; size_of::<WeierstrassDoubleAssignCols<u8, E::BaseField>>()];
    for px in &values {
        for py in &values {
            if !py.is_zero() {
                WeierstrassDoubleAssignChip::<F, E>::populate_field_ops(
                    &mut vec![],
                    double.as_mut_slice().borrow_mut(),
                    px.clone(),
                    py.clone(),
                );
            }
            for qx in values.iter().filter(|qx| *qx != px) {
                for qy in &values {
                    WeierstrassAddAssignChip::<F, E>::populate_field_ops(
                        &mut vec![],
                        add.as_mut_slice().borrow_mut(),
                        px.clone(),
                        py.clone(),
                        qx.clone(),
                        qy.clone(),
                    );
                }
            }
        }
    }
}

fn fp2_edges_populate<P>()
where
    P: crate::chips::gadgets::utils::field_params::FpOpField,
{
    let p = P::modulus();
    let mut rng = StdRng::seed_from_u64(171);
    let values = edges(&p, &mut rng);
    let mut row = vec![F::ZERO; size_of::<Fp2MulCols<u8, P>>()];
    for a0 in &values {
        for a1 in &values {
            for b0 in &values {
                for b1 in &values {
                    Fp2MulChip::<F, P>::populate_field_ops(
                        &mut vec![],
                        row.as_mut_slice().borrow_mut(),
                        a0.clone(),
                        a1.clone(),
                        b0.clone(),
                        b1.clone(),
                    );
                }
            }
        }
    }
}

#[test]
fn equations_populate_at_the_edges_of_the_field() {
    edges_populate::<Secp256k1>();
    edges_populate::<Secp256r1>();
    edges_populate::<Bn254>();
    edges_populate::<Bls12381>();
    fp2_edges_populate::<Bn254Fp>();
    fp2_edges_populate::<Bls381Fp>();
}

// ---- The chips ----

const A: u64 = 0x10_0000;
const B: u64 = 0x10_1000;

/// The record of one ECALL of `syscall` on `A` and `B`, memory laid down as `image` has it.
fn emulate(syscall: SyscallCode, image: BTreeMap<u64, u64>) -> EmulationRecord {
    let program = Program {
        instructions: one_syscall(syscall, A, B).into(),
        pc_start: 0,
        pc_base: 0,
        memory_image: Arc::new(image),
        preprocessed_shape: None,
        profiled_functions: Default::default(),
    };
    let stdin = EmulatorStdin::new_builder::<KoalaBearPoseidon2>().finalize();
    test_rv64_emulate(Arc::new(program), stdin)
        .into_iter()
        .find(|record| !record.precompile_events.is_empty())
        .expect("the ECALL raised a precompile event")
}

/// Every row of `chip`'s trace for `record` satisfies the AIR, and its first row, with a column
/// in each of `tampered` moved by one, does not.
fn check_rows<C>(chip: &C, record: &EmulationRecord, tampered: &[usize])
where
    C: ChipBehavior<F, Record = EmulationRecord, Program = Program>
        + for<'a> p3_air::Air<crate::machine::debug_folder::DebugConstraintFolder<'a, F, EF>>,
{
    let trace = chip.generate_main(record, &mut EmulationRecord::default());
    for r in 0..trace.height() {
        let row = trace.row_slice(r).unwrap().to_vec();
        let failed = failures(chip, &row);
        assert!(failed.is_empty(), "{} row {r}: {failed:?}", chip.name());
    }
    let row = trace.row_slice(0).unwrap().to_vec();
    for &column in tampered {
        let mut row = row.clone();
        row[column] += F::ONE;
        assert!(
            !failures(chip, &row).is_empty(),
            "{}: column {column} moved and the row still holds",
            chip.name()
        );
    }
}

/// The column of `field` in a row of `cols`.
fn column_of<T>(cols: &T, field: &F) -> usize {
    (field as *const F as usize - cols as *const T as usize) / size_of::<F>()
}

fn chips_hold<E: EllipticCurve + WeierstrassParameters>(add: SyscallCode, double: SyscallCode)
where
    Limbs<F, <E::BaseField as NumLimbs>::Limbs>: Copy,
{
    let mut rng = StdRng::seed_from_u64(172);
    let g = E::ec_generator();
    for _ in 0..4 {
        let p = &g * rng.random_biguint(<E as EllipticCurve>::nb_scalar_bits() as u64);
        let mut q = &g * rng.random_biguint(<E as EllipticCurve>::nb_scalar_bits() as u64);
        if q.x == p.x {
            q = E::ec_double(&q);
        }

        let mut image = BTreeMap::new();
        put(&mut image, A, &point_dwords(&p));
        put(&mut image, B, &point_dwords(&q));
        let record = emulate(add, image);
        let chip = WeierstrassAddAssignChip::<F, E>::new();
        let trace = chip.generate_main(&record, &mut EmulationRecord::default());
        let mut row = trace.row_slice(0).unwrap().to_vec();
        let cols: &mut WeierstrassAddAssignCols<F, E::BaseField> = row.as_mut_slice().borrow_mut();
        let tampered = [
            column_of(cols, &cols.inverse_check.result[0]),
            column_of(cols, &cols.slope.result[0]),
            column_of(cols, &cols.slope.carry[0]),
            column_of(cols, &cols.x3_ins.witness[3]),
            column_of(cols, &cols.y3_ins.result[0]),
        ];
        check_rows(&chip, &record, &tampered);

        let mut image = BTreeMap::new();
        put(&mut image, A, &point_dwords(&p));
        let record = emulate(double, image);
        let chip = WeierstrassDoubleAssignChip::<F, E>::new();
        let trace = chip.generate_main(&record, &mut EmulationRecord::default());
        let mut row = trace.row_slice(0).unwrap().to_vec();
        let cols: &mut WeierstrassDoubleAssignCols<F, E::BaseField> =
            row.as_mut_slice().borrow_mut();
        let tampered = [
            column_of(cols, &cols.p_x_squared.result[0]),
            column_of(cols, &cols.inverse_check.result[0]),
            column_of(cols, &cols.slope.result[0]),
            column_of(cols, &cols.x3_ins.result[0]),
            column_of(cols, &cols.y3_ins.carry[0]),
        ];
        check_rows(&chip, &record, &tampered);
    }
}

fn fp2_chip_holds<P>(syscall: SyscallCode)
where
    P: crate::chips::gadgets::utils::field_params::FpOpField,
    Limbs<F, <P as NumLimbs>::Limbs>: Copy,
{
    let mut rng = StdRng::seed_from_u64(173);
    let p = P::modulus();
    let bytes = P::NUM_LIMBS;
    for _ in 0..4 {
        let element = |rng: &mut StdRng| dwords_of(&(rng.random_biguint(p.bits()) % &p), bytes);
        let mut image = BTreeMap::new();
        put(
            &mut image,
            A,
            &[element(&mut rng), element(&mut rng)].concat(),
        );
        put(
            &mut image,
            B,
            &[element(&mut rng), element(&mut rng)].concat(),
        );
        let record = emulate(syscall, image);
        let chip = Fp2MulChip::<F, P>::new();
        let trace = chip.generate_main(&record, &mut EmulationRecord::default());
        let mut row = trace.row_slice(0).unwrap().to_vec();
        let cols: &mut Fp2MulCols<F, P> = row.as_mut_slice().borrow_mut();
        let tampered = [
            column_of(cols, &cols.c0.result[0]),
            column_of(cols, &cols.c1.carry[0]),
            column_of(cols, &cols.c1.witness[5]),
        ];
        check_rows(&chip, &record, &tampered);
    }
}

#[test]
fn chip_rows_satisfy_the_equations_and_tampered_ones_do_not() {
    chips_hold::<Secp256k1>(SyscallCode::SECP256K1_ADD, SyscallCode::SECP256K1_DOUBLE);
    chips_hold::<Secp256r1>(SyscallCode::SECP256R1_ADD, SyscallCode::SECP256R1_DOUBLE);
    chips_hold::<Bn254>(SyscallCode::BN254_ADD, SyscallCode::BN254_DOUBLE);
    chips_hold::<Bls12381>(SyscallCode::BLS12381_ADD, SyscallCode::BLS12381_DOUBLE);
    fp2_chip_holds::<Bn254Fp>(SyscallCode::BN254_FP2_MUL);
    fp2_chip_holds::<Bls381Fp>(SyscallCode::BLS12381_FP2_MUL);
}
