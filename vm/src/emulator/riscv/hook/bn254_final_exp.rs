//! A witness that the final exponentiation of a BN254 Miller loop's output is 1.
//!
//! The pairing check asks whether `f^h = 1` for `h = (q^12 - 1) / r`. That holds exactly when
//! there are `c != 0` and `i` in `{0, 1, 2}` with `f * w^i = c^lambda`, where
//! `lambda = 6x + 2 + q - q^2 + q^3` is the multiple of `r` the Miller loop walks and `w` a 27th
//! root of unity: Novakovic and Eagen, "On Proving Pairings", ePrint 2024/640. The guest checks
//! that equation in place of raising to `h`, and its result depends on nothing else. This hook
//! finds `c` and `i`, or says there are none.
//!
//! The elements with `f^h = 1` are a cyclic group of order `h = 27 * l`, with 3 not in `l`: the
//! product of its part of order 27, the powers of `w`, and its part of order `l`. In the second
//! `lambda` has an inverse; in the first the equation is solved by looking.

use ark_bn254::{Fq, Fq12, Fq2, Fq6};
use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField, Zero};
use num_bigint::BigUint;
use std::sync::LazyLock;

/// The bytes of a coefficient in `Fq`, and of an element of `Fq12`.
const FQ_BYTES: usize = 32;
const FQ12_BYTES: usize = 12 * FQ_BYTES;

struct Constants {
    /// The powers of `w`, the 27th root of unity the guest multiplies by.
    roots: [Fq12; 27],
    /// Raising to this is the projection to the part of order 27.
    to_part_27: Vec<u64>,
    /// Raising to this is the projection to the part of order `l`, then the inverse of raising
    /// to `lambda` there.
    lambda_root_in_part_l: Vec<u64>,
    lambda: Vec<u64>,
    lambda_mod_27: usize,
}

static CONSTANTS: LazyLock<Constants> = LazyLock::new(|| {
    let x = BigUint::from(4965661367192848881u64);
    let q = 36u8 * x.pow(4) + 36u8 * x.pow(3) + 24u8 * x.pow(2) + 6u8 * &x + 1u8;
    let r = 36u8 * x.pow(4) + 36u8 * x.pow(3) + 18u8 * x.pow(2) + 6u8 * &x + 1u8;
    let order = q.pow(12) - 1u8;
    let h = &order / &r;
    let lambda = 6u8 * &x + 2u8 + &q + q.pow(3) - q.pow(2);
    let twenty_seven = BigUint::from(27u8);
    let l = &h / &twenty_seven;
    let inverse = |a: &BigUint, m: &BigUint| a.modinv(m).expect("coprime");

    // `w` is the tower's generator to the power (q^12 - 1) / 27: a multiple of `v`.
    let generator = Fq12::new(Fq6::ZERO, Fq6::ONE);
    let w = generator.pow((&order / &twenty_seven).to_u64_digits());
    let mut roots = [Fq12::ONE; 27];
    for j in 1..27 {
        roots[j] = roots[j - 1] * w;
    }
    assert!(roots[26] * w == Fq12::ONE && roots[9] != Fq12::ONE);

    Constants {
        roots,
        to_part_27: (&l * inverse(&l, &twenty_seven) % &h).to_u64_digits(),
        lambda_root_in_part_l: (&twenty_seven * inverse(&twenty_seven, &l) % &h
            * inverse(&lambda, &l)
            % &h)
            .to_u64_digits(),
        lambda_mod_27: (&lambda % &twenty_seven)
            .to_u64_digits()
            .first()
            .copied()
            .unwrap_or(0) as usize,
        lambda: lambda.to_u64_digits(),
    }
});

/// `f` as its twelve coefficients in `Fq`, big-endian in 32 bytes each and below the modulus:
/// those of `c0` before those of `c1`, and in each the three coefficients in `Fq2` in order,
/// real part first. Answered with the one byte 0 when the final exponentiation of `f` is not 1,
/// and otherwise with the byte 1, then `i`, then `c` in the same layout, where
/// `f * w^i = c^lambda`.
pub fn hook_bn254_final_exp(buf: &[u8]) -> Vec<Vec<u8>> {
    assert_eq!(
        buf.len(),
        FQ12_BYTES,
        "final exponentiation hook: the element takes 384 bytes"
    );
    let coefficients: Vec<Fq> = buf
        .as_chunks::<FQ_BYTES>()
        .0
        .iter()
        .map(|bytes| {
            assert!(
                BigUint::from_bytes_be(bytes) < BigUint::from(Fq::MODULUS),
                "final exponentiation hook: a coefficient that is not below the modulus"
            );
            Fq::from_be_bytes_mod_order(bytes)
        })
        .collect();
    let c = |i: usize| Fq2::new(coefficients[2 * i], coefficients[2 * i + 1]);
    let f = Fq12::new(Fq6::new(c(0), c(1), c(2)), Fq6::new(c(3), c(4), c(5)));

    let Some((c, i)) = witness(&f) else {
        return vec![vec![0]];
    };
    let mut answer = vec![1, i];
    for fq6 in [c.c0, c.c1] {
        for fq2 in [fq6.c0, fq6.c1, fq6.c2] {
            for fq in [fq2.c0, fq2.c1] {
                answer.extend(fq.into_bigint().to_bytes_be());
            }
        }
    }
    vec![answer]
}

/// `c` and `i` with `f * w^i = c^lambda`, if the final exponentiation of `f` is 1.
fn witness(f: &Fq12) -> Option<(Fq12, u8)> {
    let constants = &*CONSTANTS;
    if f.is_zero() {
        return None;
    }
    // The part of order 27 is `w^j`. An `f` whose final exponentiation is not 1 need not have
    // one among the powers of `w`.
    let part_27 = f.pow(&constants.to_part_27);
    let j = constants.roots.iter().position(|root| *root == part_27)?;
    // `c`'s part of order 27 is `w^t` with `lambda * t = j + i` modulo 27. 3 divides `lambda`
    // once, so exactly one `i` has such a `t`.
    let (i, t) = (0..3).find_map(|i| {
        (0..27)
            .find(|t| (constants.lambda_mod_27 * t) % 27 == (j + i) % 27)
            .map(|t| (i, t))
    })?;
    let c = constants.roots[t] * f.pow(&constants.lambda_root_in_part_l);
    // The formulas give a witness exactly when the final exponentiation of `f` is 1, and this is
    // the equation the guest checks.
    (c.pow(&constants.lambda) == *f * constants.roots[i]).then_some((c, i as u8))
}
