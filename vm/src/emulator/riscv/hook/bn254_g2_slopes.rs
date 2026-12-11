//! The slopes of the steps that precompute a BN254 Miller loop's lines in affine coordinates.
//!
//! The guest's precomputation for a point `Q` of G2 walks `[6x + 2]Q` by `ATE_LOOP_COUNT_NAF`, a
//! doubling for each digit and an addition of `Q` or `-Q` for each digit that is not zero, then
//! adds `pi(Q)` and takes the line through `-pi^2(Q)`. Each step divides once in `Fq2`. This hook
//! gives every step's slope; the guest checks each with one multiplication, so the answer is not
//! trusted.

use ark_bn254::{Fq, Fq2};
use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};
use num_bigint::BigUint;

/// The digits of `6x + 2` after the first, the highest first, `3` standing for `-1`: the guest's
/// `ATE_LOOP_COUNT_NAF`. They are signed binary digits, though not the non-adjacent form.
const ATE_LOOP_COUNT_NAF: [u8; 64] = [
    1, 0, 1, 0, 0, 0, 3, 0, 3, 0, 0, 0, 3, 0, 1, 0, 3, 0, 0, 3, 0, 0, 0, 0, 0, 1, 0, 0, 3, 0, 1, 0,
    0, 3, 0, 0, 0, 0, 3, 0, 1, 0, 0, 0, 3, 0, 3, 0, 0, 1, 0, 0, 0, 3, 0, 0, 3, 0, 1, 0, 1, 0, 0, 0,
];

/// The bytes of a coefficient in `Fq`.
const FQ_BYTES: usize = 32;

type Point = (Fq2, Fq2);

/// `Q`, `pi(Q)` and `-pi^2(Q)`, each as `x` then `y`, each coordinate as its two coefficients in
/// `Fq`, real part first, big-endian in 32 bytes each and below the modulus: 384 bytes.
///
/// Answered with the slopes of the steps in order, each as its two coefficients, real part
/// first, little-endian in 32 bytes each: 87 slopes, or nothing when a step divides by zero.
pub fn hook_bn254_g2_slopes(buf: &[u8]) -> Vec<Vec<u8>> {
    assert_eq!(
        buf.len(),
        12 * FQ_BYTES,
        "G2 slopes hook: the request takes three points of 128 bytes"
    );
    let fq: Vec<Fq> = buf
        .as_chunks::<FQ_BYTES>()
        .0
        .iter()
        .map(|bytes| {
            assert!(
                BigUint::from_bytes_be(bytes) < BigUint::from(Fq::MODULUS),
                "G2 slopes hook: a coefficient that is not below the modulus"
            );
            Fq::from_be_bytes_mod_order(bytes)
        })
        .collect();
    let fq2 = |i: usize| Fq2::new(fq[2 * i], fq[2 * i + 1]);
    let point = |i: usize| (fq2(2 * i), fq2(2 * i + 1));

    let Some(slopes) = slopes(point(0), point(1), point(2)) else {
        return vec![vec![]];
    };
    let mut answer = Vec::with_capacity(slopes.len() * 2 * FQ_BYTES);
    for lambda in slopes {
        for c in [lambda.c0, lambda.c1] {
            answer.extend(c.into_bigint().to_bytes_le());
        }
    }
    vec![answer]
}

/// The slope `num / den`, if `den` is not zero.
fn slope(num: Fq2, den: Fq2) -> Option<Fq2> {
    Some(num * den.inverse()?)
}

/// The slopes of the guest's steps for `q`, whose last two steps take `q1` and `q2`.
fn slopes(q: Point, q1: Point, q2: Point) -> Option<Vec<Fq2>> {
    let mut slopes = Vec::with_capacity(87);
    let mut t = q;
    let neg_q = (q.0, -q.1);

    let add = |t: &mut Point, b: Point, slopes: &mut Vec<Fq2>| -> Option<()> {
        let lambda = slope(t.1 - b.1, t.0 - b.0)?;
        let x3 = lambda.square() - t.0 - b.0;
        let y3 = lambda * (t.0 - x3) - t.1;
        *t = (x3, y3);
        slopes.push(lambda);
        Some(())
    };

    for digit in ATE_LOOP_COUNT_NAF {
        let x_sq = t.0.square();
        let lambda = slope(x_sq + x_sq + x_sq, t.1.double())?;
        let x3 = lambda.square() - t.0.double();
        let y3 = lambda * (t.0 - x3) - t.1;
        t = (x3, y3);
        slopes.push(lambda);

        match digit {
            1 => add(&mut t, q, &mut slopes)?,
            3 => add(&mut t, neg_q, &mut slopes)?,
            _ => {}
        }
    }
    add(&mut t, q1, &mut slopes)?;
    slopes.push(slope(t.1 - q2.1, t.0 - q2.0)?);

    Some(slopes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::g2::{G2_GENERATOR_X, G2_GENERATOR_Y};
    use std::time::Instant;

    /// The time of a request: run it alone and in release,
    /// `cargo test --release -p pico-vm --lib -- --ignored --nocapture bn254_g2_slopes::tests::timing`.
    #[test]
    #[ignore = "a measurement: run it alone, in release, with --nocapture"]
    fn timing() {
        // The generator three times: the hook walks any points that divide by no zero.
        let request: Vec<u8> = [G2_GENERATOR_X, G2_GENERATOR_Y]
            .repeat(3)
            .into_iter()
            .flat_map(|c| [c.c0, c.c1])
            .flat_map(|c| c.into_bigint().to_bytes_be())
            .collect();
        assert_eq!(hook_bn254_g2_slopes(&request)[0].len(), 87 * 64);
        for _ in 0..3 {
            let start = Instant::now();
            for _ in 0..1000 {
                std::hint::black_box(hook_bn254_g2_slopes(std::hint::black_box(&request)));
            }
            println!("{:?} a request", start.elapsed() / 1000);
        }
    }
}
