//! The split of a secp256k1 scalar for the curve's endomorphism.
//!
//! `phi(x, y) = (beta * x, y)`, for a cube root `beta` of 1 in the base field, is the
//! multiplication by `lambda` on secp256k1. A scalar `k` written as `k1 + k2 * lambda` modulo the
//! group order `n`, with `k1` and `k2` of half its length, turns `[k]P` into
//! `[k1]P + [k2]phi(P)`, which takes half the doublings.
//!
//! The guest checks the congruence, and its result depends on nothing else. What this hook owes
//! the guest is a pair that fits the answer's width, for every scalar.

use super::fp::pad_to_be;
use num_bigint::{BigInt, Sign};
use std::sync::LazyLock;

/// The bytes of `|k1|` and of `|k2|` in the answer.
const HALF_LEN: usize = 16;

struct Lattice {
    /// The order of the group.
    n: BigInt,
    a1: BigInt,
    minus_b1: BigInt,
    a2: BigInt,
    b2: BigInt,
}

/// A basis `(a1, b1)`, `(a2, b2)` of the lattice of the pairs `(a, b)` with
/// `a + b * lambda = 0` modulo `n`: the one the extended Euclidean algorithm on `n` and `lambda`
/// gives. `b1` is negative, the other three are positive, and the determinant
/// `a1 * b2 - a2 * b1` is `n`.
static LATTICE: LazyLock<Lattice> = LazyLock::new(|| {
    let hex = |digits: &str| BigInt::parse_bytes(digits.as_bytes(), 16).unwrap();
    Lattice {
        n: hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),
        a1: hex("3086d221a7d46bcde86c90e49284eb15"),
        minus_b1: hex("e4437ed6010e88286f547fa90abfe4c3"),
        a2: hex("114ca50f7a8e2f3f657c1108d9d44cfd8"),
        b2: hex("3086d221a7d46bcde86c90e49284eb15"),
    }
});

/// `k`, big-endian in 32 bytes and below `n`, answered with 33 bytes: a byte whose bit 0 is set
/// when `k1` is negative and whose bit 1 is set when `k2` is, then `|k1|` and `|k2|`, big-endian
/// in 16 bytes each, with `k1 + k2 * lambda = k` modulo `n`.
pub fn hook_secp256k1_glv(buf: &[u8]) -> Vec<Vec<u8>> {
    let Lattice {
        n,
        a1,
        minus_b1,
        a2,
        b2,
    } = &*LATTICE;

    assert_eq!(buf.len(), 32, "GLV hook: the scalar takes 32 bytes");
    let k = BigInt::from_bytes_be(Sign::Plus, buf);
    assert!(&k < n, "GLV hook: the scalar is not below the group order");

    // Over the rationals `(k, 0) = x1 * (a1, b1) + x2 * (a2, b2)` with `x1 = b2 * k / n` and
    // `x2 = -b1 * k / n`, the determinant being `n`. Rounding both to `c1` and `c2` leaves
    // `(k1, k2) = e1 * (a1, b1) + e2 * (a2, b2)` with `|e1|` and `|e2|` at most a half: a pair of
    // the class of `(k, 0)`, with `|k1| <= (|a1| + |a2|) / 2` and `|k2| <= (|b1| + |b2|) / 2`,
    // both below 2^128.
    let c1 = round_div(b2 * &k, n);
    let c2 = round_div(minus_b1 * &k, n);
    let k1 = k - &c1 * a1 - &c2 * a2;
    let k2 = c1 * minus_b1 - c2 * b2;

    let mut answer =
        vec![u8::from(k1.sign() == Sign::Minus) | u8::from(k2.sign() == Sign::Minus) << 1];
    for half in [&k1, &k2] {
        assert!(
            half.bits() <= 8 * HALF_LEN as u64,
            "GLV hook: a half that does not fit"
        );
        answer.extend(pad_to_be(half.magnitude(), HALF_LEN));
    }
    vec![answer]
}

/// `a / b` to the nearest integer, a half going up, for `a >= 0` and `b > 0`.
fn round_div(a: BigInt, b: &BigInt) -> BigInt {
    (2 * a + b) / (2 * b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the doc of [`LATTICE`] says of the basis, and the bound the width of the answer rests
    /// on.
    #[test]
    fn the_basis_is_the_euclidean_one() {
        let Lattice {
            n,
            a1,
            minus_b1,
            a2,
            b2,
        } = &*LATTICE;
        let lambda = BigInt::parse_bytes(
            b"5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72",
            16,
        )
        .unwrap();

        // Remainders of the Euclidean algorithm on `n` and `lambda`, each beside its coefficient
        // of `lambda`: `r = s * n + t * lambda`, so `(r, -t)` is in the lattice. Down to the
        // first remainder below the square root of `n`, and one more.
        let mut rows = vec![(n.clone(), BigInt::from(0)), (lambda, BigInt::from(1))];
        loop {
            let [.., (r0, t0), (r1, t1)] = &rows[..] else {
                unreachable!()
            };
            let below = r1 * r1 < *n;
            let quotient = r0 / r1;
            let next = (r0 - &quotient * r1, t0 - &quotient * t1);
            rows.push(next);
            if below {
                break;
            }
        }
        let [.., (r_l, t_l), (r_l1, t_l1), (r_l2, t_l2)] = &rows[..] else {
            unreachable!()
        };
        let norm = |a: &BigInt, b: &BigInt| a * a + b * b;
        let (shorter_r, shorter_t) = if norm(r_l, t_l) <= norm(r_l2, t_l2) {
            (r_l, t_l)
        } else {
            (r_l2, t_l2)
        };

        // `(a1, b1)` is `(r, -t)` of the first row below the square root, and `(a2, b2)` that of
        // the shorter of its two neighbours.
        assert_eq!((a1, minus_b1), (r_l1, t_l1));
        assert_eq!((a2, b2), (shorter_r, &-shorter_t));
        for positive in [a1, minus_b1, a2, b2] {
            assert_eq!(positive.sign(), Sign::Plus);
        }
        assert_eq!(a1 * b2 + a2 * minus_b1, *n);

        // `|k1| <= (a1 + a2) / 2` and `|k2| <= (-b1 + b2) / 2`: both fit the bytes of a half.
        let twice_the_width = BigInt::from(1) << (8 * HALF_LEN + 1);
        assert!(a1 + a2 < twice_the_width && minus_b1 + b2 < twice_the_width);
    }
}
