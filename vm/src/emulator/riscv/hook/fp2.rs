//! Hooks for `Fp2 = Fp[u] / (u^2 + 1)` over any prime `p = 3 mod 4`, where `-1` is not a square.
//! BN254 and BLS12-381 both build their quadratic extension this way.
//!
//! An element travels as `c0 || c1` for `c0 + c1 * u`, each coefficient big-endian in `len` bytes.

use super::fp::pad_to_be;
use num_bigint::BigUint;
use num_traits::{One, Zero};

type Fp2 = (BigUint, BigUint);

/// `len || element || modulus`, answered with the inverse of the element.
pub fn hook_fp2_inverse(buf: &[u8]) -> Vec<Vec<u8>> {
    let (len, values) = split_request(buf, 3);
    let modulus = &values[2];
    check_modulus(modulus);
    let (c0, c1) = canonical(&values[0], &values[1], modulus);

    assert!(!c0.is_zero() || !c1.is_zero(), "Fp2 hook: inverse of zero");

    // 1 / (c0 + c1 * u) = (c0 - c1 * u) / (c0^2 + c1^2). The norm of a non-zero element is not
    // zero, because -1 is not a square.
    let norm = (&c0 * &c0 + &c1 * &c1) % modulus;
    let norm_inverse = norm.modpow(&(modulus - 2u32), modulus);
    let inverse = (
        c0 * &norm_inverse % modulus,
        neg(&(c1 * &norm_inverse % modulus), modulus),
    );

    vec![encode(&inverse, len)]
}

/// `len || element || modulus || nqr`, where `nqr` is an element that is not a square.
///
/// Answered with `[1]` and a square root of the element, or, when it has none, with `[0]` and a
/// square root of `nqr * element`. Which of the two roots is part of the protocol: the one
/// Algorithm 9 of <https://eprint.iacr.org/2012/685> gives.
pub fn hook_fp2_sqrt(buf: &[u8]) -> Vec<Vec<u8>> {
    let (len, values) = split_request(buf, 5);
    let modulus = &values[2];
    check_modulus(modulus);
    let element = canonical(&values[0], &values[1], modulus);
    let nqr = canonical(&values[3], &values[4], modulus);

    if let Some(root) = sqrt(&element, modulus) {
        return vec![vec![1], encode(&root, len)];
    }

    let root = sqrt(&mul(&nqr, &element, modulus), modulus)
        .expect("Fp2 hook: neither the element nor nqr * element has a square root");

    vec![vec![0], encode(&root, len)]
}

/// The request's `count` values of `len` bytes each, after its 4-byte big-endian `len`.
fn split_request(buf: &[u8], count: usize) -> (usize, Vec<BigUint>) {
    assert!(buf.len() >= 4, "Fp2 hook: request has no length prefix");

    let len = u32::from_be_bytes(buf[0..4].try_into().unwrap()) as usize;

    assert!(
        len != 0 && buf.len() == 4 + count * len,
        "Fp2 hook: invalid buffer length"
    );

    let values = buf[4..].chunks(len).map(BigUint::from_bytes_be).collect();

    (len, values)
}

/// `u^2 = -1` defines a field only where `-1` is not a square.
fn check_modulus(modulus: &BigUint) {
    assert!(
        modulus % 4u32 == BigUint::from(3u32),
        "Fp2 hook: the modulus must be 3 mod 4"
    );
}

/// The element `c0 + c1 * u`, which must be in canonical form.
fn canonical(c0: &BigUint, c1: &BigUint, modulus: &BigUint) -> Fp2 {
    assert!(
        c0 < modulus && c1 < modulus,
        "Fp2 hook: a coefficient is not less than the modulus"
    );

    (c0.clone(), c1.clone())
}

fn encode(x: &Fp2, len: usize) -> Vec<u8> {
    let mut bytes = pad_to_be(&x.0, len);
    bytes.extend(pad_to_be(&x.1, len));
    bytes
}

fn neg(x: &BigUint, p: &BigUint) -> BigUint {
    (p - x) % p
}

fn mul(a: &Fp2, b: &Fp2, p: &BigUint) -> Fp2 {
    (
        (&a.0 * &b.0 + neg(&(&a.1 * &b.1 % p), p)) % p,
        (&a.0 * &b.1 + &a.1 * &b.0) % p,
    )
}

fn pow(base: &Fp2, exponent: &BigUint, p: &BigUint) -> Fp2 {
    let mut result = (BigUint::one(), BigUint::zero());

    for i in (0..exponent.bits()).rev() {
        result = mul(&result, &result, p);
        if exponent.bit(i) {
            result = mul(&result, base, p);
        }
    }

    result
}

/// Algorithm 9 of <https://eprint.iacr.org/2012/685>.
fn sqrt(a: &Fp2, p: &BigUint) -> Option<Fp2> {
    if a.0.is_zero() && a.1.is_zero() {
        return Some(a.clone());
    }

    let a1 = pow(a, &((p - 3u32) / 4u32), p);
    let x0 = mul(&a1, a, p);
    let alpha = mul(&a1, &x0, p);

    let root = if alpha == (p - 1u32, BigUint::zero()) {
        // u * x0
        (neg(&x0.1, p), x0.0)
    } else {
        let b = pow(&((&alpha.0 + 1u32) % p, alpha.1), &((p - 1u32) / 2u32), p);
        mul(&b, &x0, p)
    };

    (mul(&root, &root, p) == *a).then_some(root)
}
