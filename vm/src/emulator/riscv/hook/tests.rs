//! Known answers for every hook in [`default_hook_map`].
//!
//! The guest decides how many values to read next from a hook's first answer and constrains the
//! rest, so a changed answer sends it down another path, or to a proof that cannot be satisfied.
//! The decompression hint's protocol is tested beside its chip, in
//! `chips::precompiles::edwards::tests`; it appears here for the requests those tests leave out.

use super::{
    default_hook_map, FD_BLS12_381_FINAL_EXP, FD_BLS12_381_INVERSE, FD_BLS12_381_SQRT,
    FD_BN254_FINAL_EXP, FD_BN254_G2_SLOPES, FD_EDDECOMPRESS, FD_FP2_INV, FD_FP2_SQRT, FD_FP_INV,
    FD_FP_SQRT, FD_SECP256K1_GLV, SECP256K1_ECRECOVER,
};
use crate::chips::gadgets::{
    curves::{
        edwards::{
            ed25519::{Ed25519BaseField, Ed25519Parameters},
            EdwardsParameters,
        },
        weierstrass::{
            bls381::Bls381BaseField,
            bn254::Bn254BaseField,
            secp256k1::{Secp256k1BaseField, Secp256k1Parameters},
            WeierstrassParameters,
        },
    },
    utils::field_params::FieldParameters,
};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use std::panic::catch_unwind;

/// A request, and the answer it must get; `None` for a request the hook must refuse by panicking.
type Case = (Vec<u8>, Option<Vec<Vec<u8>>>);

/// The fds are protocol, shared with the guest's `sdk/patch-libs/src/io.rs`: renumbering one here
/// strands every guest built against it.
#[test]
fn the_default_hook_map_serves_exactly_the_hook_fds() {
    let mut served: Vec<u32> = default_hook_map().keys().copied().collect();
    served.sort_unstable();
    assert_eq!(served, [5, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]);
}

#[test]
fn every_hook_gives_its_known_answers() {
    let hooks = default_hook_map();
    let cases = [
        (SECP256K1_ECRECOVER, ecrecover_cases()),
        (FD_EDDECOMPRESS, ed_decompress_cases()),
        (FD_FP_SQRT, fp_sqrt_cases()),
        (FD_FP_INV, fp_inverse_cases()),
        (FD_BLS12_381_SQRT, bls12_381_sqrt_cases()),
        (FD_BLS12_381_INVERSE, bls12_381_inverse_cases()),
        (FD_FP2_INV, fp2_inverse_cases()),
        (FD_FP2_SQRT, fp2_sqrt_cases()),
        (FD_SECP256K1_GLV, secp256k1_glv_cases()),
        (FD_BN254_FINAL_EXP, bn254_final_exp_cases()),
        (FD_BLS12_381_FINAL_EXP, bls12_381_final_exp_cases()),
        (FD_BN254_G2_SLOPES, bn254_g2_slopes_cases()),
    ];

    let mut covered: Vec<u32> = cases.iter().map(|(fd, _)| *fd).collect();
    covered.sort_unstable();
    let mut served: Vec<u32> = hooks.keys().copied().collect();
    served.sort_unstable();
    assert_eq!(covered, served, "every served fd needs known answers here");

    for (fd, cases) in &cases {
        let hook = hooks[fd];
        for (i, (request, expected)) in cases.iter().enumerate() {
            match (catch_unwind(|| hook(request)), expected) {
                (Ok(answer), Some(expected)) => {
                    assert_eq!(&answer, expected, "fd {fd}, case {i}: wrong answer")
                }
                (Err(_), None) => {}
                (Ok(answer), None) => {
                    panic!("fd {fd}, case {i}: answered {answer:?} where it must refuse")
                }
                (Err(_), Some(_)) => panic!("fd {fd}, case {i}: refused where it must answer"),
            }
        }
    }
}

/// `flags || r || alpha`, where the top bit of `flags` asks for an odd `y`. `r` is the
/// generator's `x`, so `alpha = x^3 + 7` has the roots `y` and `-y`.
fn ecrecover_cases() -> Vec<Case> {
    let p = Secp256k1BaseField::modulus();
    let (x, y) = Secp256k1Parameters::generator();
    let alpha = (x.pow(3) + 7u32) % &p;
    // 3 is the hook's non-residue: `3 * alpha` is not a square, and the hook answers with a root
    // of `9 * alpha`: `3y` or `-3y`.
    let non_square = (&alpha * 3u32) % &p;
    let request_with_r = |flags: u8, r: &BigUint, alpha: &BigUint| {
        let mut buf = vec![flags];
        buf.extend(be(r, 32));
        buf.extend(be(alpha, 32));
        buf
    };
    let request = |flags: u8, alpha: &BigUint| request_with_r(flags, &x, alpha);
    // `x^-1` modulo the group order.
    let r_inv = be_hex(
        "1dd887b3eaf153260a95e8b9fd31f60ac115d26ccbe1f572c0b8d7a6dec520fe",
        32,
    );
    // The generator's `y` is even.
    let (y_even, y_odd) = (be(&y, 32), be(&(&p - &y), 32));
    vec![
        (
            request(0, &alpha),
            Some(vec![vec![1], y_even, r_inv.clone()]),
        ),
        (request(0x80, &alpha), Some(vec![vec![1], y_odd, r_inv])),
        (
            request(0, &non_square),
            Some(vec![vec![0], be(&(&p - &y * 3u32), 32)]),
        ),
        (request(0, &BigUint::zero()), Some(vec![vec![0]])),
        // `r = 0` has no inverse, even beside an `alpha` with a root.
        (
            request_with_r(0, &BigUint::zero(), &alpha),
            Some(vec![vec![0]]),
        ),
        // `r` is not canonical.
        (request_with_r(0, &p, &alpha), None),
        (vec![0; 64], Some(vec![vec![0]])),
    ]
}

/// The compressed point, then the guest's `v = d*y^2 + 1`, both little-endian.
fn ed_decompress_cases() -> Vec<Case> {
    let p = Ed25519BaseField::modulus();
    let v = |y: &BigUint| ((y * y) % &p * Ed25519Parameters::d_biguint() + BigUint::one()) % &p;
    let request_with_v = |y: &BigUint, negative: bool, v: &BigUint| {
        let mut buf = le(y, 32);
        if negative {
            buf[31] |= 0x80;
        }
        buf.extend(le(v, 32));
        buf
    };
    let request = |y: &BigUint, negative: bool| request_with_v(y, negative, &v(y));
    let (_, basepoint_y) = Ed25519Parameters::generator();
    vec![
        // The sign bit is the syscall's, not part of `y`.
        (request(&basepoint_y, true), Some(vec![vec![1]])),
        // `v` is not reduced.
        (
            request_with_v(&basepoint_y, false, &(v(&basepoint_y) + &p)),
            None,
        ),
        // `y = 2` is the smallest canonical `y` off the curve: `v^-1` and a root of `2 * u/v`.
        (
            request(&BigUint::from(2u32), false),
            Some(vec![
                vec![0],
                unhex("3651c90543fd9fdbaa1718094ddb713267c14fe8d62d9ac9da9f3bd745045a75"),
                unhex("12602e991ffb040ef76aac57d447726fac039ca99b8cb989e67ec816ef37ba3e"),
            ]),
        ),
    ]
}

/// `len || element || modulus || nqr`, each big-endian in `len` bytes. 23 and the secp256k1
/// prime are 3 mod 4, 17 and 2^255 - 19 are 1 mod 4, which takes the two square-root
/// algorithms; the 32-byte requests show byte order, which a one-byte request cannot.
fn fp_sqrt_cases() -> Vec<Case> {
    let n = |x: u32| BigUint::from(x);
    let secp256k1 = Secp256k1BaseField::modulus();
    let ed25519 = Ed25519BaseField::modulus();
    let answer =
        |is_square: u8, root: &BigUint, len: usize| Some(vec![vec![is_square], be(root, len)]);
    vec![
        (fp_request(1, &[&n(4), &n(23), &n(5)]), answer(1, &n(2), 1)),
        // 5 is not a square mod 23; 18 is a root of 5 * 5.
        (fp_request(1, &[&n(5), &n(23), &n(5)]), answer(0, &n(18), 1)),
        (fp_request(1, &[&n(0), &n(23), &n(5)]), answer(1, &n(0), 1)),
        (fp_request(1, &[&n(4), &n(17), &n(3)]), answer(1, &n(2), 1)),
        // 3 is not a square mod 17; 14 is a root of 3 * 3.
        (fp_request(1, &[&n(3), &n(17), &n(3)]), answer(0, &n(14), 1)),
        (
            fp_request(32, &[&n(4), &secp256k1, &n(3)]),
            answer(1, &n(2), 32),
        ),
        // 12 is not a square mod the secp256k1 prime; the root of 36 is `-6`.
        (
            fp_request(32, &[&n(12), &secp256k1, &n(3)]),
            answer(0, &(&secp256k1 - 6u32), 32),
        ),
        (
            fp_request(32, &[&n(4), &ed25519, &n(2)]),
            answer(1, &(&ed25519 - 2u32), 32),
        ),
        // 2 is not a square mod 2^255 - 19; the root of 4 is `-2`.
        (
            fp_request(32, &[&n(2), &ed25519, &n(2)]),
            answer(0, &(&ed25519 - 2u32), 32),
        ),
        // The BN254 base field, with the bn fork's non-residue.
        (
            fp_request(32, &[&BigUint::from(348579348568u64), &Bn254BaseField::modulus(), &n(3)]),
            Some(vec![
                vec![1],
                be(
                    &dec("5204065062716160319596273903996315000119019512886596366359652578430118331601"),
                    32,
                ),
            ]),
        ),
        // The element, then the non-residue, not canonical; then truncated.
        (fp_request(1, &[&n(23), &n(23), &n(5)]), None),
        (fp_request(1, &[&n(5), &n(23), &n(23 + 5)]), None),
        (vec![0, 0, 0, 1, 4, 23], None),
    ]
}

/// `len || element || modulus`, each big-endian in `len` bytes.
fn fp_inverse_cases() -> Vec<Case> {
    let n = |x: u32| BigUint::from(x);
    let secp256k1 = Secp256k1BaseField::modulus();
    vec![
        (fp_request(1, &[&n(5), &n(23)]), Some(vec![vec![14]])),
        (
            fp_request(32, &[&n(5), &secp256k1]),
            Some(vec![be_hex(
                "99999999999999999999999999999999999999999999999999999998fffffdb6",
                32,
            )]),
        ),
        (fp_request(1, &[&n(0), &n(23)]), None),
        (vec![0, 0, 0, 1, 5], None),
    ]
}

/// A 48-byte big-endian element. The BLS12-381 prime is 3 mod 4.
fn bls12_381_sqrt_cases() -> Vec<Case> {
    let p = Bls381BaseField::modulus();
    vec![
        (
            bls12_381_element(4),
            Some(vec![vec![1], be(&(&p - 2u32), 48)]),
        ),
        // 2 is the hook's non-residue: 5 is not a square, and the answer is a root of 10.
        (
            bls12_381_element(5),
            Some(vec![
                vec![0],
                be_hex(
                    "02782469829c84f8970eb3cb2b699ed6886076ad6283d5f2b25133269c0244c68ebd66819ae0540ed5329791c9d9696a",
                    48,
                ),
            ]),
        ),
        (bls12_381_element(0), Some(vec![vec![1], vec![0; 48]])),
        (vec![0; 47], None),
    ]
}

fn bls12_381_inverse_cases() -> Vec<Case> {
    let p = Bls381BaseField::modulus();
    vec![
        // `(p + 1) / 4`, as the prime is 3 mod 4.
        (
            bls12_381_element(4),
            Some(vec![be(&((&p + 1u32) / 4u32), 48)]),
        ),
        (
            bls12_381_element(5),
            Some(vec![be_hex(
                "0a66d3f74a33290a84717648e7b7debc8e961e352e353ab2f613877395e06274d911999913bb33331732ccccccccaaab",
                48,
            )]),
        ),
        (bls12_381_element(0), None),
        (vec![0; 47], None),
    ]
}

/// `len || c0 || c1 || modulus`, each big-endian in `len` bytes, for `c0 + c1 * u` with
/// `u^2 = -1`. 7, 23 and the BN254 and BLS12-381 primes are 3 mod 4.
fn fp2_inverse_cases() -> Vec<Case> {
    let n = |x: u32| BigUint::from(x);
    let bn254 = Bn254BaseField::modulus();
    let bls12_381 = Bls381BaseField::modulus();
    let answer = |c0: &[u8], c1: &[u8]| Some(vec![[c0, c1].concat()]);
    vec![
        // (1 + u)(4 + 3u) = 1 + 7u.
        (fp_request(1, &[&n(1), &n(1), &n(7)]), answer(&[4], &[3])),
        // 5u * 9u = -45.
        (fp_request(1, &[&n(0), &n(5), &n(23)]), answer(&[0], &[9])),
        (
            fp_request(32, &[&n(3), &n(5), &bn254]),
            answer(
                &be_hex(
                    "29467f25c013bd50c2db0e48d7df43d75b9408129cd9871e1cb2595ec7b5e717",
                    32,
                ),
                &be_hex(
                    "2c1f3877cd52e4dabea38adb1bb9b273738c95deee49a2175c780742019f232a",
                    32,
                ),
            ),
        ),
        (
            fp_request(48, &[&n(3), &n(5), &bls12_381]),
            answer(
                &be_hex(
                    "14a67f2af16d19020e77d801ade9457dded734711bbc7fd43b5b7a16698c873acd101e1d14594b4b13b3e969696925a6",
                    48,
                ),
                &be_hex(
                    "11974fe235f4a3867e1a3cbf0f67e5dd003294f80e2550726b73d9c73d77b590e792787796132d2cfdd225a5a5a56bec",
                    48,
                ),
            ),
        ),
        // Zero; a coefficient that is not canonical; a prime that is 1 mod 4; truncated; a length
        // of zero.
        (fp_request(1, &[&n(0), &n(0), &n(23)]), None),
        (fp_request(1, &[&n(23), &n(1), &n(23)]), None),
        (fp_request(1, &[&n(1), &n(1), &n(13)]), None),
        (vec![0, 0, 0, 1, 1, 1], None),
        (vec![0, 0, 0, 0], None),
    ]
}

/// `len || c0 || c1 || modulus || nqr`, each coefficient big-endian in `len` bytes. `1 + 2u` is
/// not a square mod 23, `2 + u` is the bn fork's non-square and `1 + u` the bls12_381 fork's.
fn fp2_sqrt_cases() -> Vec<Case> {
    let n = |x: u32| BigUint::from(x);
    let bn254 = Bn254BaseField::modulus();
    let bls12_381 = Bls381BaseField::modulus();
    let request = |c0: &BigUint, c1: &BigUint| fp_request(1, &[c0, c1, &n(23), &n(1), &n(2)]);
    let answer = |is_square: u8, c0: &BigUint, c1: &BigUint, len: usize| {
        Some(vec![vec![is_square], [be(c0, len), be(c1, len)].concat()])
    };
    // (3 + 5u)^2 = -16 + 30u in any of these fields.
    let square = |p: &BigUint| (p - 16u32, n(30));
    let (bn254_square, bls12_381_square) = (square(&bn254), square(&bls12_381));
    vec![
        (request(&n(4), &n(0)), answer(1, &n(2), &n(0), 1)),
        // -4 has the root 2u: the element is in the base field and its root is not.
        (request(&n(19), &n(0)), answer(1, &n(0), &n(2), 1)),
        // (2 + u)^2 = 3 + 4u.
        (request(&n(3), &n(4)), answer(1, &n(2), &n(1), 1)),
        // 1 + 2u is not a square; the answer is a root of (1 + 2u)^2.
        (request(&n(1), &n(2)), answer(0, &n(1), &n(2), 1)),
        (request(&n(0), &n(0)), answer(1, &n(0), &n(0), 1)),
        // Of the two roots of (3 + 5u)^2 the algorithm gives -(3 + 5u) over BN254 and 3 + 5u
        // over BLS12-381.
        (
            fp_request(
                32,
                &[&bn254_square.0, &bn254_square.1, &bn254, &n(2), &n(1)],
            ),
            answer(1, &(&bn254 - 3u32), &(&bn254 - 5u32), 32),
        ),
        (
            fp_request(
                48,
                &[
                    &bls12_381_square.0,
                    &bls12_381_square.1,
                    &bls12_381,
                    &n(1),
                    &n(1),
                ],
            ),
            answer(1, &n(3), &n(5), 48),
        ),
        // The roots of 1 and of -1 over BLS12-381: -1 and -u.
        (
            fp_request(48, &[&n(1), &n(0), &bls12_381, &n(1), &n(1)]),
            answer(1, &(&bls12_381 - 1u32), &n(0), 48),
        ),
        (
            fp_request(
                48,
                &[&(&bls12_381 - 1u32), &n(0), &bls12_381, &n(1), &n(1)],
            ),
            answer(1, &n(0), &(&bls12_381 - 1u32), 48),
        ),
        // The root of -1 over BN254: u.
        (
            fp_request(32, &[&(&bn254 - 1u32), &n(0), &bn254, &n(2), &n(1)]),
            answer(1, &n(0), &n(1), 32),
        ),
        // A square over BN254 and its root, as the bn fork's tests have them.
        (
            fp_request(
                32,
                &[
                    &dec("3345897230485723946872934576923485762803457692345760237495682347502347589474"),
                    &dec("1234912378405347958234756902345768290345762348957605678245967234857634857676"),
                    &bn254,
                    &n(2),
                    &n(1),
                ],
            ),
            answer(
                1,
                &dec("12844195307879678418043983815760255909500142247603239203345049921980497041944"),
                &dec("7476417578426924565731404322659619974551724117137577781074613937423560117731"),
                32,
            ),
        ),
        // 1 + 2u is not a square over BN254; the answer is a root of (2 + u)(1 + 2u) = 5u.
        (
            fp_request(32, &[&n(1), &n(2), &bn254, &n(2), &n(1)]),
            Some(vec![
                vec![0],
                [
                    be_hex(
                        "1294c2264e31acab0025d829e5118d418d75468a25f46d4fbc4b55ea7a01b93f",
                        32,
                    ),
                    be_hex(
                        "1dcf8c4c92fff37eb82a6d8c9c6fcb1c0a0c2407427d5d3d7fd5362c5e7b4408",
                        32,
                    ),
                ]
                .concat(),
            ]),
        ),
        // 3 + 5u is not a square over BLS12-381; the answer is a root of (1 + u)(3 + 5u).
        (
            fp_request(48, &[&n(3), &n(5), &bls12_381, &n(1), &n(1)]),
            Some(vec![
                vec![0],
                [
                    be_hex(
                        "12a59ab0568c8605b0ded664bcb6b23fb754a2fa726f77786560404c550c48545e7a0bd0165eb006ef3daa0485e68f9c",
                        48,
                    ),
                    be_hex(
                        "0b13ed476d828cd5f8e05ed0a57068bea6a467148d35537d5055129a23ac49007baca59cc08c154ba2f466fbf069bacd",
                        48,
                    ),
                ]
                .concat(),
            ]),
        ),
        // The element not canonical; a "non-square" that is a square, beside an element with
        // no root; a prime that is 1 mod 4, where the algorithm would answer 12 for the root of
        // 1; truncated; too short for the length.
        (request(&n(23), &n(0)), None),
        (fp_request(1, &[&n(1), &n(2), &n(23), &n(4), &n(0)]), None),
        (fp_request(1, &[&n(1), &n(0), &n(13), &n(1), &n(2)]), None),
        (vec![0, 0, 0, 1, 4, 0, 23], None),
        (vec![0, 0, 1], None),
    ]
}

fn fp_request(len: usize, values: &[&BigUint]) -> Vec<u8> {
    let mut buf = (len as u32).to_be_bytes().to_vec();
    for value in values {
        buf.extend(be(value, len));
    }
    buf
}

/// The order of secp256k1's group, and the cube root of 1 modulo it by which the curve's
/// endomorphism multiplies.
fn secp256k1_order_and_lambda() -> (BigUint, BigUint) {
    let n = Secp256k1Parameters::prime_group_order();
    let lambda = BigUint::parse_bytes(
        b"5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72",
        16,
    )
    .unwrap();
    assert!(((&lambda * &lambda + &lambda + 1u32) % &n).is_zero());
    (n, lambda)
}

/// The scalar, big-endian in 32 bytes, answered with the signs and `|k1| || |k2|` in 16 bytes
/// each. The answers are from integer arithmetic apart from the hook. The guest's parser reads
/// the same cases in `sdk/patch-libs/src/secp256k1.rs`: a change here is a change there.
fn secp256k1_glv_cases() -> Vec<Case> {
    let (n, lambda) = secp256k1_order_and_lambda();
    let answer = |hex: &str| Some(vec![unhex(hex)]);
    vec![
        // 0 = 0 + 0 * lambda, and 1 = 1 + 0 * lambda.
        (
            vec![0; 32],
            answer("000000000000000000000000000000000000000000000000000000000000000000"),
        ),
        (
            be(&BigUint::one(), 32),
            answer("000000000000000000000000000000000100000000000000000000000000000000"),
        ),
        // n - 1 = -1.
        (
            be(&(&n - 1u32), 32),
            answer("010000000000000000000000000000000100000000000000000000000000000000"),
        ),
        // lambda = 0 + 1 * lambda, and n - lambda = 0 - 1 * lambda.
        (
            be(&lambda, 32),
            answer("000000000000000000000000000000000000000000000000000000000000000001"),
        ),
        (
            be(&(&n - &lambda), 32),
            answer("020000000000000000000000000000000000000000000000000000000000000001"),
        ),
        // 2^128, a scalar of 129 bits, and then one more for each pair of signs.
        (
            be(&(BigUint::one() << 128), 32),
            answer("0314ca50f7a8e2f3f657c1108d9d44cfd83086d221a7d46bcde86c90e49284eb15"),
        ),
        (
            unhex("a1865506aadbf8319b25f81fcec1496e2769e927e4bf156405372ef440e5c51e"),
            answer("004c92a43368a29eeab356fa07db28fa197587a83894899cb52266e361cc9dbf85"),
        ),
        (
            unhex("017f9ee6725ed09d3a0562d56abd685a48f165d57b00c7f4781ef86f5c8cc1ab"),
            answer("012e81156ee48da9ef4e021a2607500efb296e149e58498258b44bfc7ffdc8bd52"),
        ),
        (
            unhex("38f12d92a28f17d83ce44e27424458b6b6043106a85f68b6daa8b2a668d605d4"),
            answer("02560bc461da286d96bd5505286bdd0405458943f9efa558768793ccb561d8a3f9"),
        ),
        (
            unhex("fc45228f4bd571b0b41b5669a0729b23994395a774f0147f76f87a640701ad82"),
            answer("0335ede16b3dd56b751358c0d48b7dc08358b14800531de25a5dc3f610574827c2"),
        ),
        // Not 32 bytes, and not below the order.
        (vec![0; 31], None),
        (vec![0; 33], None),
        (be(&n, 32), None),
        (vec![0xff; 32], None),
    ]
}

/// The guest checks `k1 + k2 * lambda = k` and reads the halves from 16 bytes each. The hook has
/// to give it that for every scalar, the ones that round furthest among them.
#[test]
fn a_glv_split_recombines_to_its_scalar_and_fits() {
    let (n, lambda) = secp256k1_order_and_lambda();
    let hook = default_hook_map()[&FD_SECP256K1_GLV];
    let signed = |magnitude: &[u8], negative: bool| {
        let magnitude = BigUint::from_bytes_be(magnitude);
        if negative {
            (&n - magnitude) % &n
        } else {
            magnitude
        }
    };

    let mut scalars = vec![
        BigUint::zero(),
        BigUint::one(),
        &n - 1u32,
        lambda.clone(),
        &lambda - 1u32,
        &lambda + 1u32,
        &n - &lambda,
        (&n - 1u32) / 2u32,
        (&n + 1u32) / 2u32,
        &n / 3u32,
        (BigUint::one() << 128) - 1u32,
        BigUint::one() << 255,
    ];
    // The scalars `k` whose `b * k / n`, for a coordinate `b` of the hook's basis, falls nearest
    // to a half-integer on either side: `b * k = (n - 1) / 2` and `(n + 1) / 2` modulo `n`.
    for b in [
        "3086d221a7d46bcde86c90e49284eb15",
        "e4437ed6010e88286f547fa90abfe4c3",
    ] {
        let b = BigUint::parse_bytes(b.as_bytes(), 16).unwrap();
        let b_inverse = b.modpow(&(&n - 2u32), &n);
        scalars.push((&n - 1u32) / 2u32 * &b_inverse % &n);
        scalars.push((&n + 1u32) / 2u32 * &b_inverse % &n);
    }
    // And a few thousand that are not special.
    let (x, _) = Secp256k1Parameters::generator();
    let mut k = lambda.clone();
    for _ in 0..4000 {
        k = (&k * &x + 1u32) % &n;
        scalars.push(k.clone());
    }

    for k in scalars {
        let answer = hook(&be(&k, 32));
        let [answer] = answer.as_slice() else {
            panic!("one value, not {}", answer.len());
        };
        assert_eq!(answer.len(), 33, "k = {k}");
        assert!(answer[0] < 4, "k = {k}");
        let k1 = signed(&answer[1..17], answer[0] & 1 == 1);
        let k2 = signed(&answer[17..], answer[0] & 2 == 2);
        assert_eq!((k1 + k2 * &lambda) % &n, k);
    }
}

/// The twelve coefficients of an element of BN254's `Fq12`, 32 bytes each. 1 has the witness
/// `c = 1`, `i = 0`. Elements without a witness are in the test below: none is short to write.
fn bn254_final_exp_cases() -> Vec<Case> {
    let q = Bn254BaseField::modulus();
    let element = |coefficients: &[(usize, &BigUint)]| {
        let mut bytes = vec![0; 384];
        for (position, value) in coefficients {
            bytes[32 * position..32 * (position + 1)].copy_from_slice(&be(value, 32));
        }
        bytes
    };
    let one = BigUint::one();
    let witness = |i: u8, c: Vec<u8>| Some(vec![[vec![1, i], c].concat()]);
    vec![
        (element(&[(0, &one)]), witness(0, element(&[(0, &one)]))),
        // Zero has no witness either.
        (element(&[]), Some(vec![vec![0]])),
        // Not twelve coefficients, and a coefficient at the modulus.
        (vec![0; 383], None),
        (vec![0; 385], None),
        (element(&[(0, &q)]), None),
        (element(&[(0, &one), (11, &q)]), None),
    ]
}

/// The guest checks `c != 0` and `f * w^i = c^lambda`. The hook has to give it that whenever the
/// final exponentiation of `f` is 1, which is the case of an `r`-th power, and say it has no
/// witness otherwise.
#[test]
fn a_final_exponentiation_witness_satisfies_the_guests_equation() {
    let hook = default_hook_map()[&FD_BN254_FINAL_EXP];
    let q = Bn254BaseField::modulus();
    let x = BigUint::from(4965661367192848881u64);
    let r = 36u8 * x.pow(4) + 36u8 * x.pow(3) + 18u8 * x.pow(2) + 6u8 * &x + 1u8;
    let lambda = 6u8 * &x + 2u8 + &q + q.pow(3) - q.pow(2);

    // Fq12 as six coefficients in Fq2 of 1, s, ..., s^5 with s^6 = 9 + u: plain integers, apart
    // from the hook's arithmetic. In the hook's layout the coefficients of s^0, s^2, s^4 come
    // first, then those of s^1, s^3, s^5.
    type F2 = (BigUint, BigUint);
    let mul2 = |a: &F2, b: &F2| -> F2 {
        (
            (&a.0 * &b.0 + &q * &q - &a.1 * &b.1) % &q,
            (&a.0 * &b.1 + &a.1 * &b.0) % &q,
        )
    };
    let add2 = |a: &F2, b: &F2| -> F2 { ((&a.0 + &b.0) % &q, (&a.1 + &b.1) % &q) };
    let zero2 = || (BigUint::zero(), BigUint::zero());
    let xi: F2 = (BigUint::from(9u8), BigUint::one());
    let mul = |a: &[F2; 6], b: &[F2; 6]| -> [F2; 6] {
        let mut wide: Vec<F2> = (0..11).map(|_| zero2()).collect();
        for i in 0..6 {
            for j in 0..6 {
                wide[i + j] = add2(&wide[i + j], &mul2(&a[i], &b[j]));
            }
        }
        for k in (6..11).rev() {
            let folded = mul2(&wide[k], &xi);
            wide[k - 6] = add2(&wide[k - 6], &folded);
        }
        core::array::from_fn(|i| wide[i].clone())
    };
    let one = || -> [F2; 6] {
        core::array::from_fn(|i| {
            if i == 0 {
                (BigUint::one(), BigUint::zero())
            } else {
                zero2()
            }
        })
    };
    let pow = |a: &[F2; 6], e: &BigUint| -> [F2; 6] {
        let mut res = one();
        for i in (0..e.bits()).rev() {
            res = mul(&res, &res);
            if e.bit(i) {
                res = mul(&res, a);
            }
        }
        res
    };
    const ORDER: [usize; 6] = [0, 2, 4, 1, 3, 5];
    let to_bytes = |a: &[F2; 6]| -> Vec<u8> {
        ORDER
            .iter()
            .flat_map(|&i| [be(&a[i].0, 32), be(&a[i].1, 32)].concat())
            .collect()
    };
    let from_bytes = |bytes: &[u8]| -> [F2; 6] {
        let mut a = one();
        for (k, &i) in ORDER.iter().enumerate() {
            a[i] = (
                BigUint::from_bytes_be(&bytes[64 * k..64 * k + 32]),
                BigUint::from_bytes_be(&bytes[64 * k + 32..64 * k + 64]),
            );
        }
        a
    };

    // w = s^((q^12 - 1) / 27), and a few elements that are not special.
    let s: [F2; 6] = core::array::from_fn(|i| {
        if i == 1 {
            (BigUint::one(), BigUint::zero())
        } else {
            zero2()
        }
    });
    let w = pow(&s, &((q.pow(12) - 1u8) / 27u8));
    let mut seed = (BigUint::from(3u8), BigUint::from(5u8));
    let mut element = || -> [F2; 6] {
        core::array::from_fn(|_| {
            seed = mul2(&seed, &seed);
            seed.0 += 7u8;
            (seed.0.clone() % &q, seed.1.clone())
        })
    };

    let mut seen = [false; 3];
    for _ in 0..6 {
        let g = element();
        // An r-th power: its final exponentiation is 1.
        let f = pow(&g, &r);
        let answer = hook(&to_bytes(&f));
        let [answer] = answer.as_slice() else {
            panic!("one value, not {}", answer.len());
        };
        assert_eq!((answer.len(), answer[0]), (386, 1));
        let i = usize::from(answer[1]);
        assert!(i < 3);
        seen[i] = true;
        let c = from_bytes(&answer[2..]);
        assert_ne!(c, core::array::from_fn(|_| zero2()));
        let scaled = (0..i).fold(f.clone(), |scaled, _| mul(&scaled, &w));
        assert_eq!(pow(&c, &lambda), scaled);

        // The element it was a power of is not one itself.
        assert_eq!(hook(&to_bytes(&g)), vec![vec![0]]);
    }
    assert!(seen.iter().filter(|seen| **seen).count() >= 2);
}

type Bn254FinalExpKnownAnswer = (&'static [(usize, u64)], u8, [&'static str; 12]);

/// What the host answers for three elements whose final exponentiation is 1, `g^r` for a `g`
/// with a few small coefficients, one for each `i`: `(g, i, c)`, `g` as the positions of its
/// coefficients that are not 0 in the request's layout and their values, `c` as its twelve
/// coefficients. The `bn` fork's tests hold the same three and pass them through the guest's
/// check, so a change on either side to `w`, to the layout, or to which `c` the host picks fails
/// one of the two. Computed in plain integers, apart from both.
const BN254_FINAL_EXP_KNOWN_ANSWERS: [Bn254FinalExpKnownAnswer; 3] = [
    (
        &[(0, 1), (6, 1)],
        0,
        [
            "2b54539a147ee962f043af46cd97fbeb4f6a097e501e79c3101c6f22c53f7928",
            "00b952d8618256d5f2de0f7e5550ad78a9a0bae3499a5b0afd57a55a96df62d2",
            "07915597dc0f05077f7b986123f4b9742fb1f16178f7fef5233111b323fcee0a",
            "0a4d093ec7dffa3b6834a70cd1e930308cfee7bdda9339bd638190b6a00cc2a7",
            "1febb932cec3b4929494a0d9df8f70211c4cafc858a09ab77be3f590adabe689",
            "07ef2e7c016b3ee0778bdf8efe1eb763a43d7d2637425b88247c1b4ff424609c",
            "0056b97bf35065a05495377433d20f6c4ac0f3558b3d6f903cde846cea1aa62c",
            "07cdf7ee8cbd9b38b80650b4db1fbcbf0f7c030d6553af22b5fe8a20aefbf5d0",
            "013fd9d20130bcf2a4bf2b63a04127ef5ec683341b10eb5ea029c047204f2135",
            "29b9cddcb800808f7b2cfa8592b9a4567d81d8fefb6bdfecad9f851ba4d54a94",
            "2291f1e5c167f9c79779a78c29e5ad7227d9146d045019e70077d1b8ad8cea41",
            "27b621067ea3979af2b9fee28edf4010821a2cfc0f73f4373a2da5ded92ed239",
        ],
    ),
    (
        &[(0, 6), (6, 1), (8, 2)],
        1,
        [
            "22736e63e3467ad29a5fd46b5ca02ea7d41ae6f819bb42e7b59c2fca9da5afaf",
            "0cceb5c53558958df89136bbc8b77697027a2557886033518c80b165b4817f57",
            "0e0cbb2409c4f293393cd1a6d6cd5187da03242451d305471927603e6e178c23",
            "13415b3f0161709d33a4eb1e498517e7d6b9c9e0c543df675850cbd456b80b06",
            "282a7afa5dccd41dc0fa617a427222e935c79d510ab1a3a2d2852fa69eb9bc95",
            "06d6db992338eab8f5d614ed9e4904492a63d2502895120c9c05f1b805785b6d",
            "12da688bdd4595d89043c189572d8fda3984eac23d2f231a30ea37c8cb3beca9",
            "0afa7b2f2eb10331025d8814eb520ab2296bfd462176e359cc56a34932418301",
            "0c6432533e926503a860362e444d92f2ae8a98956fb25964fc96e6cbdc9df992",
            "26d87756ce7fa9bbcbae2287bdd8e7bcd88c2f00faf6542713fe83a211af9dab",
            "1f84e3b89737f5c859a12de98616c460f459e552504d6fee181671e88380d4e0",
            "002a4f32167d6207742a1806a173fbd30c9dc996ab4663177181b1630813ff22",
        ],
    ),
    (
        &[(0, 3), (1, 1), (6, 5)],
        2,
        [
            "174c5d8b3672740153b60706f7846fd211349dc562e6132dc0463f51d299d472",
            "11a358b0f7628134fa874ead4fa717c123127dbd967c01ef83350edb90a1e081",
            "014354bfa56951021e7d9a945bd374a47a3b13c7560d7bfe5e2858ae8629c313",
            "133b3647195af7fcc570129a599e0f76d534cb753a170b97c2c5fddf89a94713",
            "0e94f84d457049c902ef656bbac941a497358fcd14a75b1b4f325fd173af4273",
            "124d6ac69843225d8e6644cda517a2aa86efa9735e60489cd09b4174ee49dba1",
            "11ff43a38ca9635a3a39a1a91f49f740de39e6f1d8232b732970e08c4e1996cb",
            "102edc84068e3a95eaceb3c9342a5b183b225abce6890a6744e2f96c80165fa4",
            "1b2f938e3d4db9aecb0119ccf059e716cd5d8efe113ce3ed8360be363960e47a",
            "014c12cb2dd7324a8ecf3bc2f8e86b364a5141a4b684862a17592a0fba735e43",
            "1cffeab4173c5b9b91766f4a5f3b481a4d489ca115f8b8710a0205131d54a61f",
            "2ac350a042440451ff31581238699090cd57349da6c33bd0e7bc20211b1d1381",
        ],
    ),
];

#[test]
fn the_final_exponentiation_hook_gives_its_known_answers() {
    use ark_bn254::{Fq, Fq12, Fq2, Fq6, Fr};
    use ark_ff::{BigInteger, Field, PrimeField};

    let hook = default_hook_map()[&FD_BN254_FINAL_EXP];
    for (g, i, c) in BN254_FINAL_EXP_KNOWN_ANSWERS {
        let mut layout = vec![0; 384];
        for &(position, value) in g {
            layout[32 * position + 24..32 * (position + 1)].copy_from_slice(&value.to_be_bytes());
        }
        let fq = |k: usize| Fq::from_be_bytes_mod_order(&layout[32 * k..32 * (k + 1)]);
        let fq2 = |k: usize| Fq2::new(fq(2 * k), fq(2 * k + 1));
        let g = Fq12::new(
            Fq6::new(fq2(0), fq2(1), fq2(2)),
            Fq6::new(fq2(3), fq2(4), fq2(5)),
        );
        let f = g.pow(Fr::MODULUS);
        let request: Vec<u8> = [f.c0, f.c1]
            .into_iter()
            .flat_map(|fq6| [fq6.c0, fq6.c1, fq6.c2])
            .flat_map(|fq2| [fq2.c0, fq2.c1])
            .flat_map(|fq| fq.into_bigint().to_bytes_be())
            .collect();
        let answer = [vec![1, i], unhex(&c.concat())].concat();
        assert_eq!(hook(&request), vec![answer], "i = {i}");
    }
}

/// The twelve coefficients of an element of BLS12-381's `Fq12`, 48 bytes each. An element of `Fq6`
/// has the witness `1 + conj(1) = 2`, 1 among them, and `w` has itself. Elements without a witness
/// are in the test below: none is short to write.
fn bls12_381_final_exp_cases() -> Vec<Case> {
    let q = Bls381BaseField::modulus();
    let element = |coefficients: &[(usize, &BigUint)]| {
        let mut bytes = vec![0; 576];
        for (position, value) in coefficients {
            bytes[48 * position..48 * (position + 1)].copy_from_slice(&be(value, 48));
        }
        bytes
    };
    let (one, two) = (BigUint::one(), BigUint::from(2u8));
    let witness = |c: Vec<u8>| Some(vec![[vec![1], c].concat()]);
    vec![
        (element(&[(0, &one)]), witness(element(&[(0, &two)]))),
        // w, the coefficient of s^1, which comes first in c1.
        (element(&[(6, &one)]), witness(element(&[(6, &one)]))),
        // Zero has no witness.
        (element(&[]), Some(vec![vec![0]])),
        // Not twelve coefficients, and a coefficient at the modulus.
        (vec![0; 575], None),
        (vec![0; 577], None),
        (element(&[(0, &q)]), None),
        (element(&[(0, &one), (11, &q)]), None),
    ]
}

/// `Fq12` of BLS12-381 as six coefficients in `Fq2` of 1, s, ..., s^5 with s^6 = 1 + u: plain
/// integers, apart from the hook's arithmetic. In the hook's layout the coefficients of s^0, s^2,
/// s^4 come first, then those of s^1, s^3, s^5.
struct PlainBls12_381Fq12 {
    q: BigUint,
}

type PlainFq2 = (BigUint, BigUint);
type PlainFq12 = [PlainFq2; 6];

impl PlainBls12_381Fq12 {
    const LAYOUT: [usize; 6] = [0, 2, 4, 1, 3, 5];

    fn mul2(&self, a: &PlainFq2, b: &PlainFq2) -> PlainFq2 {
        let q = &self.q;
        (
            (&a.0 * &b.0 + q * q - &a.1 * &b.1) % q,
            (&a.0 * &b.1 + &a.1 * &b.0) % q,
        )
    }

    fn mul(&self, a: &PlainFq12, b: &PlainFq12) -> PlainFq12 {
        let q = &self.q;
        let mut wide: Vec<PlainFq2> = (0..11).map(|_| Default::default()).collect();
        for i in 0..6 {
            for j in 0..6 {
                let product = self.mul2(&a[i], &b[j]);
                wide[i + j] = (
                    (&wide[i + j].0 + product.0) % q,
                    (&wide[i + j].1 + product.1) % q,
                );
            }
        }
        // s^6 = 1 + u: (a + bu)(1 + u) = (a - b) + (a + b)u.
        for k in (6..11).rev() {
            let (a, b) = wide[k].clone();
            wide[k - 6] = (
                (&wide[k - 6].0 + &a + q - &b) % q,
                (&wide[k - 6].1 + &a + &b) % q,
            );
        }
        core::array::from_fn(|i| wide[i].clone())
    }

    fn one() -> PlainFq12 {
        core::array::from_fn(|i| (BigUint::from(u8::from(i == 0)), BigUint::zero()))
    }

    fn pow(&self, a: &PlainFq12, e: &BigUint) -> PlainFq12 {
        let mut res = Self::one();
        for i in (0..e.bits()).rev() {
            res = self.mul(&res, &res);
            if e.bit(i) {
                res = self.mul(&res, a);
            }
        }
        res
    }

    /// The conjugate over `Fq6`: `s` to `-s`.
    fn conjugate(&self, a: &PlainFq12) -> PlainFq12 {
        core::array::from_fn(|i| {
            if i % 2 == 0 {
                a[i].clone()
            } else {
                ((&self.q - &a[i].0) % &self.q, (&self.q - &a[i].1) % &self.q)
            }
        })
    }

    fn to_bytes(a: &PlainFq12) -> Vec<u8> {
        Self::LAYOUT
            .iter()
            .flat_map(|&i| [be(&a[i].0, 48), be(&a[i].1, 48)].concat())
            .collect()
    }

    fn from_bytes(bytes: &[u8]) -> PlainFq12 {
        let mut a = Self::one();
        for (k, &i) in Self::LAYOUT.iter().enumerate() {
            a[i] = (
                BigUint::from_bytes_be(&bytes[96 * k..96 * k + 48]),
                BigUint::from_bytes_be(&bytes[96 * k + 48..96 * k + 96]),
            );
        }
        a
    }
}

/// The guest checks `c != 0` and that `c^lambda * conj(f)` is in `Fq6`, for `lambda = q - x`. The
/// hook has to give it such a `c` whenever the final exponentiation of `f` is 1, which is the
/// case of an `r`-th power, and say it has none otherwise.
#[test]
fn a_bls12_381_final_exponentiation_witness_passes_the_guests_check() {
    let hook = default_hook_map()[&FD_BLS12_381_FINAL_EXP];
    let fq12 = PlainBls12_381Fq12 {
        q: Bls381BaseField::modulus(),
    };
    let q = &fq12.q;
    let abs_x = BigUint::from(0xd201_0000_0001_0000u64);
    let r = abs_x.pow(4) - abs_x.pow(2) + 1u8;
    let lambda = q + &abs_x;
    assert_eq!(&lambda % &r, BigUint::zero());

    let mut seed = (BigUint::from(3u8), BigUint::from(5u8));
    let mut element = || -> PlainFq12 {
        core::array::from_fn(|_| {
            seed = fq12.mul2(&seed, &seed);
            seed.0 += 7u8;
            (seed.0.clone() % q, seed.1.clone())
        })
    };
    for _ in 0..4 {
        let g = element();
        // An r-th power: its final exponentiation is 1.
        let f = fq12.pow(&g, &r);
        let answer = hook(&PlainBls12_381Fq12::to_bytes(&f));
        let [answer] = answer.as_slice() else {
            panic!("one value, not {}", answer.len());
        };
        assert_eq!((answer.len(), answer[0]), (577, 1));
        let c = PlainBls12_381Fq12::from_bytes(&answer[1..]);
        assert_ne!(c, core::array::from_fn(|_| Default::default()));
        let product = fq12.mul(&fq12.pow(&c, &lambda), &fq12.conjugate(&f));
        for odd in [1, 3, 5] {
            assert_eq!(product[odd], Default::default(), "the part in s^{odd}");
        }

        // The element it was a power of is not one itself.
        assert_eq!(hook(&PlainBls12_381Fq12::to_bytes(&g)), vec![vec![0]]);
    }
}

type Bls12_381FinalExpKnownAnswer = (&'static [(usize, u64)], [&'static str; 12]);

/// What the host answers for two elements whose final exponentiation is 1, `g^r` for a `g` with a
/// few small coefficients: `(g, c)`, `g` as the positions of its coefficients that are not 0 in the
/// request's layout and their values, `c` as its twelve coefficients. The part of order 27 of the
/// first `g^r` is not in `Fq6`'s share of the `lambda`-th powers, and that of the second is 1. The
/// `bls12_381` fork's tests hold the same two and pass them through the guest's check, so a change
/// on either side to the layout, to `lambda`, or to which `c` the host picks fails one of the two.
/// Computed in plain integers, apart from both.
const BLS12_381_FINAL_EXP_KNOWN_ANSWERS: [Bls12_381FinalExpKnownAnswer; 2] = [
    (
        &[(0, 3), (1, 1), (6, 5)],
        [
            "0a06d5afbd5bdcc6722dbd42bc299b0d699c559bafe34d6b679cdcb8638dfdb02d6c942ad8e8414eb0331d3882ccae76",
            "0e82552f554d8fd734a8a0d96a85f6c832874f30233b4a37cd6efd4a71804103fdcb52362881b0c32102c8d4c402c643",
            "0171b38c69860460486d8c30c9a77fbb3610fdef4e345cf71c3abae6772ebba6998042bdb478001ae8207d5eb70d9736",
            "0ef144d304c13bba8ee951f59121d2864584cf2ac56c9ceb9db621ee5598a1ba055e0e171d835324124b224105345baf",
            "0c3aaf99bcf81043f5fee344243c779dc5d76ad223327b05788685a660af6702b2d6d7ca38e367da5df94356859c4cbb",
            "0842696b072b791089949d486f3e836488f1bab3369f1535e00eaa9920c6a80cc8efaa7da3f6f0a15658b5910657017a",
            "012e71c580d16d87a4f5272c253f84be647fd3d8f95bffece1401859eedbef0330b17136ba8bf9a4eccc820caf9af6bb",
            "054097f82ad427393f9ba0a442e7640219e9151df64359ae374357e62adc88a25084f974e34aa7b32254b3131ee66b16",
            "0806bd1d817ce1f00a77cf8924a3d7ab09e7f831e95f11209b5b6b2e3d58ac328bdc72c9bd7f9a5da7458d4afb4a5091",
            "1283a41c0810ab99bd86f71025cf459bc00939fa8f2820f0ff133dc3ff69d5df48359b80313bf71352f5e07585100ff9",
            "08193e5d7c9784d51281b391abc0c7b713ccf401c270f6cced1036f9b3c91fa13c31f666cba1210e41a1d323be39d1af",
            "0da65e38b9beea25e991402e0a4945d8448f6cf9c0bc7e46cbc6b16b1fc51b43e67e0288315a30cdb82f2483836fffb4",
        ],
    ),
    (
        &[(0, 1), (6, 1)],
        [
            "0802d34294903d5b7ea5d964cc9c2fa830db3e7a5c455bea71dfd00650830466930f6ddf5de1dc749d29627780e0144e",
            "1427cba8cd1fb8459096c94bf8311ff282c923c4022e58915a6fa2d8de4dcf645001752100fa98957918bd5f4d85266b",
            "076440743e37e30a42aacab2affcb52bdcc0a50512fbf14ccd4346b7e14a3ea52906e166db5c7d3cbf51875c70dc5b2f",
            "083b08d29931585f01007e1325d5b08312bec7da059bdb89133f8ecb2e3c40b8c42fff12dab88a64019935fda0e03797",
            "0ab78d10d22a2cb6a0ddbae2590be26f9b75982d0cdb0de4991d6e3fb48292fe7fcac67d18dba486569760ed8e5bd751",
            "09130ca179762c719ed3fdb68e62495fb697120ab0c750eaa1e8bab217088fa5e1100ac1514460fcd471ab1fa3e5f275",
            "04406c2f9c07f605be3e172770280fb2043c9dcd46519b6ff26a32f33cd20b8e44562ae955c2febc6bb7d8ace78a054d",
            "190614bf79e16e5e18a3f6dae366f842f8d54900dd1087b916bcd89e40f7246711e68b8f42c34232b0d2ee84765ea8c6",
            "09d42f8b9559fc992af0d9d110477748281ea0c4142264d6ce9cd57a3b02e208a0c3c2db51f89c855766648c7d75d864",
            "131027bd081c25676b0d2e33b072935735dcde75dbf826ea9b71ea7a835b05384e7bc9e97db9f5d2ab4306b70370a093",
            "141f2b25ebf4f35ccee0c3472a1b1d0060b6f750a2353e88633ecb9199b311fcd574cb5979201dc9cf030bb6926ffc45",
            "0f272a13e208856599e8e7c66cb9a4e57a396479212fae9415fd716e37acbad59867e82de2abd986910c717a01c5d639",
        ],
    ),
];

#[test]
fn the_bls12_381_final_exponentiation_hook_gives_its_known_answers() {
    use ark_bls12_381::{Fq, Fq12, Fq2, Fq6, Fr};
    use ark_ff::{BigInteger, Field, PrimeField};

    let hook = default_hook_map()[&FD_BLS12_381_FINAL_EXP];
    for (g, c) in BLS12_381_FINAL_EXP_KNOWN_ANSWERS {
        let mut layout = vec![0; 576];
        for &(position, value) in g {
            layout[48 * position + 40..48 * (position + 1)].copy_from_slice(&value.to_be_bytes());
        }
        let fq = |k: usize| Fq::from_be_bytes_mod_order(&layout[48 * k..48 * (k + 1)]);
        let fq2 = |k: usize| Fq2::new(fq(2 * k), fq(2 * k + 1));
        let g = Fq12::new(
            Fq6::new(fq2(0), fq2(1), fq2(2)),
            Fq6::new(fq2(3), fq2(4), fq2(5)),
        );
        let f = g.pow(Fr::MODULUS);
        let request: Vec<u8> = [f.c0, f.c1]
            .into_iter()
            .flat_map(|fq6| [fq6.c0, fq6.c1, fq6.c2])
            .flat_map(|fq2| [fq2.c0, fq2.c1])
            .flat_map(|fq| fq.into_bigint().to_bytes_be())
            .collect();
        let answer = [vec![1], unhex(&c.concat())].concat();
        assert_eq!(hook(&request), vec![answer], "g = {g:?}");
    }
}

/// Three points of BN254's G2 as the guest asks for them: 384 bytes. A point at `(0, 0)` doubles
/// by dividing by zero, so the hook answers it with nothing and the guest falls back.
fn bn254_g2_slopes_cases() -> Vec<Case> {
    let q = Bn254BaseField::modulus();
    let mut at_modulus = unhex(&G2_SLOPES_GENERATOR_REQUEST.concat());
    at_modulus[352..384].copy_from_slice(&be(&q, 32));
    vec![
        (vec![0; 384], Some(vec![vec![]])),
        (vec![0; 383], None),
        (vec![0; 385], None),
        (at_modulus, None),
    ]
}

/// The request the bn fork's guest makes for G2's generator `Q`: `Q`, `pi(Q)` and `-pi^2(Q)`, as
/// the fork computes them.
const G2_SLOPES_GENERATOR_REQUEST: [&str; 8] = [
    "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed198e9393920d483a7260bfb731fb5d25",
    "f1aa493335a9e71297e485b7aef312c212c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
    "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b1e90992b13fc8e562f6839592f0f452b",
    "62d162aea782a401520fddb6b3cd62500d6b98e29dca4786eaf4ea76d5e5883ed4169e25e55f247b9f5ac1e62410e140",
    "0957319384dacb13be8dc707070ab3d2f7279a2907b2f1aa942881b2d7c9d081211deca8c1d666d2bbf7862af1db06c4",
    "60561e089558a2fbdfdd52b511756e532f05d40e0a908579339a64b1e404b9ddc3ff696d01800a9069601c4e6c6942b9",
    "148e02f3766351d2edd3ec9bfeac8977e491187c53713c2e1ba2afaed69531bf12c85ea5db8c6deb4aab71808dcb408f",
    "e3d1e7690c43d37b4ce6cc0166fa7daa090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
];

/// The first and last of the 87 slopes the fork computes for the generator, each as its two
/// coefficients, little-endian.
const G2_SLOPES_GENERATOR_FIRST: &str =
    "d5d324a2bfdc4e090173344de6543b198ae6cdca685e0098bc32445c93b27d233756411d804ea4fb35a74b6bdd05fafabae99a80c13e7c706a827d4ae1774012";
const G2_SLOPES_GENERATOR_LAST: &str =
    "2cdfaa463a040580586aa9432621c5f0824578a1d8897ba397224b5d3fefe922318a46585a6ecf74846d6f8ce5079bc7f10e9375ace61ceb30726c759a83490f";

/// The guest takes each slope `lambda` of a step from `num / den` only after checking
/// `lambda * den = num`, and the step's next point from `lambda`. This walks the guest's steps
/// for the generator in plain integers, apart from the hook's arithmetic, and checks every slope
/// the hook gives.
#[test]
fn every_g2_slope_passes_the_guests_check() {
    let hook = default_hook_map()[&FD_BN254_G2_SLOPES];
    let q = Bn254BaseField::modulus();
    type F2 = (BigUint, BigUint);
    let add = |a: &F2, b: &F2| -> F2 { ((&a.0 + &b.0) % &q, (&a.1 + &b.1) % &q) };
    let sub = |a: &F2, b: &F2| -> F2 { ((&a.0 + &q - &b.0) % &q, (&a.1 + &q - &b.1) % &q) };
    let mul = |a: &F2, b: &F2| -> F2 {
        (
            (&a.0 * &b.0 + &q * &q - &a.1 * &b.1) % &q,
            (&a.0 * &b.1 + &a.1 * &b.0) % &q,
        )
    };
    let neg = |a: &F2| sub(&(BigUint::zero(), BigUint::zero()), a);

    let request = unhex(&G2_SLOPES_GENERATOR_REQUEST.concat());
    let coefficient = |k: usize| BigUint::from_bytes_be(&request[32 * k..32 * (k + 1)]);
    let point = |i: usize| -> (F2, F2) {
        let c = |j: usize| (coefficient(4 * i + 2 * j), coefficient(4 * i + 2 * j + 1));
        (c(0), c(1))
    };
    let (base, q1, q2) = (point(0), point(1), point(2));

    let answer = hook(&request);
    assert_eq!(answer.len(), 1);
    let answer = &answer[0];
    assert_eq!(answer.len(), 87 * 64, "one slope of 64 bytes for each step");
    assert_eq!(answer[..64], unhex(G2_SLOPES_GENERATOR_FIRST));
    assert_eq!(answer[87 * 64 - 64..], unhex(G2_SLOPES_GENERATOR_LAST));
    let mut slopes = answer.chunks(64).map(|s| {
        let lambda = (
            BigUint::from_bytes_le(&s[..32]),
            BigUint::from_bytes_le(&s[32..]),
        );
        assert!(
            lambda.0 < q && lambda.1 < q,
            "a coefficient below the modulus"
        );
        lambda
    });
    let mut step = |num: F2, den: F2| -> F2 {
        let lambda = slopes.next().expect("a slope for every step");
        assert_eq!(mul(&lambda, &den), num, "lambda * den = num");
        lambda
    };
    // The numerator and denominator of the slope of the line through `t` and `b`.
    let through = |t: &(F2, F2), b: &(F2, F2)| (sub(&t.1, &b.1), sub(&t.0, &b.0));
    let next = |t: &(F2, F2), lambda: &F2, bx: &F2| -> (F2, F2) {
        let x3 = sub(&sub(&mul(lambda, lambda), &t.0), bx);
        let y3 = sub(&mul(lambda, &sub(&t.0, &x3)), &t.1);
        (x3, y3)
    };

    // The fork's digits of 6x + 2 after a leading 1, the highest first: its `ATE_LOOP_COUNT_NAF`,
    // with -1 for its 3. They are signed binary digits, but not the non-adjacent form.
    let digits: [i8; 64] = [
        1, 0, 1, 0, 0, 0, -1, 0, -1, 0, 0, 0, -1, 0, 1, 0, -1, 0, 0, -1, 0, 0, 0, 0, 0, 1, 0, 0,
        -1, 0, 1, 0, 0, -1, 0, 0, 0, 0, -1, 0, 1, 0, 0, 0, -1, 0, -1, 0, 0, 1, 0, 0, 0, -1, 0, 0,
        -1, 0, 1, 0, 1, 0, 0, 0,
    ];
    let x = 4965661367192848881i128;
    let value = digits.iter().fold(1i128, |v, &d| 2 * v + d as i128);
    assert_eq!(value, 6 * x + 2);

    let mut t = base.clone();
    let neg_base = (base.0.clone(), neg(&base.1));
    for digit in digits {
        let x_sq = mul(&t.0, &t.0);
        let lambda = step(add(&add(&x_sq, &x_sq), &x_sq), add(&t.1, &t.1));
        t = next(&t, &lambda, &t.0.clone());
        let b = match digit {
            1 => &base,
            -1 => &neg_base,
            _ => continue,
        };
        let (num, den) = through(&t, b);
        let lambda = step(num, den);
        t = next(&t, &lambda, &b.0);
    }
    let (num, den) = through(&t, &q1);
    let lambda = step(num, den);
    t = next(&t, &lambda, &q1.0);
    let (num, den) = through(&t, &q2);
    step(num, den);
    assert!(slopes.next().is_none(), "no slope beyond the steps");
}

fn bls12_381_element(x: u8) -> Vec<u8> {
    let mut buf = vec![0; 48];
    buf[47] = x;
    buf
}

fn le(x: &BigUint, len: usize) -> Vec<u8> {
    let mut bytes = x.to_bytes_le();
    bytes.resize(len, 0);
    bytes
}

fn be(x: &BigUint, len: usize) -> Vec<u8> {
    let mut bytes = le(x, len);
    bytes.reverse();
    bytes
}

fn dec(decimal: &str) -> BigUint {
    BigUint::parse_bytes(decimal.as_bytes(), 10).unwrap()
}

fn be_hex(hex: &str, len: usize) -> Vec<u8> {
    be(&BigUint::parse_bytes(hex.as_bytes(), 16).unwrap(), len)
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
