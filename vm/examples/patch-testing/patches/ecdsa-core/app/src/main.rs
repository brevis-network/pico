#![no_main]
pico_sdk::entrypoint!(main);

use alloy_primitives::{fixed_bytes, B256, B512};
use k256::{
    ecdsa::{Error, RecoveryId, Signature, VerifyingKey},
    elliptic_curve::Group,
    ProjectivePoint,
};
use pico_patch_libs::{glv::EndomorphismPoint, secp256k1::Secp256k1Point, utils::AffinePoint};
use std::hint::black_box;
use tiny_keccak::{Hasher, Keccak};

pub fn ecrecover_internal(sig: &B512, mut recid: u8, msg: &B256) -> Result<B256, Error> {
    // parse signature
    let mut sig = Signature::from_slice(sig.as_slice())?;

    // normalize signature and flip recovery id if needed.
    if let Some(sig_normalized) = sig.normalize_s() {
        sig = sig_normalized;
        recid ^= 1;
    }
    let recid = RecoveryId::from_byte(recid).expect("recovery ID is valid");

    // recover key
    let recovered_key = VerifyingKey::recover_from_prehash(&msg[..], &sig, recid)?;
    // hash it
    let mut hash = [0; 32];
    let mut hasher = Keccak::v256();
    hasher.update(&recovered_key.to_encoded_point(false).as_bytes()[1..]);
    hasher.finalize(&mut hash);

    // truncate to 20 bytes
    hash[..12].fill(0);
    Ok(hash.into())
}
pub fn main() {
    let sig = fixed_bytes!(
            "46c05b6368a44b8810d79859441d819b8e7cdc8bfd371e35c53196f4bcacdb5135c7facce2a97b95eacba8a586d87b7958aaf8368ab29cee481f76e871dbd9cb"
        );
    let msg = fixed_bytes!("17785b60642be70df014c6b34c0ee4374a8d755761ecf2dde5564f5935b540a9");
    let addr = fixed_bytes!("0000000000000000000000005f6b4244628186ff21c6facb9dee41835ddc1b10");
    let recid = 1;

    let rec_addr = black_box(ecrecover_internal(&sig, recid, &msg)).expect("no error");
    assert_eq!(addr, rec_addr);

    linear_combinations();
    operators();
}

/// The 256 bits of a scalar, least significant first.
fn bits_le(be_bytes: &[u8; 32]) -> [bool; 256] {
    core::array::from_fn(|i| (be_bytes[31 - i / 8] >> (i % 8)) & 1 == 1)
}

/// `k * a + l * b` on secp256k1 two ways: with the scalars split for the curve's endomorphism,
/// which is what the recovery above ran, and with the loop that takes them whole. The first asks
/// the host for the splits and checks them; the second asks nothing.
///
/// Nothing here multiplies in the field on its own account: every `UINT256_MUL` call of this
/// guest comes from `linear_combination`.
fn linear_combinations() {
    let same = |a: &Secp256k1Point, b: &Secp256k1Point| match (a.is_identity(), b.is_identity()) {
        (true, true) => true,
        (false, false) => a.limbs_ref() == b.limbs_ref(),
        _ => false,
    };

    let g = Secp256k1Point::GENERATOR_T;
    let mut two_g = g;
    two_g.double();
    let mut seven_g = g;
    seven_g.mul_assign(&[7, 0, 0, 0]);
    let mut minus_seven_g = seven_g;
    minus_seven_g.neg_assign();
    // The image of 2G under the endomorphism, as the multiple it is: lambda, least significant
    // limb first.
    let mut image_of_two_g = two_g;
    image_of_two_g.mul_assign(&[
        0xdf02967c1b23bd72,
        0x122e22ea20816678,
        0xa5261c028812645a,
        0x5363ad4cc05c30e0,
    ]);
    let points = [
        (g, two_g),
        // The same point twice, opposite points, and a point beside its own image.
        (seven_g, seven_g),
        (seven_g, minus_seven_g),
        (two_g, image_of_two_g),
        (Secp256k1Point::identity(), g),
        (g, Secp256k1Point::identity()),
    ];

    // The order of the group is n, and the endomorphism multiplies by lambda.
    let scalars: [[u8; 32]; 15] = [
        [0; 32],
        fixed_bytes!("0000000000000000000000000000000000000000000000000000000000000001").0,
        // n - 1 and n - 2.
        fixed_bytes!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140").0,
        fixed_bytes!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413f").0,
        // lambda and n - lambda.
        fixed_bytes!("5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72").0,
        fixed_bytes!("ac9c52b33fa3cf1f5ad9e3fd77ed9ba4a880b9fc8ec739c2e0cfc810b51283cf").0,
        // 2^128 - 1 and 2^128.
        fixed_bytes!("00000000000000000000000000000000ffffffffffffffffffffffffffffffff").0,
        fixed_bytes!("0000000000000000000000000000000100000000000000000000000000000000").0,
        // (n - 1) / 2.
        fixed_bytes!("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0").0,
        // Four whose halves are both non-zero, one for each pair of signs: both positive, the
        // first negative, the second negative, both negative.
        fixed_bytes!("a1865506aadbf8319b25f81fcec1496e2769e927e4bf156405372ef440e5c51e").0,
        fixed_bytes!("017f9ee6725ed09d3a0562d56abd685a48f165d57b00c7f4781ef86f5c8cc1ab").0,
        fixed_bytes!("38f12d92a28f17d83ce44e27424458b6b6043106a85f68b6daa8b2a668d605d4").0,
        fixed_bytes!("fc45228f4bd571b0b41b5669a0729b23994395a774f0147f76f87a640701ad82").0,
        // n itself and 2^256 - 1 are not below the order: no split is asked for these.
        fixed_bytes!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141").0,
        [0xff; 32],
    ];

    for (a, b) in points {
        for (i, k) in scalars.iter().enumerate() {
            // Each scalar beside the next one, so that every one is on both sides once.
            let l = &scalars[(i + 1) % scalars.len()];
            let split = Secp256k1Point::linear_combination(k, a, l, b);
            let whole = Secp256k1Point::multi_scalar_multiplication(&bits_le(k), a, &bits_le(l), b);
            assert!(same(&split, &whole));
        }
    }
}

/// The operators of the point type on two ordinary pairs and on the pairs the curve's add
/// precompile does not take (the identity on either side, a point twice, opposite points), then
/// `double` and `sum`: each result against a multiple from the library's constant table.
fn operators() {
    let table = Secp256k1Point::generator_multiples().expect("secp256k1 has the table");
    let multiple = |k: usize| ProjectivePoint {
        inner: k256::AffinePoint { inner: table[k] },
    };
    // `==` compares coordinates and reads the identity's as zeros, so whether each side is the
    // identity is compared first.
    let same = |a: ProjectivePoint, b: ProjectivePoint| {
        bool::from(a.is_identity()) == bool::from(b.is_identity()) && a == b
    };
    let identity = ProjectivePoint::identity();
    let (g, two_g, three_g) = (multiple(1), multiple(2), multiple(3));
    let (four_g, five_g) = (multiple(4), multiple(5));
    assert!(same(g, ProjectivePoint::generator()));

    // `a`, `b` and `a + b`.
    let sums = [
        (g, two_g, three_g),
        (three_g, two_g, five_g),
        (identity, g, g),
        (g, identity, g),
        (identity, identity, identity),
        (g, g, two_g),
        (two_g, two_g, four_g),
        (g, -g, identity),
        (-two_g, two_g, identity),
    ];
    for (a, b, sum) in sums {
        // A point or an affine point on the right, owned or borrowed.
        assert!(same(a + b, sum));
        assert!(same(a + &b, sum));
        assert!(same(a + b.to_affine(), sum));
        assert!(same(a + &b.to_affine(), sum));

        let mut c = a;
        c += b;
        assert!(same(c, sum));
        let mut c = a;
        c += &b;
        assert!(same(c, sum));
        let mut c = a;
        c += b.to_affine();
        assert!(same(c, sum));
        let mut c = a;
        c += &b.to_affine();
        assert!(same(c, sum));

        // The same sum as a difference: `a - (-b)`.
        let d = -b;
        assert!(same(a - d, sum));
        assert!(same(a - &d, sum));
        assert!(same(a - d.to_affine(), sum));
        assert!(same(a - &d.to_affine(), sum));

        let mut c = a;
        c -= d;
        assert!(same(c, sum));
        let mut c = a;
        c -= &d;
        assert!(same(c, sum));
        let mut c = a;
        c -= d.to_affine();
        assert!(same(c, sum));
        let mut c = a;
        c -= &d.to_affine();
        assert!(same(c, sum));
    }

    assert!(same(g.double(), two_g));
    assert!(same(two_g.double(), four_g));
    assert!(same(identity.double(), identity));

    let points = [g, g, g, two_g];
    assert!(same(points.iter().sum(), five_g));
    assert!(same(points.into_iter().sum(), five_g));
    assert!(same([g, identity, -g].iter().sum(), identity));
    assert!(same([g, -g].into_iter().sum(), identity));
}
