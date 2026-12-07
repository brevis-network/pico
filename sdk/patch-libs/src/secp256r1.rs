use crate::{
    syscall_secp256r1_add, syscall_secp256r1_double,
    utils::{AffinePoint, WeierstrassAffinePoint, WeierstrassPoint},
};

/// The number of limbs in [Secp256r1Point].
pub const N: usize = 8;

/// An affine point on the Secp256r1 curve.
#[derive(Copy, Clone, Debug)]
#[repr(align(8))]
pub struct Secp256r1Point(pub WeierstrassPoint<N>);

impl WeierstrassAffinePoint<N> for Secp256r1Point {
    fn infinity() -> Self {
        Self(WeierstrassPoint::Infinity)
    }

    fn is_infinity(&self) -> bool {
        matches!(self.0, WeierstrassPoint::Infinity)
    }
}

impl AffinePoint<N> for Secp256r1Point {
    const GENERATOR: [u64; N] = [
        17627433388654248598,
        8575836109218198432,
        17923454489921339634,
        7716867327612699207,
        14678990851816772085,
        3156516839386865358,
        10297457778147434006,
        5756518291402817435,
    ];

    #[allow(deprecated)]
    const GENERATOR_T: Self = Self(WeierstrassPoint::Affine(Self::GENERATOR));

    fn new(limbs: [u64; N]) -> Self {
        Self(WeierstrassPoint::Affine(limbs))
    }

    fn generator_multiples() -> Option<&'static crate::utils::Multiples<Self>> {
        Some(&GENERATOR_MULTIPLES)
    }

    fn identity() -> Self {
        Self::infinity()
    }

    fn is_identity(&self) -> bool {
        self.is_infinity()
    }

    fn limbs_ref(&self) -> &[u64; N] {
        match &self.0 {
            WeierstrassPoint::Infinity => panic!("Infinity point has no limbs"),
            WeierstrassPoint::Affine(limbs) => limbs,
        }
    }

    fn limbs_mut(&mut self) -> &mut [u64; N] {
        match &mut self.0 {
            WeierstrassPoint::Infinity => panic!("Infinity point has no limbs"),
            WeierstrassPoint::Affine(limbs) => limbs,
        }
    }

    fn add_assign(&mut self, other: &Self) {
        let a = self.limbs_mut();
        let b = other.limbs_ref();
        unsafe {
            syscall_secp256r1_add(a, b);
        }
    }

    fn complete_add_assign(&mut self, other: &Self) {
        self.weierstrass_add_assign(other);
    }

    fn double(&mut self) {
        match &mut self.0 {
            WeierstrassPoint::Infinity => (),
            WeierstrassPoint::Affine(limbs) => unsafe {
                syscall_secp256r1_double(limbs);
            },
        }
    }
}

/// `GENERATOR_MULTIPLES[i]` is `i * G`. `the_constant_table_holds_the_generators_multiples` checks
/// it against the curve in integers.
static GENERATOR_MULTIPLES: crate::utils::Multiples<Secp256r1Point> = [
    Secp256r1Point(WeierstrassPoint::Infinity),
    Secp256r1Point(WeierstrassPoint::Affine([
        0xf4a13945d898c296,
        0x77037d812deb33a0,
        0xf8bce6e563a440f2,
        0x6b17d1f2e12c4247,
        0xcbb6406837bf51f5,
        0x2bce33576b315ece,
        0x8ee7eb4a7c0f9e16,
        0x4fe342e2fe1a7f9b,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0xa60b48fc47669978,
        0xc08969e277f21b35,
        0x8a52380304b51ac3,
        0x7cf27b188d034f7e,
        0x9e04b79d227873d1,
        0xba7dade63ce98229,
        0x293d9ac69f7430db,
        0x07775510db8ed040,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0xfb41661bc6e7fd6c,
        0xe6c6b721efada985,
        0xc8f7ef951d4bf165,
        0x5ecbe4d1a6330a44,
        0x9a79b127a27d5032,
        0xd82ab036384fb83d,
        0x374b06ce1a64a2ec,
        0x8734640c4998ff7e,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0x509302446b030852,
        0x031fe2db785596ef,
        0xa02dde659ee62bd0,
        0xe2534a3532d08fbb,
        0x5c42c23f184ed8c6,
        0x4efc96c3f30ee005,
        0x19dfee5fda862d76,
        0xe0f1575a4c633cc7,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0x21554a0dc3d033ed,
        0xef8c82fd1f5be524,
        0xd784c85608668fdf,
        0x51590b7a515140d2,
        0xd1d0bb44fda16da4,
        0x0d012f00d4d80888,
        0x8ae1bf36bf8a7926,
        0xe0c17da8904a727d,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0xc6b0aae93c2291a9,
        0x024c740debb215b4,
        0x92d3242cb897dde3,
        0xb01a172a76a4602c,
        0xfd7c48538fc77fe2,
        0x1c00f7701c7e16bd,
        0x6fec0e2dfba70379,
        0xe85c10743237dad5,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0x300628703187b2a3,
        0x7ef9f8b8a80fef5b,
        0x25bb30667c01fb60,
        0x8e533b6fa0bf7b46,
        0xc55e1a86c1f400b4,
        0x53c73633cb041b21,
        0x6d069f83a6f59000,
        0x73eb1dbde0331836,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0xb4dd9dc1db6fb393,
        0xc1d238980fce97db,
        0x4042742d3ab54cad,
        0x62d9779dbee9b053,
        0xda540a6a0f09957e,
        0xa2ed51f6bbe76a78,
        0x4ff15d771167cee0,
        0xad5accbd91e9d824,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0xd79e8a4b90949ee0,
        0x9e0acb8c2c6df8b3,
        0x878938d51d71f872,
        0xea68d7b6fedf0b71,
        0xe85a224a4dd048fa,
        0x4d714feaa4de823f,
        0x87014a964a8ea0c8,
        0x2a2744c972c9fce7,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0x4c36069404c5723f,
        0x45ca6c471c48306e,
        0x591214d1ea223fb5,
        0xcef66d6b2a3a993e,
        0xca34bbaa44af0773,
        0x590ded29fe751eee,
        0x6e123cdd9d3b4c10,
        0x878662a229aaae90,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0x433391d374bc21d1,
        0x16742ed0255048bf,
        0x0638379db0c21cda,
        0x3ed113b7883b4c59,
        0xe2f8eefce82a3740,
        0x090d04da5e9889da,
        0x24c843afa4f4c68a,
        0x9099209accc4c8a2,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0xd500c5ee8624e3c4,
        0x79983028b2f82c99,
        0x4626537320e5d551,
        0x741dd5bda817d95e,
        0x1995ff22cd4481d3,
        0x8eeb912c35ba5ca7,
        0x567383554887b154,
        0x0770b46a9c385fdc,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0x98e15d9d46072c01,
        0x792e284b65ead58a,
        0x61805df2d85ee2fc,
        0x177c837ae0ac495a,
        0x9c43bbe2efc7bfd8,
        0x26ee14c3a1fb4df3,
        0xa24091adb40f4e72,
        0x63bb58cd4ebea558,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0x5709277324d2920b,
        0xf126acbe7a069c5e,
        0x7a76647f4336df3c,
        0x54e77a001c3862b9,
        0x1ba7c82f60d0b375,
        0x7171ea7773509008,
        0x42121f8c05a2e7c3,
        0xf599f1bb29f43175,
    ])),
    Secp256r1Point(WeierstrassPoint::Affine([
        0x63668c63e59b9d5f,
        0xae03af92de3a0ef1,
        0xadfb378999888265,
        0xf0454dc6971abae7,
        0x47e59cde0d034f36,
        0x2a3b21ce75b5fa3f,
        0x4e6594e51f9643e6,
        0xb5b93ee3592e2d1f,
    ])),
];

#[cfg(test)]
mod generator_tests {
    use super::*;

    /// Against the curve in integers: the field, `a` and `b` of `y^2 = x^3 + a * x + b`.
    #[test]
    fn the_constant_table_holds_the_generators_multiples() {
        #[allow(deprecated)]
        let expected = crate::utils::tests::multiples_in_integers(
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            Secp256r1Point::GENERATOR,
        );
        assert!(GENERATOR_MULTIPLES[0].is_identity());
        for (multiple, expected) in GENERATOR_MULTIPLES[1..].iter().zip(&expected) {
            assert_eq!(multiple.limbs_ref(), expected);
        }
        assert_eq!(expected.len(), GENERATOR_MULTIPLES.len() - 1);
    }
}
