use crate::{
    syscall_secp256k1_add, syscall_secp256k1_double,
    utils::{AffinePoint, WeierstrassAffinePoint, WeierstrassPoint},
};

/// The number of limbs in [Secp256k1Point].
pub const N: usize = 8;

/// An affine point on the Secp256k1 curve.
#[derive(Copy, Clone, Debug)]
#[repr(align(8))]
pub struct Secp256k1Point(pub WeierstrassPoint<N>);

impl WeierstrassAffinePoint<N> for Secp256k1Point {
    fn infinity() -> Self {
        Self(WeierstrassPoint::Infinity)
    }

    fn is_infinity(&self) -> bool {
        matches!(self.0, WeierstrassPoint::Infinity)
    }
}

impl AffinePoint<N> for Secp256k1Point {
    /// The values are taken from https://en.bitcoin.it/wiki/Secp256k1.
    const GENERATOR: [u64; N] = [
        6481385041966929816,
        188021827762530521,
        6170039885052185351,
        8772561819708210092,
        11261198710074299576,
        18237243440184513561,
        6747795201694173352,
        5204712524664259685,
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
            syscall_secp256k1_add(a, b);
        }
    }

    fn complete_add_assign(&mut self, other: &Self) {
        self.weierstrass_add_assign(other);
    }

    fn double(&mut self) {
        match &mut self.0 {
            WeierstrassPoint::Infinity => (),
            WeierstrassPoint::Affine(limbs) => unsafe {
                syscall_secp256k1_double(limbs);
            },
        }
    }
}

/// `GENERATOR_MULTIPLES[i]` is `i * G`.
static GENERATOR_MULTIPLES: crate::utils::Multiples<Secp256k1Point> = [
    Secp256k1Point(WeierstrassPoint::Infinity),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x59f2815b16f81798,
        0x029bfcdb2dce28d9,
        0x55a06295ce870b07,
        0x79be667ef9dcbbac,
        0x9c47d08ffb10d4b8,
        0xfd17b448a6855419,
        0x5da4fbfc0e1108a8,
        0x483ada7726a3c465,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xabac09b95c709ee5,
        0x5c778e4b8cef3ca7,
        0x3045406e95c07cd8,
        0xc6047f9441ed7d6d,
        0x236431a950cfe52a,
        0xf7f632653266d0e1,
        0xa3c58419466ceaee,
        0x1ae168fea63dc339,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x8601f113bce036f9,
        0xb531c845836f99b0,
        0x49344f85f89d5229,
        0xf9308a019258c310,
        0x6cb9fd7584b8e672,
        0x6500a99934c2231b,
        0x0fe337e62a37f356,
        0x388f7b0f632de814,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x74fa94abe8c4cd13,
        0xcc6c13900ee07584,
        0x581e4904930b1404,
        0xe493dbf1c10d80f3,
        0xcfe97bdc47739922,
        0xd967ae33bfbdfe40,
        0x5642e2098ea51448,
        0x51ed993ea0d455b7,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xcba8d569b240efe4,
        0xe88b84bddc619ab7,
        0x55b4a7250a5c5128,
        0x2f8bde4d1a072093,
        0xdca87d3aa6ac62d6,
        0xf788271bab0d6840,
        0xd4dba9dda6c9c426,
        0xd8ac222636e5e3d6,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x2f057a1460297556,
        0x82f6472f8568a18b,
        0x20453a14355235d3,
        0xfff97bd5755eeea4,
        0x3c870c36b075f297,
        0xde80f0f6518fe4a0,
        0xf3be96017f45c560,
        0xae12777aacfbb620,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xe92bddedcac4f9bc,
        0x3d419b7e0330e39c,
        0xa398f365f2ea7a0e,
        0x5cbdf0646e5db4ea,
        0xa5082628087264da,
        0xa813d0b813fde7b5,
        0xa3178d6d861a54db,
        0x6aebca40ba255960,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x67784ef3e10a2a01,
        0x0a1bdd05e5af888a,
        0xaff3843fb70f3c2f,
        0x2f01e5e15cca351d,
        0xb5da2cb76cbde904,
        0xc2e213d6ba5b7617,
        0x293d082a132d13b4,
        0x5c4da8a741539949,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xc35f110dfc27ccbe,
        0xe09796974c57e714,
        0x09ad178a9f559abd,
        0xacd484e2f0c7f653,
        0x05cc262ac64f9c37,
        0xadd888a4375f8e0f,
        0x64380971763b61e9,
        0xcc338921b0a7d9fd,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x52a68e2a47e247c7,
        0x3442d49b1943c2b7,
        0x35477c7b1ae6ae5d,
        0xa0434d9e47f3c862,
        0x3cbee53b037368d7,
        0x6f794c2ed877a159,
        0xa3b6c7e693a24c69,
        0x893aba425419bc27,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xbbec17895da008cb,
        0x5649980be5c17891,
        0x5ef4246b70c65aac,
        0x774ae7f858a9411e,
        0x301d74c9c953c61b,
        0x372db1e2dff9d6a8,
        0x0243dd56d7b7b365,
        0xd984a032eb6b5e19,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xc5b0f47070afe85a,
        0x687cf4419620095b,
        0x15c38f004d734633,
        0xd01115d548e7561b,
        0x6b051b13f4062327,
        0x79238c5dd9a86d52,
        0xa8b64537e17bd815,
        0xa9f34ffdc815e0d7,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xdeeddf8f19405aa8,
        0xb075fbc6610e58cd,
        0xc7d1d205c3748651,
        0xf28773c2d975288b,
        0x29b5cb52db03ed81,
        0x3a1a06da521fa91f,
        0x758212eb65cdaf47,
        0x0ab0902e8d880a89,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xe49b241a60e823e4,
        0x26aa7b63678949e6,
        0xfd64e67f07d38e32,
        0x499fdf9e895e719c,
        0xc65f40d403a13f5b,
        0x464279c27a3f95bc,
        0x90f044e4a7b3d464,
        0xcac2f6c4b54e8551,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x44adbcf8e27e080e,
        0x31e5946f3c85f79e,
        0x5a465ae3095ff411,
        0xd7924d4f7d43ea96,
        0xc504dc9ff6a26b58,
        0xea40af2bd896d3a5,
        0x83842ec228cc6def,
        0x581e2872a86c72a6,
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
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
            "0",
            "7",
            Secp256k1Point::GENERATOR,
        );
        assert!(GENERATOR_MULTIPLES[0].is_identity());
        for (multiple, expected) in GENERATOR_MULTIPLES[1..].iter().zip(&expected) {
            assert_eq!(multiple.limbs_ref(), expected);
        }
        assert_eq!(expected.len(), GENERATOR_MULTIPLES.len() - 1);
    }
}
