use crate::{
    glv::{split_double_scalar_multiplication, EndomorphismPoint, Split},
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

    /// `k * a + l * b` with each scalar split in two halves for the curve's endomorphism: half
    /// the doublings of the loop that takes the scalars whole. With the generator on one side,
    /// whose tables are constants, that is at most 265 curve operations where that one takes at
    /// most 393.
    ///
    /// A split stands for its scalar on the curve, where the endomorphism is the multiplication
    /// by `LAMBDA`, and nowhere else. So the split is taken for points of the curve, which is
    /// checked here, and the product is then the same whichever split the host gives. Limbs that
    /// are no point of the curve, which the unchecked constructors allow, take the loop that
    /// asks the host nothing, as do scalars of another width or not below the order.
    ///
    /// The split is asked for inside an unconstrained block, so this cannot be called from one.
    fn linear_combination(k_be: &[u8], a: Self, l_be: &[u8], b: Self) -> Self {
        match (scalar(k_be), scalar(l_be)) {
            (Some(k), Some(l)) if a.is_on_curve() && b.is_on_curve() => {
                split_double_scalar_multiplication(&a, &split(&k), &b, &split(&l))
            }
            _ => crate::utils::double_scalar_multiplication_be(k_be, &a, l_be, &b),
        }
    }
}

impl Secp256k1Point {
    /// Whether this is the identity, or limbs that hold a point of the curve: coordinates below
    /// the modulus with `y^2 = x^3 + 7`.
    fn is_on_curve(&self) -> bool {
        let WeierstrassPoint::Affine(limbs) = &self.0 else {
            return true;
        };
        // ECDSA has the generator on one side every time.
        #[allow(deprecated)]
        if *limbs == Self::GENERATOR {
            return true;
        }
        let (x, y): (&U256, &U256) = (limbs.first_chunk().unwrap(), limbs.last_chunk().unwrap());
        if !less(x, &MODULUS) || !less(y, &MODULUS) {
            return false;
        }
        let x_then_modulus = then(*x, MODULUS);
        let mut x_cubed = *x;
        mul_mod_assign(&mut x_cubed, &x_then_modulus);
        mul_mod_assign(&mut x_cubed, &x_then_modulus);
        let mut y_squared = *y;
        mul_mod_assign(&mut y_squared, &then(*y, MODULUS));
        add_mod(&x_cubed, &[7, 0, 0, 0], &MODULUS) == y_squared
    }
}

impl EndomorphismPoint<N> for Secp256k1Point {
    /// `(x, y)` to `(BETA * x, y)`, which is the multiplication by `LAMBDA`.
    fn endomorphism_assign(&mut self) {
        if let WeierstrassPoint::Affine(limbs) = &mut self.0 {
            mul_mod_assign(limbs.first_chunk_mut().unwrap(), &BETA_THEN_MODULUS);
        }
    }

    /// `(x, y)` to `(x, -y)`.
    fn neg_assign(&mut self) {
        if let WeierstrassPoint::Affine(limbs) = &mut self.0 {
            let y: &mut U256 = limbs.last_chunk_mut().unwrap();
            *y = neg_mod(y, &MODULUS);
        }
    }

    fn generator_tables() -> Option<[&'static crate::utils::Multiples<Self>; 4]> {
        Some([
            &GENERATOR_MULTIPLES,
            &OPPOSITE_MULTIPLES,
            &IMAGE_MULTIPLES,
            &OPPOSITE_IMAGE_MULTIPLES,
        ])
    }
}

/// A 256-bit integer, least significant limb first.
type U256 = [u64; 4];

/// The modulus `p` of the base field.
const MODULUS: U256 = [
    0xfffffffefffffc2f,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
];

/// The order `n` of the group, a prime.
const ORDER: U256 = [
    0xbfd25e8cd0364141,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    0xffffffffffffffff,
];

/// A cube root of 1 modulo `p` other than 1: `(x, y)` to `(BETA * x, y)` maps the curve
/// `y^2 = x^3 + 7` to itself.
const BETA: U256 = [
    0xc1396c28719501ee,
    0x9cf0497512f58995,
    0x6e64479eac3434e9,
    0x7ae96a2b657c0710,
];

/// The cube root of 1 modulo `n` by which that map multiplies. The group is cyclic of prime
/// order, so the map multiplies every point by the same scalar.
const LAMBDA: U256 = [
    0xdf02967c1b23bd72,
    0x122e22ea20816678,
    0xa5261c028812645a,
    0x5363ad4cc05c30e0,
];

/// A multiplier and after it the modulus: the layout in which the multiplication precompile reads
/// its second operand.
type MultiplierThenModulus = [u64; 8];

const fn then(multiplier: U256, modulus: U256) -> MultiplierThenModulus {
    let (a, m) = (multiplier, modulus);
    [a[0], a[1], a[2], a[3], m[0], m[1], m[2], m[3]]
}

static BETA_THEN_MODULUS: MultiplierThenModulus = then(BETA, MODULUS);
static LAMBDA_THEN_ORDER: MultiplierThenModulus = then(LAMBDA, ORDER);

/// The bytes of each half of a split in the host's answer.
const HALF_BYTES: usize = 16;

/// The scalar these big-endian bytes hold, if there are 32 of them and it is below the order.
fn scalar(be_bytes: &[u8]) -> Option<U256> {
    let be_bytes: &[u8; 32] = be_bytes.try_into().ok()?;
    let mut k = [0; 4];
    for (limb, bytes) in k.iter_mut().rev().zip(be_bytes.as_chunks::<8>().0) {
        *limb = u64::from_be_bytes(*bytes);
    }
    less(&k, &ORDER).then_some(k)
}

/// The split of `k`, which is below the order: `k1` and `k2` of at most 128 bits with
/// `k1 + k2 * LAMBDA = k` modulo the order.
///
/// The host supplies it, so it is the prover's to choose: an answer that is not a split of `k`
/// panics. One that is gives the product of `k`, whichever of the splits of `k` it is.
fn split(k: &U256) -> Split {
    parse_split(k, &ask_host(k))
        .expect("the host's split of the scalar fails its check: does the prover serve fd 16?")
}

/// The split an answer holds, if it holds one of `k`: a byte of signs, bit 0 for `k1` and bit 1
/// for `k2`, then `|k1|` and `|k2|`, big-endian in 16 bytes each.
fn parse_split(k: &U256, answer: &[u8]) -> Option<Split> {
    let (&signs, halves) = answer.split_first()?;
    if halves.len() != 2 * HALF_BYTES || signs > 3 {
        return None;
    }
    let negative = [signs & 1 == 1, signs & 2 == 2];
    let (k1, k2) = halves.split_at(HALF_BYTES);
    let halves = [k1, k2].map(|bytes| u128::from_be_bytes(bytes.try_into().unwrap()));

    // `k1 + k2 * LAMBDA = k` modulo the order. Sixteen bytes are below the order, and so is a
    // product modulo it, which is what `add_mod` and `neg_mod` take.
    let wide = |half: u128| [half as u64, (half >> 64) as u64, 0, 0];
    let signed = |value: U256, negative: bool| {
        if negative {
            neg_mod(&value, &ORDER)
        } else {
            value
        }
    };
    let k1 = signed(wide(halves[0]), negative[0]);
    let mut k2_lambda = wide(halves[1]);
    mul_mod_assign(&mut k2_lambda, &LAMBDA_THEN_ORDER);
    let k2_lambda = signed(k2_lambda, negative[1]);
    (add_mod(&k1, &k2_lambda, &ORDER) == *k).then_some(Split { negative, halves })
}

/// Asks the host for a split of `k`, which is below the order, and returns its answer unchecked.
/// The request is `k`, big-endian in 32 bytes: see `hook_secp256k1_glv` in `pico-vm`. It is
/// written inside an unconstrained block, and the answer is the next element of the input.
#[cfg(not(test))]
fn ask_host(k: &U256) -> Vec<u8> {
    let mut request = [0; 32];
    for (bytes, limb) in request
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(k.iter().rev())
    {
        *bytes = limb.to_be_bytes();
    }
    crate::unconstrained! {
        crate::io::write(crate::io::FD_SECP256K1_GLV, &request);
    }
    crate::io::read_vec()
}

// A unit test has no syscalls to link, so it answers for the host, and below for the
// multiplication precompile, itself. `tests/linear_combination.rs` runs the two functions of
// this file on models of the syscalls.
#[cfg(test)]
use tests::ask_host;

/// Replaces `a` by its product with the multiplier, modulo the modulus.
#[cfg(not(test))]
fn mul_mod_assign(a: &mut U256, multiplier_then_modulus: &MultiplierThenModulus) {
    unsafe {
        crate::syscall_uint256_mulmod(a, multiplier_then_modulus.as_ptr().cast());
    }
}

#[cfg(test)]
use tests::mul_mod_assign;

fn less(a: &U256, b: &U256) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// `a - b` in 256 bits, and whether it borrowed.
fn sub(a: &U256, b: &U256) -> (U256, bool) {
    let mut difference = [0; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (limb, borrow_a) = a[i].overflowing_sub(b[i]);
        let (limb, borrow_b) = limb.overflowing_sub(u64::from(borrow));
        difference[i] = limb;
        borrow = borrow_a || borrow_b;
    }
    (difference, borrow)
}

/// `a + b` modulo `m`, for `a` and `b` below `m`.
fn add_mod(a: &U256, b: &U256, m: &U256) -> U256 {
    let mut sum = [0; 4];
    let mut carry = false;
    for i in 0..4 {
        let (limb, carry_a) = a[i].overflowing_add(b[i]);
        let (limb, carry_b) = limb.overflowing_add(u64::from(carry));
        sum[i] = limb;
        carry = carry_a || carry_b;
    }
    // With a carry the sum is 2^256 more than `sum`, and the subtraction's borrow takes it back.
    if carry || !less(&sum, m) {
        sub(&sum, m).0
    } else {
        sum
    }
}

/// `-a` modulo `m`, for `a` not above `m`.
fn neg_mod(a: &U256, m: &U256) -> U256 {
    if *a == [0; 4] {
        return *a;
    }
    let (opposite, borrow) = sub(m, a);
    assert!(!borrow, "a value above its modulus");
    opposite
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::{BigInt, BigUint, Sign};
    use std::cell::RefCell;

    fn big(x: &U256) -> BigUint {
        BigUint::from_bytes_le(
            &x.iter()
                .flat_map(|limb| limb.to_le_bytes())
                .collect::<Vec<_>>(),
        )
    }

    fn limbs(x: &BigUint) -> U256 {
        let mut bytes = x.to_bytes_le();
        assert!(bytes.len() <= 32);
        bytes.resize(32, 0);
        core::array::from_fn(|i| u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap()))
    }

    fn hex(digits: &str) -> BigUint {
        BigUint::parse_bytes(digits.as_bytes(), 16).unwrap()
    }

    fn be32(x: &BigUint) -> Vec<u8> {
        let mut bytes = x.to_bytes_le();
        bytes.resize(32, 0);
        bytes.reverse();
        bytes
    }

    /// The product as the precompile computes it: a modulus of zero stands for 2^256.
    pub(super) fn mul_mod_assign(a: &mut U256, multiplier_then_modulus: &MultiplierThenModulus) {
        let multiplier = big(multiplier_then_modulus.first_chunk().unwrap());
        let modulus: &U256 = multiplier_then_modulus.last_chunk().unwrap();
        let modulus = if *modulus == [0; 4] {
            BigUint::from(1u8) << 256
        } else {
            big(modulus)
        };
        *a = limbs(&(big(a) * multiplier % modulus));
    }

    thread_local! {
        /// The host of this thread's test: what it answers to a request for a split.
        static HOST: RefCell<fn(&U256) -> Vec<u8>> = const { RefCell::new(honest_host) };
    }

    pub(super) fn ask_host(k: &U256) -> Vec<u8> {
        HOST.with_borrow(|host| host(k))
    }

    /// The split a host computes: `(k, 0)` rounded to the lattice of the pairs `(a, b)` with
    /// `a + b * LAMBDA = 0` modulo the order, against the basis `(a1, b1)`, `(a2, b2)`. It is
    /// `hook_secp256k1_glv` of `pico-vm`, written again here.
    fn honest_split(k: &BigUint) -> (BigInt, BigInt) {
        let int = |digits: &str| BigInt::from(hex(digits));
        let n = BigInt::from(big(&ORDER));
        let (a1, minus_b1) = (
            int("3086d221a7d46bcde86c90e49284eb15"),
            int("e4437ed6010e88286f547fa90abfe4c3"),
        );
        let (a2, b2) = (int("114ca50f7a8e2f3f657c1108d9d44cfd8"), a1.clone());
        let k = BigInt::from(k.clone());
        let round = |a: BigInt| (2 * a + &n) / (2 * &n);
        let (c1, c2) = (round(&b2 * &k), round(&minus_b1 * &k));
        (&k - &c1 * &a1 - &c2 * &a2, c1 * minus_b1 - c2 * b2)
    }

    fn answer(k1: &BigInt, k2: &BigInt) -> Vec<u8> {
        let mut answer =
            vec![u8::from(k1.sign() == Sign::Minus) | u8::from(k2.sign() == Sign::Minus) << 1];
        for half in [k1, k2] {
            let mut bytes = half.magnitude().to_bytes_le();
            assert!(bytes.len() <= HALF_BYTES);
            bytes.resize(HALF_BYTES, 0);
            bytes.reverse();
            answer.extend(bytes);
        }
        answer
    }

    fn honest_host(k: &U256) -> Vec<u8> {
        let (k1, k2) = honest_split(&big(k));
        answer(&k1, &k2)
    }

    /// Whether an answer of the right shape holds a split of `k`, in integers apart from the
    /// limb arithmetic under test.
    fn is_split_of(k: &BigUint, answer: &[u8]) -> bool {
        let n = BigInt::from(big(&ORDER));
        let half = |bytes: &[u8], negative: bool| {
            let magnitude = BigInt::from(BigUint::from_bytes_be(bytes));
            if negative {
                -magnitude
            } else {
                magnitude
            }
        };
        let k1 = half(&answer[1..17], answer[0] & 1 == 1);
        let k2 = half(&answer[17..], answer[0] & 2 == 2);
        let difference: BigInt = k1 + k2 * BigInt::from(big(&LAMBDA)) - BigInt::from(k.clone());
        difference % n == BigInt::from(0)
    }

    /// Scalars at the edges, and a few hundred that are not special.
    fn scalars() -> Vec<BigUint> {
        let (n, lambda) = (big(&ORDER), big(&LAMBDA));
        let mut scalars = vec![
            BigUint::from(0u8),
            BigUint::from(1u8),
            BigUint::from(2u8),
            &n - 1u8,
            &n - 2u8,
            lambda.clone(),
            &lambda - 1u8,
            &lambda + 1u8,
            &n - &lambda,
            (&n - 1u8) / 2u8,
            (BigUint::from(1u8) << 128) - 1u8,
            BigUint::from(1u8) << 128,
            BigUint::from(1u8) << 255,
            BigUint::from(u64::MAX),
            BigUint::from(u64::MAX) + 1u8,
        ];
        let mut k = lambda;
        for _ in 0..300 {
            k = (&k * &k + 7u8) % &n;
            scalars.push(k.clone());
        }
        scalars
    }

    #[test]
    fn the_constants_are_the_curves() {
        let (p, n) = (big(&MODULUS), big(&ORDER));
        let (beta, lambda) = (big(&BETA), big(&LAMBDA));
        let two = BigUint::from(2u8);
        assert_eq!(p, two.pow(256) - two.pow(32) - 977u32);
        assert_eq!(
            n,
            hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
        );
        // Cube roots of 1 other than 1: the roots of x^2 + x + 1.
        assert!(beta < p && lambda < n);
        assert_eq!((&beta * &beta + &beta + 1u8) % &p, BigUint::from(0u8));
        assert_eq!((&lambda * &lambda + &lambda + 1u8) % &n, BigUint::from(0u8));
    }

    /// Affine arithmetic on the curve in integers, for the one fact the split rests on.
    mod curve {
        use super::{big, BigUint, MODULUS};

        pub type Point = Option<(BigUint, BigUint)>;

        fn inverse(x: &BigUint, p: &BigUint) -> BigUint {
            x.modpow(&(p - 2u8), p)
        }

        pub fn add(a: &Point, b: &Point) -> Point {
            let p = big(&MODULUS);
            let ((x1, y1), (x2, y2)) = match (a, b) {
                (None, _) => return b.clone(),
                (_, None) => return a.clone(),
                (Some(a), Some(b)) => (a, b),
            };
            let slope = if x1 == x2 {
                if (y1 + y2) % &p == BigUint::from(0u8) {
                    return None;
                }
                x1 * x1 * 3u8 * inverse(&(y1 * 2u8), &p) % &p
            } else {
                (y2 + &p - y1) * inverse(&(x2 + &p - x1), &p) % &p
            };
            let x3 = (&slope * &slope + &p * 2u8 - x1 - x2) % &p;
            let y3 = (slope * (x1 + &p - &x3) + &p - y1) % &p;
            Some((x3, y3))
        }

        pub fn mul(k: &BigUint, point: &Point) -> Point {
            let mut product = None;
            for i in (0..k.bits()).rev() {
                product = add(&product, &product);
                if k.bit(i) {
                    product = add(&product, point);
                }
            }
            product
        }
    }

    #[test]
    fn the_endomorphism_multiplies_by_lambda() {
        #[allow(deprecated)]
        let generator = Secp256k1Point::GENERATOR;
        let g = Some((
            big(&generator[..4].try_into().unwrap()),
            big(&generator[4..].try_into().unwrap()),
        ));
        let (p, lambda) = (big(&MODULUS), big(&LAMBDA));
        for k in [1u32, 2, 3, 0xdead_beef] {
            let (x, y) = curve::mul(&BigUint::from(k), &g).unwrap();
            assert_eq!(y.modpow(&BigUint::from(2u8), &p), (x.pow(3) + 7u8) % &p);
            let image = Some((big(&BETA) * &x % &p, y.clone()));
            assert_eq!(image, curve::mul(&lambda, &Some((x, y))));
        }
    }

    fn point(p: &curve::Point) -> Secp256k1Point {
        match p {
            None => Secp256k1Point::identity(),
            Some((x, y)) => {
                let (x, y) = (limbs(x), limbs(y));
                Secp256k1Point::new(core::array::from_fn(
                    |i| if i < 4 { x[i] } else { y[i - 4] },
                ))
            }
        }
    }

    fn same(a: &Secp256k1Point, b: &Secp256k1Point) -> bool {
        match (&a.0, &b.0) {
            (WeierstrassPoint::Infinity, WeierstrassPoint::Infinity) => true,
            (WeierstrassPoint::Affine(a), WeierstrassPoint::Affine(b)) => a == b,
            _ => false,
        }
    }

    /// A few multiples of the generator, in integers.
    fn curve_points() -> Vec<curve::Point> {
        #[allow(deprecated)]
        let generator = Secp256k1Point::GENERATOR;
        let g = Some((
            big(&generator[..4].try_into().unwrap()),
            big(&generator[4..].try_into().unwrap()),
        ));
        [1u64, 2, 3, 7, 0xdead_beef, u64::MAX]
            .iter()
            .map(|k| curve::mul(&BigUint::from(*k), &g))
            .collect()
    }

    /// The two maps the split path applies to a point, on the point type itself.
    #[test]
    fn the_point_maps_are_the_curves() {
        let (p, lambda) = (big(&MODULUS), big(&LAMBDA));
        for p_int in curve_points() {
            let (x, y) = p_int.clone().unwrap();

            let mut image = point(&p_int);
            image.endomorphism_assign();
            assert!(same(&image, &point(&curve::mul(&lambda, &p_int))));

            let mut opposite = point(&p_int);
            opposite.neg_assign();
            assert!(same(&opposite, &point(&Some((x, &p - y)))));
            // And back.
            opposite.neg_assign();
            assert!(same(&opposite, &point(&p_int)));
        }
        let mut identity = Secp256k1Point::identity();
        identity.endomorphism_assign();
        identity.neg_assign();
        assert!(identity.is_identity());
    }

    #[test]
    fn limbs_are_on_the_curve_exactly_when_they_hold_a_point_of_it() {
        assert!(Secp256k1Point::identity().is_on_curve());
        for p_int in curve_points() {
            let on = point(&p_int);
            assert!(on.is_on_curve());
            let WeierstrassPoint::Affine(limbs) = on.0 else {
                unreachable!()
            };
            // One bit changed in each limb in turn, the two coordinates exchanged, and a
            // coordinate that is not below the modulus. The generator is among the points, and
            // it is taken for a point of the curve by its limbs, all eight of them.
            for i in 0..8 {
                let mut off = limbs;
                off[i] ^= 1;
                assert!(!Secp256k1Point::new(off).is_on_curve());
            }
            let exchanged = core::array::from_fn(|i| limbs[(i + 4) % 8]);
            assert!(!Secp256k1Point::new(exchanged).is_on_curve());
            for range in [0..4, 4..8] {
                let mut off = limbs;
                off[range.clone()].copy_from_slice(&MODULUS);
                assert!(!Secp256k1Point::new(off).is_on_curve());
                off[range].copy_from_slice(&[u64::MAX; 4]);
                assert!(!Secp256k1Point::new(off).is_on_curve());
            }
        }
        // (1, 2) is a point of another curve, and (0, 0) of none.
        assert!(!Secp256k1Point::new([1, 0, 0, 0, 2, 0, 0, 0]).is_on_curve());
        assert!(!Secp256k1Point::new([0; 8]).is_on_curve());
    }

    /// The answers `hook_secp256k1_glv` of `pico-vm` is tested to give, read as the guest reads
    /// them: the two sides agree on the layout.
    #[test]
    fn the_hooks_known_answers_are_splits() {
        let n = big(&ORDER);
        let cases = [
            (BigUint::from(0u8), 0, "0", "0"),
            (BigUint::from(1u8), 0, "1", "0"),
            (&n - 1u8, 1, "1", "0"),
            (big(&LAMBDA), 0, "0", "1"),
            (&n - big(&LAMBDA), 2, "0", "1"),
            (
                BigUint::from(1u8) << 128,
                3,
                "14ca50f7a8e2f3f657c1108d9d44cfd8",
                "3086d221a7d46bcde86c90e49284eb15",
            ),
            (
                hex("a1865506aadbf8319b25f81fcec1496e2769e927e4bf156405372ef440e5c51e"),
                0,
                "4c92a43368a29eeab356fa07db28fa19",
                "7587a83894899cb52266e361cc9dbf85",
            ),
            (
                hex("017f9ee6725ed09d3a0562d56abd685a48f165d57b00c7f4781ef86f5c8cc1ab"),
                1,
                "2e81156ee48da9ef4e021a2607500efb",
                "296e149e58498258b44bfc7ffdc8bd52",
            ),
            (
                hex("38f12d92a28f17d83ce44e27424458b6b6043106a85f68b6daa8b2a668d605d4"),
                2,
                "560bc461da286d96bd5505286bdd0405",
                "458943f9efa558768793ccb561d8a3f9",
            ),
            (
                hex("fc45228f4bd571b0b41b5669a0729b23994395a774f0147f76f87a640701ad82"),
                3,
                "35ede16b3dd56b751358c0d48b7dc083",
                "58b14800531de25a5dc3f610574827c2",
            ),
        ];
        for (k, signs, k1, k2) in cases {
            let half = |digits: &str| u128::from_str_radix(digits, 16).unwrap();
            let mut answer = vec![signs];
            answer.extend(half(k1).to_be_bytes());
            answer.extend(half(k2).to_be_bytes());
            assert_eq!(
                parse_split(&limbs(&k), &answer),
                Some(Split {
                    negative: [signs & 1 == 1, signs & 2 == 2],
                    halves: [half(k1), half(k2)],
                }),
                "k = {k:x}"
            );
            // It is also what this module's own copy of the host computes.
            assert_eq!(honest_host(&limbs(&k)), answer);
        }
    }

    /// The congruence is compared on every limb: an honest answer is a split of its own scalar,
    /// and of no scalar that differs from it in one bit.
    #[test]
    fn an_answer_is_a_split_of_no_other_scalar() {
        let n = big(&ORDER);
        let scalars = [
            hex("a1865506aadbf8319b25f81fcec1496e2769e927e4bf156405372ef440e5c51e"),
            hex("017f9ee6725ed09d3a0562d56abd685a48f165d57b00c7f4781ef86f5c8cc1ab"),
            hex("38f12d92a28f17d83ce44e27424458b6b6043106a85f68b6daa8b2a668d605d4"),
            hex("fc45228f4bd571b0b41b5669a0729b23994395a774f0147f76f87a640701ad82"),
            (&n - 1u8) / 2u8,
        ];
        for k in scalars {
            let answer = honest_host(&limbs(&k));
            assert!(parse_split(&limbs(&k), &answer).is_some());
            for bit in 0..256 {
                let other = &k ^ (BigUint::from(1u8) << bit);
                if other < n {
                    assert_eq!(parse_split(&limbs(&other), &answer), None, "bit {bit}");
                }
            }
        }
    }

    /// Each part of the check of a point on its own: a coordinate that is not below the modulus
    /// beside values that satisfy the equation, and a `y` whose square differs from `x^3 + 7`
    /// in one limb only.
    #[test]
    fn the_check_of_a_point_has_no_part_to_spare() {
        let p = big(&MODULUS);
        // p is 3 modulo 4.
        let root = |v: &BigUint| {
            let root = v.modpow(&((&p + 1u8) / 4u8), &p);
            (&root * &root % &p == *v).then_some(root)
        };
        let on_curve =
            |x: &BigUint, y: &BigUint| point(&Some((x.clone(), y.clone()))).is_on_curve();
        let (one, seven) = (BigUint::from(1u8), BigUint::from(7u8));

        // (1, y) is on the curve, and p + 1 is 1 modulo p.
        let y = root(&BigUint::from(8u8)).unwrap();
        assert!(on_curve(&one, &y));
        assert!(!on_curve(&(&p + 1u8), &y));
        // (x, 1) is on the curve.
        let x = hex("1fe1e5ef3fceb5c135ab7741333ce5a6e80d68167653f6b2b24bcbcfaaaff507");
        assert!(on_curve(&x, &one));
        assert!(!on_curve(&x, &(&p + 1u8)));

        // For each limb, the first value that is `x^3 + 7` but for one bit of that limb and is
        // a square: its root beside `x` is off the curve.
        for (x, _) in curve_points().into_iter().flatten() {
            let cube_plus_seven = (&x * &x * &x + &seven) % &p;
            for limb in 0..4 {
                let y = (0..64)
                    .map(|bit| &cube_plus_seven ^ (BigUint::from(1u8) << (64 * limb + bit)))
                    .filter(|square| *square < p)
                    .find_map(|square| root(&square))
                    .unwrap();
                assert!(!on_curve(&x, &y), "limb {limb}");
            }
        }
    }

    /// The four constant tables of the generator, by the type's own maps: the opposites and the
    /// images of its multiples, which `generator_tests` has against the curve in integers.
    #[test]
    fn the_generators_tables_are_its_multiples_and_their_images() {
        let [multiples, opposite, image, opposite_image] =
            Secp256k1Point::generator_tables().unwrap();
        assert!(same(&multiples[1], &Secp256k1Point::GENERATOR_T));
        for i in 0..multiples.len() {
            let mut expected = multiples[i];
            expected.neg_assign();
            assert!(same(&opposite[i], &expected));

            let mut expected = multiples[i];
            expected.endomorphism_assign();
            assert!(same(&image[i], &expected));
            expected.neg_assign();
            assert!(same(&opposite_image[i], &expected));
        }
        // The generator passes the check of a point, as its limbs.
        assert!(Secp256k1Point::GENERATOR_T.is_on_curve());
    }

    #[test]
    fn the_limb_arithmetic_is_the_integers() {
        let edge = |m: &BigUint| {
            let mut values = vec![
                BigUint::from(0u8),
                BigUint::from(1u8),
                BigUint::from(u64::MAX),
                BigUint::from(u64::MAX) + 1u8,
                (BigUint::from(1u8) << 128) - 1u8,
                BigUint::from(1u8) << 128,
                BigUint::from(1u8) << 192,
                m / 2u8,
                m / 2u8 + 1u8,
                m - 2u8,
                m - 1u8,
            ];
            let mut x = m / 3u8;
            for _ in 0..40 {
                x = (&x * &x + 5u8) % m;
                values.push(x.clone());
            }
            values
        };
        for m in [MODULUS, ORDER] {
            let modulus = big(&m);
            let values = edge(&modulus);
            for a in &values {
                assert_eq!(big(&limbs(a)), *a);
                assert_eq!(
                    big(&neg_mod(&limbs(a), &m)),
                    (&modulus - a) % &modulus,
                    "-{a}"
                );
                for b in &values {
                    assert_eq!(less(&limbs(a), &limbs(b)), a < b, "{a} < {b}");
                    assert_eq!(
                        big(&add_mod(&limbs(a), &limbs(b), &m)),
                        (a + b) % &modulus,
                        "{a} + {b}"
                    );
                    let (difference, borrow) = sub(&limbs(a), &limbs(b));
                    assert_eq!(borrow, a < b, "{a} - {b}");
                    let wrapped = (BigUint::from(1u8) << 256) + a - b;
                    assert_eq!(big(&difference), wrapped % (BigUint::from(1u8) << 256));
                }
            }
        }
        // The modulus itself is its own zero, and nothing above it has an opposite here.
        assert_eq!(neg_mod(&MODULUS, &MODULUS), [0; 4]);
        assert!(std::panic::catch_unwind(|| neg_mod(&[u64::MAX; 4], &MODULUS)).is_err());
    }

    #[test]
    fn a_scalar_is_32_bytes_below_the_order() {
        let n = big(&ORDER);
        for k in scalars() {
            assert_eq!(scalar(&be32(&k)), Some(limbs(&k)));
        }
        assert_eq!(scalar(&be32(&n)), None);
        assert_eq!(scalar(&be32(&(&n + 1u8))), None);
        assert_eq!(scalar(&[0xff; 32]), None);
        assert_eq!(scalar(&[0; 31]), None);
        assert_eq!(scalar(&[0; 33]), None);
        assert_eq!(scalar(&[]), None);
    }

    #[test]
    fn the_hosts_split_is_taken() {
        for k in scalars() {
            let split = split(&limbs(&k));
            let (k1, k2) = honest_split(&k);
            assert_eq!(
                split.negative,
                [k1.sign() == Sign::Minus, k2.sign() == Sign::Minus]
            );
            assert_eq!(
                split.halves.map(BigUint::from),
                [k1.magnitude().clone(), k2.magnitude().clone()]
            );
            assert!(is_split_of(&k, &honest_host(&limbs(&k))));
        }
    }

    /// An answer is taken exactly when it has the shape and holds a split of the scalar. Every
    /// answer one bit away from an honest one is asked, and so is every sign byte.
    #[test]
    fn an_answer_is_taken_exactly_when_it_is_a_split() {
        for k in scalars().iter().take(40) {
            let honest = honest_host(&limbs(k));
            assert_eq!(honest.len(), 33);
            let mut answers = vec![honest.clone()];
            for bit in 8..8 * honest.len() {
                let mut answer = honest.clone();
                answer[bit / 8] ^= 1 << (bit % 8);
                answers.push(answer);
            }
            for signs in 0..=255 {
                let mut answer = honest.clone();
                answer[0] = signs;
                answers.push(answer);
            }
            answers.sort();
            answers.dedup();
            let mut taken = 0;
            for answer in answers {
                let expected = answer[0] < 4 && is_split_of(k, &answer);
                assert_eq!(
                    parse_split(&limbs(k), &answer).is_some(),
                    expected,
                    "k = {k}, answer {answer:02x?}"
                );
                taken += usize::from(expected);
            }
            // The honest answer, and the ones that only change the sign of a half that is zero.
            assert!((1..=4).contains(&taken), "k = {k}: {taken} answers taken");
        }
    }

    #[test]
    fn an_answer_of_another_length_is_refused() {
        let k = limbs(&scalars()[20]);
        let honest = honest_host(&k);
        assert!(parse_split(&k, &honest).is_some());
        assert!(parse_split(&k, &[]).is_none());
        assert!(parse_split(&k, &honest[..32]).is_none());
        assert!(parse_split(&k, &honest[..1]).is_none());
        let mut longer = honest.clone();
        longer.push(0);
        assert!(parse_split(&k, &longer).is_none());
        // A zero byte in front keeps the value of `k1` and moves everything after it.
        let mut shifted = vec![honest[0], 0];
        shifted.extend(&honest[1..]);
        assert!(parse_split(&k, &shifted).is_none());
    }

    /// The splits of a scalar differ by vectors of the lattice, and the check takes any of them:
    /// which one the host gives changes the work, never the product.
    #[test]
    fn another_split_of_the_same_scalar_is_taken() {
        let a1 = BigInt::from(hex("3086d221a7d46bcde86c90e49284eb15"));
        let b1 = -BigInt::from(hex("e4437ed6010e88286f547fa90abfe4c3"));
        for k in scalars().iter().take(40) {
            let (k1, k2) = honest_split(k);
            // One basis vector further, in the direction that keeps both halves in 128 bits.
            let other = [(&k1 + &a1, &k2 + &b1), (&k1 - &a1, &k2 - &b1)]
                .into_iter()
                .find(|(k1, k2)| k1.bits() <= 128 && k2.bits() <= 128);
            let Some((other_k1, other_k2)) = other else {
                continue;
            };
            let split = parse_split(&limbs(k), &answer(&other_k1, &other_k2)).unwrap();
            assert_ne!(
                split.halves.map(BigUint::from),
                [k1.magnitude().clone(), k2.magnitude().clone()]
            );
        }
        // Zero has such a split for certain: the basis vector itself.
        assert!(parse_split(&[0; 4], &answer(&a1, &b1)).is_some());
    }

    #[test]
    #[should_panic(expected = "the host's split of the scalar fails its check")]
    fn a_host_that_answers_with_another_scalars_split_panics() {
        HOST.set(|k| {
            let (k1, k2) = honest_split(&(big(k) + 1u8));
            answer(&k1, &k2)
        });
        split(&limbs(&scalars()[20]));
    }

    #[test]
    #[should_panic(expected = "the host's split of the scalar fails its check")]
    fn a_host_that_answers_nothing_panics() {
        HOST.set(|_| Vec::new());
        split(&limbs(&scalars()[20]));
    }
}

/// `GENERATOR_MULTIPLES[i]` is `i * G`. `the_constant_table_holds_the_generators_multiples` checks
/// it against the curve in integers.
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

/// `OPPOSITE_MULTIPLES[i]` is `i * (-G)`. `the_generators_tables_are_its_multiples_and_their_images`
/// checks this table and the two after it against `GENERATOR_MULTIPLES`.
static OPPOSITE_MULTIPLES: crate::utils::Multiples<Secp256k1Point> = [
    Secp256k1Point(WeierstrassPoint::Infinity),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x59f2815b16f81798,
        0x029bfcdb2dce28d9,
        0x55a06295ce870b07,
        0x79be667ef9dcbbac,
        0x63b82f6f04ef2777,
        0x02e84bb7597aabe6,
        0xa25b0403f1eef757,
        0xb7c52588d95c3b9a,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xabac09b95c709ee5,
        0x5c778e4b8cef3ca7,
        0x3045406e95c07cd8,
        0xc6047f9441ed7d6d,
        0xdc9bce55af301705,
        0x0809cd9acd992f1e,
        0x5c3a7be6b9931511,
        0xe51e970159c23cc6,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x8601f113bce036f9,
        0xb531c845836f99b0,
        0x49344f85f89d5229,
        0xf9308a019258c310,
        0x934602897b4715bd,
        0x9aff5666cb3ddce4,
        0xf01cc819d5c80ca9,
        0xc77084f09cd217eb,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x74fa94abe8c4cd13,
        0xcc6c13900ee07584,
        0x581e4904930b1404,
        0xe493dbf1c10d80f3,
        0x30168422b88c630d,
        0x269851cc404201bf,
        0xa9bd1df6715aebb7,
        0xae1266c15f2baa48,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xcba8d569b240efe4,
        0xe88b84bddc619ab7,
        0x55b4a7250a5c5128,
        0x2f8bde4d1a072093,
        0x235782c459539959,
        0x0877d8e454f297bf,
        0x2b24562259363bd9,
        0x2753ddd9c91a1c29,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x2f057a1460297556,
        0x82f6472f8568a18b,
        0x20453a14355235d3,
        0xfff97bd5755eeea4,
        0xc378f3c84f8a0998,
        0x217f0f09ae701b5f,
        0x0c4169fe80ba3a9f,
        0x51ed8885530449df,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xe92bddedcac4f9bc,
        0x3d419b7e0330e39c,
        0xa398f365f2ea7a0e,
        0x5cbdf0646e5db4ea,
        0x5af7d9d6f78d9755,
        0x57ec2f47ec02184a,
        0x5ce8729279e5ab24,
        0x951435bf45daa69f,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x67784ef3e10a2a01,
        0x0a1bdd05e5af888a,
        0xaff3843fb70f3c2f,
        0x2f01e5e15cca351d,
        0x4a25d3479342132b,
        0x3d1dec2945a489e8,
        0xd6c2f7d5ecd2ec4b,
        0xa3b25758beac66b6,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xc35f110dfc27ccbe,
        0xe09796974c57e714,
        0x09ad178a9f559abd,
        0xacd484e2f0c7f653,
        0xfa33d9d439b05ff8,
        0x5227775bc8a071f0,
        0x9bc7f68e89c49e16,
        0x33cc76de4f582602,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x52a68e2a47e247c7,
        0x3442d49b1943c2b7,
        0x35477c7b1ae6ae5d,
        0xa0434d9e47f3c862,
        0xc3411ac3fc8c9358,
        0x9086b3d127885ea6,
        0x5c4938196c5db396,
        0x76c545bdabe643d8,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xbbec17895da008cb,
        0x5649980be5c17891,
        0x5ef4246b70c65aac,
        0x774ae7f858a9411e,
        0xcfe28b3536ac3614,
        0xc8d24e1d20062957,
        0xfdbc22a928484c9a,
        0x267b5fcd1494a1e6,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xc5b0f47070afe85a,
        0x687cf4419620095b,
        0x15c38f004d734633,
        0xd01115d548e7561b,
        0x94fae4eb0bf9d908,
        0x86dc73a2265792ad,
        0x5749bac81e8427ea,
        0x560cb00237ea1f28,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xdeeddf8f19405aa8,
        0xb075fbc6610e58cd,
        0xc7d1d205c3748651,
        0xf28773c2d975288b,
        0xd64a34ac24fc0eae,
        0xc5e5f925ade056e0,
        0x8a7ded149a3250b8,
        0xf54f6fd17277f576,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xe49b241a60e823e4,
        0x26aa7b63678949e6,
        0xfd64e67f07d38e32,
        0x499fdf9e895e719c,
        0x39a0bf2afc5ebcd4,
        0xb9bd863d85c06a43,
        0x6f0fbb1b584c2b9b,
        0x353d093b4ab17aae,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x44adbcf8e27e080e,
        0x31e5946f3c85f79e,
        0x5a465ae3095ff411,
        0xd7924d4f7d43ea96,
        0x3afb235f095d90d7,
        0x15bf50d427692c5a,
        0x7c7bd13dd7339210,
        0xa7e1d78d57938d59,
    ])),
];

/// `IMAGE_MULTIPLES[i]` is `i * phi(G)`, for the endomorphism `phi` of the curve.
static IMAGE_MULTIPLES: crate::utils::Multiples<Secp256k1Point> = [
    Secp256k1Point(WeierstrassPoint::Infinity),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xa7bba04400b88fcb,
        0x872844067f15e98d,
        0xab0102b696902325,
        0xbcace2e99da01887,
        0x9c47d08ffb10d4b8,
        0xfd17b448a6855419,
        0x5da4fbfc0e1108a8,
        0x483ada7726a3c465,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x3e995b6ed89250e1,
        0xd2fad8cce43837ef,
        0x4135ee7d59f87b33,
        0xc360a6d0b34ce6df,
        0x236431a950cfe52a,
        0xf7f632653266d0e1,
        0xa3c58419466ceaee,
        0x1ae168fea63dc339,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xf7f0728c77206b2f,
        0x8af1e022c6dc8e1c,
        0x8dcd8dcf2a28fa2f,
        0xdf6edf03731f9b4b,
        0x6cb9fd7584b8e672,
        0x6500a99934c2231b,
        0x0fe337e62a37f356,
        0x388f7b0f632de814,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x5bde5b333b306100,
        0x714c30b5ab487127,
        0x5c45faf8b90e324b,
        0x1b77921f0d382907,
        0xcfe97bdc47739922,
        0xd967ae33bfbdfe40,
        0x5642e2098ea51448,
        0x51ed993ea0d455b7,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x138c694695a83668,
        0xa045693ee0d097cc,
        0xf79f54fbccb94671,
        0x337b52e3acda49df,
        0xdca87d3aa6ac62d6,
        0xf788271bab0d6840,
        0xd4dba9dda6c9c426,
        0xd8ac222636e5e3d6,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x47aaf28078f38045,
        0x86649d3e56a15a68,
        0x5e3aa731e3e8bed7,
        0xe63bcdd9aa535fc6,
        0x3c870c36b075f297,
        0xde80f0f6518fe4a0,
        0xf3be96017f45c560,
        0xae12777aacfbb620,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x3bc4686e4e53bc94,
        0x0d3b20e20faf7aaa,
        0xa4fec4d1c095c06e,
        0x13f26e754bea0b77,
        0xa5082628087264da,
        0xa813d0b813fde7b5,
        0xa3178d6d861a54db,
        0x6aebca40ba255960,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x03e947742446cc73,
        0xb4ff771524257657,
        0xaa77840f29e24892,
        0x47ab650342d401a7,
        0xb5da2cb76cbde904,
        0xc2e213d6ba5b7617,
        0x293d082a132d13b4,
        0x5c4da8a741539949,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x20cd912e65953a52,
        0xb565cdf5ef6d44e1,
        0x7b6558afec58ab20,
        0x87b404037e44e819,
        0x05cc262ac64f9c37,
        0xadd888a4375f8e0f,
        0x64380971763b61e9,
        0xcc338921b0a7d9fd,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xbdb3e957741afe29,
        0xc1938d8e083762e4,
        0xa136ebb246813990,
        0x26ce269bf7a397b1,
        0x3cbee53b037368d7,
        0x6f794c2ed877a159,
        0xa3b6c7e693a24c69,
        0x893aba425419bc27,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xc5ff4334bb209ce7,
        0x79859bb70b5ff620,
        0x8d897c41bebf1a26,
        0x51f4d3d1171dac1d,
        0x301d74c9c953c61b,
        0x372db1e2dff9d6a8,
        0x0243dd56d7b7b365,
        0xd984a032eb6b5e19,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x4a3eb52c042295e5,
        0xf9482837c9535355,
        0xac1548422eac82ad,
        0x88591bfd953aac41,
        0x6b051b13f4062327,
        0x79238c5dd9a86d52,
        0xa8b64537e17bd815,
        0xa9f34ffdc815e0d7,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x60aaee6a475fb678,
        0x32907ed74a3d0562,
        0x07046c4578fc783b,
        0xf14d58374bb890a2,
        0x29b5cb52db03ed81,
        0x3a1a06da521fa91f,
        0x758212eb65cdaf47,
        0x0ab0902e8d880a89,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x0e6ab7ee20a0b458,
        0x580656a627c529f6,
        0x1548f0dc87c37384,
        0x7b1252177810048a,
        0xc65f40d403a13f5b,
        0x464279c27a3f95bc,
        0x90f044e4a7b3d464,
        0xcac2f6c4b54e8551,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x3ac0a40c71b1b3b4,
        0x05cc3bc9c1c0a639,
        0x0e1b4825512b6948,
        0x805f1105f5f9454a,
        0xc504dc9ff6a26b58,
        0xea40af2bd896d3a5,
        0x83842ec228cc6def,
        0x581e2872a86c72a6,
    ])),
];

/// `OPPOSITE_IMAGE_MULTIPLES[i]` is `i * (-phi(G))`.
static OPPOSITE_IMAGE_MULTIPLES: crate::utils::Multiples<Secp256k1Point> = [
    Secp256k1Point(WeierstrassPoint::Infinity),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xa7bba04400b88fcb,
        0x872844067f15e98d,
        0xab0102b696902325,
        0xbcace2e99da01887,
        0x63b82f6f04ef2777,
        0x02e84bb7597aabe6,
        0xa25b0403f1eef757,
        0xb7c52588d95c3b9a,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x3e995b6ed89250e1,
        0xd2fad8cce43837ef,
        0x4135ee7d59f87b33,
        0xc360a6d0b34ce6df,
        0xdc9bce55af301705,
        0x0809cd9acd992f1e,
        0x5c3a7be6b9931511,
        0xe51e970159c23cc6,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xf7f0728c77206b2f,
        0x8af1e022c6dc8e1c,
        0x8dcd8dcf2a28fa2f,
        0xdf6edf03731f9b4b,
        0x934602897b4715bd,
        0x9aff5666cb3ddce4,
        0xf01cc819d5c80ca9,
        0xc77084f09cd217eb,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x5bde5b333b306100,
        0x714c30b5ab487127,
        0x5c45faf8b90e324b,
        0x1b77921f0d382907,
        0x30168422b88c630d,
        0x269851cc404201bf,
        0xa9bd1df6715aebb7,
        0xae1266c15f2baa48,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x138c694695a83668,
        0xa045693ee0d097cc,
        0xf79f54fbccb94671,
        0x337b52e3acda49df,
        0x235782c459539959,
        0x0877d8e454f297bf,
        0x2b24562259363bd9,
        0x2753ddd9c91a1c29,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x47aaf28078f38045,
        0x86649d3e56a15a68,
        0x5e3aa731e3e8bed7,
        0xe63bcdd9aa535fc6,
        0xc378f3c84f8a0998,
        0x217f0f09ae701b5f,
        0x0c4169fe80ba3a9f,
        0x51ed8885530449df,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x3bc4686e4e53bc94,
        0x0d3b20e20faf7aaa,
        0xa4fec4d1c095c06e,
        0x13f26e754bea0b77,
        0x5af7d9d6f78d9755,
        0x57ec2f47ec02184a,
        0x5ce8729279e5ab24,
        0x951435bf45daa69f,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x03e947742446cc73,
        0xb4ff771524257657,
        0xaa77840f29e24892,
        0x47ab650342d401a7,
        0x4a25d3479342132b,
        0x3d1dec2945a489e8,
        0xd6c2f7d5ecd2ec4b,
        0xa3b25758beac66b6,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x20cd912e65953a52,
        0xb565cdf5ef6d44e1,
        0x7b6558afec58ab20,
        0x87b404037e44e819,
        0xfa33d9d439b05ff8,
        0x5227775bc8a071f0,
        0x9bc7f68e89c49e16,
        0x33cc76de4f582602,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xbdb3e957741afe29,
        0xc1938d8e083762e4,
        0xa136ebb246813990,
        0x26ce269bf7a397b1,
        0xc3411ac3fc8c9358,
        0x9086b3d127885ea6,
        0x5c4938196c5db396,
        0x76c545bdabe643d8,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0xc5ff4334bb209ce7,
        0x79859bb70b5ff620,
        0x8d897c41bebf1a26,
        0x51f4d3d1171dac1d,
        0xcfe28b3536ac3614,
        0xc8d24e1d20062957,
        0xfdbc22a928484c9a,
        0x267b5fcd1494a1e6,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x4a3eb52c042295e5,
        0xf9482837c9535355,
        0xac1548422eac82ad,
        0x88591bfd953aac41,
        0x94fae4eb0bf9d908,
        0x86dc73a2265792ad,
        0x5749bac81e8427ea,
        0x560cb00237ea1f28,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x60aaee6a475fb678,
        0x32907ed74a3d0562,
        0x07046c4578fc783b,
        0xf14d58374bb890a2,
        0xd64a34ac24fc0eae,
        0xc5e5f925ade056e0,
        0x8a7ded149a3250b8,
        0xf54f6fd17277f576,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x0e6ab7ee20a0b458,
        0x580656a627c529f6,
        0x1548f0dc87c37384,
        0x7b1252177810048a,
        0x39a0bf2afc5ebcd4,
        0xb9bd863d85c06a43,
        0x6f0fbb1b584c2b9b,
        0x353d093b4ab17aae,
    ])),
    Secp256k1Point(WeierstrassPoint::Affine([
        0x3ac0a40c71b1b3b4,
        0x05cc3bc9c1c0a639,
        0x0e1b4825512b6948,
        0x805f1105f5f9454a,
        0x3afb235f095d90d7,
        0x15bf50d427692c5a,
        0x7c7bd13dd7339210,
        0xa7e1d78d57938d59,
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
