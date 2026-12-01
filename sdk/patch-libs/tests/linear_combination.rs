//! `k * A + l * B` on secp256k1 and secp256r1, as a guest links it.
//!
//! An integration test links the library without `cfg(test)`, so the point types are the ones a
//! guest uses and their additions and doublings are the curve syscalls. The syscalls are models
//! written here on integers. They refuse what the precompiles cannot prove, and they count their
//! calls.

use num_bigint::BigUint;
use pico_patch_libs::{secp256k1::Secp256k1Point, secp256r1::Secp256r1Point, utils::AffinePoint};
use std::cell::Cell;

fn hex(digits: &str) -> BigUint {
    BigUint::parse_bytes(digits.as_bytes(), 16).unwrap()
}

/// `y^2 = x^3 + a * x + b` over the field of `p` elements, with a group of prime order `n`.
struct Curve {
    p: BigUint,
    a: BigUint,
    n: BigUint,
}

fn secp256k1() -> Curve {
    Curve {
        p: hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),
        a: BigUint::ZERO,
        n: hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),
    }
}

fn secp256r1() -> Curve {
    let p = hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    Curve {
        a: &p - 3u8,
        p,
        n: hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
    }
}

// The group in integers.

type Coordinates = (BigUint, BigUint);
type Point = Option<Coordinates>;

impl Curve {
    fn inverse(&self, x: &BigUint) -> BigUint {
        assert_ne!(*x, BigUint::ZERO, "the inverse of zero");
        x.modpow(&(&self.p - 2u8), &self.p)
    }

    /// The third point of the line with that slope through `a` and a point of abscissa `bx`,
    /// reflected.
    fn third(&self, slope: &BigUint, a: &Coordinates, bx: &BigUint) -> Coordinates {
        let p = &self.p;
        let x = (slope * slope + p + p - &a.0 - bx) % p;
        let y = (slope * (p + &a.0 - &x) + p - &a.1) % p;
        (x, y)
    }

    fn chord(&self, a: &Coordinates, b: &Coordinates) -> Coordinates {
        let p = &self.p;
        let slope = (p + &b.1 - &a.1) * self.inverse(&((p + &b.0 - &a.0) % p)) % p;
        self.third(&slope, a, &b.0)
    }

    fn tangent(&self, a: &Coordinates) -> Coordinates {
        let p = &self.p;
        let slope = (3u8 * &a.0 * &a.0 + &self.a) * self.inverse(&(2u8 * &a.1 % p)) % p;
        self.third(&slope, a, &a.0)
    }

    fn add(&self, a: &Point, b: &Point) -> Point {
        match (a, b) {
            (None, other) | (other, None) => other.clone(),
            (Some(a), Some(b)) if a.0 != b.0 => Some(self.chord(a, b)),
            (Some(a), Some(b)) if a.1 == b.1 => Some(self.tangent(a)),
            _ => None,
        }
    }

    fn mul(&self, k: &BigUint, a: &Point) -> Point {
        let mut sum = None;
        for i in (0..k.bits()).rev() {
            sum = self.add(&sum, &sum);
            if k.bit(i) {
                sum = self.add(&sum, a);
            }
        }
        sum
    }

    fn opposite(&self, a: &Point) -> Point {
        a.as_ref().map(|(x, y)| (x.clone(), &self.p - y))
    }
}

// Between the integers and the guest's types.

fn big(limbs: &[u64]) -> BigUint {
    BigUint::from_bytes_le(
        &limbs
            .iter()
            .flat_map(|limb| limb.to_le_bytes())
            .collect::<Vec<_>>(),
    )
}

fn coordinates(limbs: &[u64; 8]) -> Coordinates {
    (big(&limbs[..4]), big(&limbs[4..]))
}

fn point_limbs((x, y): &Coordinates) -> [u64; 8] {
    let mut bytes = x.to_bytes_le();
    assert!(bytes.len() <= 32);
    bytes.resize(32, 0);
    bytes.extend(y.to_bytes_le());
    assert!(bytes.len() <= 64);
    bytes.resize(64, 0);
    core::array::from_fn(|i| u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap()))
}

fn to_guest<P: AffinePoint<8>>(a: &Point) -> P {
    match a {
        None => P::identity(),
        Some(a) => P::new(point_limbs(a)),
    }
}

fn from_guest<P: AffinePoint<8>>(a: &P) -> Point {
    (!a.is_identity()).then(|| coordinates(a.limbs_ref()))
}

fn be32(k: &BigUint) -> [u8; 32] {
    let mut bytes = k.to_bytes_le();
    assert!(bytes.len() <= 32);
    bytes.resize(32, 0);
    bytes.reverse();
    bytes.try_into().unwrap()
}

fn bits_le(k: &BigUint) -> Vec<bool> {
    (0..256).map(|i| k.bit(i)).collect()
}

// The syscalls. A check that fails in one of them aborts the test binary with its message.

thread_local! {
    /// The calls of the curve precompiles.
    static CURVE_CALLS: Cell<usize> = const { Cell::new(0) };
}

fn take_calls() -> usize {
    CURVE_CALLS.take()
}

/// The chip proves a chord through two points below the modulus: it has no answer for two points
/// with the same x.
unsafe fn add_model(curve: &Curve, p: *mut [u64; 8], q: *const [u64; 8]) {
    let (a, b) = unsafe { (coordinates(&*p), coordinates(&*q)) };
    for coordinate in [&a.0, &a.1, &b.0, &b.1] {
        assert!(
            *coordinate < curve.p,
            "a coordinate that is not below the modulus"
        );
    }
    assert_ne!(a.0, b.0, "an addition of two points with the same x");
    unsafe { *p = point_limbs(&curve.chord(&a, &b)) };
    CURVE_CALLS.set(CURVE_CALLS.get() + 1);
}

unsafe fn double_model(curve: &Curve, p: *mut [u64; 8]) {
    let a = unsafe { coordinates(&*p) };
    assert!(
        a.0 < curve.p && a.1 < curve.p,
        "a coordinate that is not below the modulus"
    );
    unsafe { *p = point_limbs(&curve.tangent(&a)) };
    CURVE_CALLS.set(CURVE_CALLS.get() + 1);
}

#[no_mangle]
unsafe extern "C" fn syscall_secp256k1_add(p: *mut [u64; 8], q: *const [u64; 8]) {
    unsafe { add_model(&secp256k1(), p, q) }
}

#[no_mangle]
unsafe extern "C" fn syscall_secp256k1_double(p: *mut [u64; 8]) {
    unsafe { double_model(&secp256k1(), p) }
}

#[no_mangle]
unsafe extern "C" fn syscall_secp256r1_add(p: *mut [u64; 8], q: *const [u64; 8]) {
    unsafe { add_model(&secp256r1(), p, q) }
}

#[no_mangle]
unsafe extern "C" fn syscall_secp256r1_double(p: *mut [u64; 8]) {
    unsafe { double_model(&secp256r1(), p) }
}

// The tests.

/// Scalars at the edges, some with zero digits, and two that are not below the order.
fn scalars(n: &BigUint) -> Vec<BigUint> {
    vec![
        BigUint::ZERO,
        BigUint::from(1u8),
        BigUint::from(16u8),
        BigUint::from(0xf0u8),
        n - 1u8,
        (n - 1u8) / 2u8,
        BigUint::from(1u8) << 255,
        hex("0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"),
        hex("a1865506aadbf8319b25f81fcec1496e2769e927e4bf156405372ef440e5c51e"),
        hex("38f12d92a28f17d83ce44e27424458b6b6043106a85f68b6daa8b2a668d605d4"),
        n.clone(),
        (BigUint::from(1u8) << 256) - 1u8,
    ]
}

/// The generator beside another point, either way round, and beside itself and its opposite,
/// which has its x and is not it; the same point twice; opposite points; a point beside its
/// double; and the identity on either side and on both.
fn pairs(curve: &Curve, g: &Point) -> Vec<(Point, Point)> {
    let a = curve.mul(&hex("123456789abcdef1fedcba9876543210"), g);
    let two_a = curve.mul(&BigUint::from(2u8), &a);
    vec![
        (g.clone(), a.clone()),
        (a.clone(), g.clone()),
        (g.clone(), g.clone()),
        (g.clone(), curve.opposite(g)),
        (curve.opposite(g), a.clone()),
        (a.clone(), a.clone()),
        (a.clone(), curve.opposite(&a)),
        (a.clone(), two_a),
        (None, a.clone()),
        (a, None),
        (None, None),
    ]
}

/// Both entries, the one that takes the scalars as bytes and the one that takes their bits,
/// against the group in integers, within the 407 curve operations of two 256-bit scalars.
fn the_entries_agree_with_the_group<P: AffinePoint<8>>(curve: &Curve) {
    #[allow(deprecated)]
    let g = Some(coordinates(&P::GENERATOR));
    assert_eq!(curve.mul(&curve.n, &g), None);

    let scalars = scalars(&curve.n);
    for (a, b) in pairs(curve, &g) {
        for (i, k) in scalars.iter().enumerate() {
            let l = &scalars[(i + 1) % scalars.len()];
            let expected = curve.add(&curve.mul(k, &a), &curve.mul(l, &b));

            take_calls();
            let sum = P::linear_combination(&be32(k), to_guest(&a), &be32(l), to_guest(&b));
            let calls = take_calls();
            assert_eq!(from_guest(&sum), expected);
            assert!(calls <= 407, "{calls} curve operations");

            let sum = P::multi_scalar_multiplication(
                &bits_le(k),
                to_guest(&a),
                &bits_le(l),
                to_guest(&b),
            );
            let bit_calls = take_calls();
            assert_eq!(from_guest(&sum), expected);
            assert!(calls <= bit_calls && bit_calls <= 407);
            // The entry that takes bytes builds no table for the generator, whose multiples are
            // constants: a doubling and thirteen additions fewer for each side it is on.
            let generators = [&a, &b].iter().filter(|point| ***point == g).count();
            assert_eq!(bit_calls - calls, 14 * generators);
        }
    }
}

#[test]
fn secp256k1_linear_combinations() {
    the_entries_agree_with_the_group::<Secp256k1Point>(&secp256k1());
}

#[test]
fn secp256r1_linear_combinations() {
    the_entries_agree_with_the_group::<Secp256r1Point>(&secp256r1());
}

/// The reference against values known apart from it: the double of each generator.
#[test]
fn the_reference_is_the_group() {
    #[allow(deprecated)]
    let (k1, r1) = (
        Some(coordinates(&Secp256k1Point::GENERATOR)),
        Some(coordinates(&Secp256r1Point::GENERATOR)),
    );
    let two = BigUint::from(2u8);
    assert_eq!(
        secp256k1().mul(&two, &k1).unwrap().0,
        hex("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
    );
    assert_eq!(
        secp256r1().mul(&two, &r1).unwrap().0,
        hex("7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978")
    );
}
