//! `k * A + l * B` on secp256k1 and secp256r1, as a guest links it.
//!
//! An integration test links the library without `cfg(test)`, so the point types are the ones a
//! guest uses and their additions and doublings are the curve syscalls. The syscalls are models
//! written here on integers. They refuse what the precompiles cannot prove, and they count their
//! calls.
//!
//! On secp256k1 the entry that takes bytes splits its scalars for the curve's endomorphism, and
//! asks the host for the splits. So the request to the host, the read of its answer and the field
//! multiplications are modelled too, and the count of requests is how a test tells that path from
//! the loop that takes the scalars whole. The host of these tests does not hold the lattice basis
//! as constants: it runs the extended Euclidean algorithm on the order and `lambda`, which is
//! where the constants of `hook_secp256k1_glv` come from.

use num_bigint::{BigInt, BigUint, Sign};
use pico_patch_libs::{
    io::FD_SECP256K1_GLV, secp256k1::Secp256k1Point, secp256r1::Secp256r1Point, utils::AffinePoint,
};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
};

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

/// The scalar the endomorphism of secp256k1 multiplies by.
fn lambda() -> BigUint {
    hex("5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72")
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

fn limbs4(x: &BigUint) -> [u64; 4] {
    let mut bytes = x.to_bytes_le();
    assert!(bytes.len() <= 32);
    bytes.resize(32, 0);
    core::array::from_fn(|i| u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap()))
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

// The host.

/// The nearest integer to `a / b`, for a positive `b`.
fn rounded(a: &BigInt, b: &BigInt) -> BigInt {
    let (numerator, denominator): (BigInt, BigInt) = (2 * a + b, 2 * b);
    // The division truncates, which is the floor only for a numerator that is not negative.
    let quotient = &numerator / &denominator;
    if numerator.sign() == Sign::Minus && &quotient * &denominator != numerator {
        quotient - 1
    } else {
        quotient
    }
}

/// A basis of the lattice of the pairs `(a, b)` with `a + b * lambda = 0` modulo the order: the
/// one the extended Euclidean algorithm on the order and `lambda` gives.
fn basis() -> [(BigInt, BigInt); 2] {
    let n = BigInt::from(secp256k1().n);
    // Remainders of the algorithm, each beside its coefficient of `lambda`:
    // `r = s * n + t * lambda`, so `(r, -t)` is in the lattice.
    let mut rows = vec![
        (n.clone(), BigInt::ZERO),
        (BigInt::from(lambda()), BigInt::from(1)),
    ];
    // Down to the first remainder below the square root of `n`, and one more.
    loop {
        let [.., (r0, t0), (r1, t1)] = &rows[..] else {
            unreachable!()
        };
        let below = r1 * r1 < n;
        let quotient = r0 / r1;
        let next = (r0 - &quotient * r1, t0 - &quotient * t1);
        rows.push(next);
        if below {
            break;
        }
    }
    // The rows around the square root: `r_l` is the last remainder not below it.
    let [.., (r_l, t_l), (r_l1, t_l1), (r_l2, t_l2)] = &rows[..] else {
        unreachable!()
    };
    let norm = |a: &BigInt, b: &BigInt| a * a + b * b;
    let second = if norm(r_l, t_l) <= norm(r_l2, t_l2) {
        (r_l.clone(), -t_l)
    } else {
        (r_l2.clone(), -t_l2)
    };
    [(r_l1.clone(), -t_l1), second]
}

/// The split of `k` nearest to zero: `(k, 0)` against the basis, rounded.
fn nearest_split(k: &BigUint) -> (BigInt, BigInt) {
    let n = BigInt::from(secp256k1().n);
    let [(a1, b1), (a2, b2)] = basis();
    let determinant = &a1 * &b2 - &a2 * &b1;
    assert!(determinant == n || determinant == -&n);
    let sign = if determinant.sign() == Sign::Minus {
        -1
    } else {
        1
    };
    let k = BigInt::from(k.clone());
    let c1 = rounded(&(sign * &b2 * &k), &n);
    let c2 = rounded(&(-sign * &b1 * &k), &n);
    (&k - &c1 * &a1 - &c2 * &a2, -&c1 * &b1 - &c2 * &b2)
}

/// Whether both halves fit the 16 bytes an answer gives each.
fn fits((k1, k2): &(BigInt, BigInt)) -> bool {
    k1.bits() <= 128 && k2.bits() <= 128
}

/// The answer for a split: 33 bytes, the signs and then `|k1|` and `|k2|` in 16 bytes each.
fn answer(halves: &(BigInt, BigInt)) -> Vec<u8> {
    assert!(fits(halves), "a half longer than 128 bits");
    let (k1, k2) = halves;
    let mut answer =
        vec![u8::from(k1.sign() == Sign::Minus) | u8::from(k2.sign() == Sign::Minus) << 1];
    for half in [k1, k2] {
        let bytes = half.magnitude().to_bytes_be();
        answer.extend(std::iter::repeat_n(0, 16 - bytes.len()));
        answer.extend(bytes);
    }
    answer
}

/// A split of `k` that fits an answer and is not the nearest one, when there is one: the nearest
/// moved by a vector of the lattice.
fn another_split(k: &BigUint) -> Option<(BigInt, BigInt)> {
    let nearest = nearest_split(k);
    let [(a1, b1), (a2, b2)] = basis();
    let moves = [
        (1, 0),
        (-1, 0),
        (0, 1),
        (0, -1),
        (1, 1),
        (-1, -1),
        (1, -1),
        (-1, 1),
    ];
    moves
        .into_iter()
        .map(|(i, j)| {
            (
                &nearest.0 + i * &a1 + j * &a2,
                &nearest.1 + i * &b1 + j * &b2,
            )
        })
        .find(fits)
}

/// A host that answers with the split nearest to zero, as the hook does.
fn honest_host(request: &[u8]) -> Vec<u8> {
    answer(&nearest_split(&BigUint::from_bytes_be(request)))
}

/// A host that answers with a split of the scalar other than the nearest, where one fits.
fn host_of_another_split(request: &[u8]) -> Vec<u8> {
    let k = BigUint::from_bytes_be(request);
    answer(&another_split(&k).unwrap_or_else(|| nearest_split(&k)))
}

/// A host that answers every request with the split of the next scalar.
fn host_of_another_scalar(request: &[u8]) -> Vec<u8> {
    answer(&nearest_split(&(BigUint::from_bytes_be(request) + 1u8)))
}

// The syscalls. A check that fails in one of them aborts the test binary with its message.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Calls {
    /// Calls of the curve precompiles.
    curve: usize,
    field_multiplications: usize,
    /// Requests to the host.
    requests: usize,
}

/// What a host answers to a request.
type Host = fn(&[u8]) -> Vec<u8>;

thread_local! {
    static CALLS: Cell<Calls> = const { Cell::new(Calls { curve: 0, field_multiplications: 0, requests: 0 }) };
    static HOST: Cell<Host> = const { Cell::new(honest_host) };
    static INPUT: RefCell<VecDeque<Vec<u8>>> = const { RefCell::new(VecDeque::new()) };
    static UNCONSTRAINED: Cell<bool> = const { Cell::new(false) };
}

fn count(update: impl FnOnce(&mut Calls)) {
    let mut calls = CALLS.get();
    update(&mut calls);
    CALLS.set(calls);
}

/// The calls since the last time this was asked.
fn take_calls() -> Calls {
    CALLS.take()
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
    count(|calls| calls.curve += 1);
}

unsafe fn double_model(curve: &Curve, p: *mut [u64; 8]) {
    let a = unsafe { coordinates(&*p) };
    assert!(
        a.0 < curve.p && a.1 < curve.p,
        "a coordinate that is not below the modulus"
    );
    unsafe { *p = point_limbs(&curve.tangent(&a)) };
    count(|calls| calls.curve += 1);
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

/// `x = x * y` modulo the four limbs after `y`, where zero stands for 2^256.
#[no_mangle]
unsafe extern "C" fn syscall_uint256_mulmod(x: *mut [u64; 4], y: *const [u64; 4]) {
    let (a, b, modulus) = unsafe { (big(&*x), big(&*y), big(&*y.add(1))) };
    let modulus = if modulus == BigUint::ZERO {
        BigUint::from(1u8) << 256
    } else {
        modulus
    };
    unsafe { *x = limbs4(&(a * b % modulus)) };
    count(|calls| calls.field_multiplications += 1);
}

#[no_mangle]
extern "C" fn syscall_enter_unconstrained() -> bool {
    assert!(
        !UNCONSTRAINED.replace(true),
        "an unconstrained block inside another"
    );
    true
}

#[no_mangle]
extern "C" fn syscall_exit_unconstrained() {
    assert!(UNCONSTRAINED.replace(false));
}

/// A write to a hook's fd: the hook's answer is the next input.
#[no_mangle]
unsafe extern "C" fn syscall_write(fd: u32, write_buf: *const u8, nbytes: usize) {
    assert_eq!(fd, FD_SECP256K1_GLV, "a write to another fd");
    assert!(
        UNCONSTRAINED.get(),
        "a request outside an unconstrained block"
    );
    let request = unsafe { std::slice::from_raw_parts(write_buf, nbytes) };
    assert_eq!(request.len(), 32);
    assert!(
        BigUint::from_bytes_be(request) < secp256k1().n,
        "a request the hook refuses"
    );
    let answer = HOST.get()(request);
    INPUT.with_borrow_mut(|input| input.push_back(answer));
    count(|calls| calls.requests += 1);
}

#[no_mangle]
extern "C" fn syscall_hint_len() -> usize {
    assert!(
        !UNCONSTRAINED.get(),
        "an answer read inside an unconstrained block"
    );
    INPUT.with_borrow(|input| input.front().map_or(usize::MAX, Vec::len))
}

/// Memory a `Vec<u8>` of that capacity can take over.
#[no_mangle]
extern "C" fn sys_alloc_aligned(bytes: usize, align: usize) -> *mut u8 {
    assert_eq!(align, 8);
    let pointer = std::mem::ManuallyDrop::new(Vec::<u8>::with_capacity(bytes)).as_mut_ptr();
    assert_eq!(pointer as usize % align, 0);
    pointer
}

#[no_mangle]
unsafe extern "C" fn syscall_hint_read_new(ptr: *mut u8, len: usize) {
    let answer = INPUT.with_borrow_mut(|input| input.pop_front().unwrap());
    assert_eq!(answer.len(), len);
    unsafe { std::ptr::copy_nonoverlapping(answer.as_ptr(), ptr, len) };
}

// The tests.

/// Four scalars whose halves in the split of secp256k1 are both non-zero, one for each pair of
/// signs: both positive, the first negative, the second negative, both negative.
fn split_scalars() -> [BigUint; 4] {
    [
        hex("a1865506aadbf8319b25f81fcec1496e2769e927e4bf156405372ef440e5c51e"),
        hex("017f9ee6725ed09d3a0562d56abd685a48f165d57b00c7f4781ef86f5c8cc1ab"),
        hex("38f12d92a28f17d83ce44e27424458b6b6043106a85f68b6daa8b2a668d605d4"),
        hex("fc45228f4bd571b0b41b5669a0729b23994395a774f0147f76f87a640701ad82"),
    ]
}

/// Scalars at the edges, some with zero digits, some at the edges of the split of secp256k1, the
/// four of [`split_scalars`], and two that are not below the order.
fn scalars(n: &BigUint) -> Vec<BigUint> {
    let [both, first, second, neither] = split_scalars();
    vec![
        BigUint::ZERO,
        BigUint::from(1u8),
        BigUint::from(16u8),
        BigUint::from(0xf0u8),
        n - 1u8,
        (n - 1u8) / 2u8,
        lambda(),
        n - lambda(),
        BigUint::from(1u8) << 128,
        BigUint::from(1u8) << 255,
        hex("0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"),
        both,
        first,
        second,
        neither,
        n.clone(),
        (BigUint::from(1u8) << 256) - 1u8,
    ]
}

/// The generator beside another point, either way round, and beside itself and its opposite,
/// which has its x and is not it; that opposite beside another point; the same point twice;
/// opposite points; a point beside its double, and beside its multiple by `lambda`, which on
/// secp256k1 is its image under the endomorphism; and the identity on either side and on both.
fn pairs(curve: &Curve, g: &Point) -> Vec<(Point, Point)> {
    let a = curve.mul(&hex("123456789abcdef1fedcba9876543210"), g);
    let two_a = curve.mul(&BigUint::from(2u8), &a);
    let image = curve.mul(&(lambda() % &curve.n), &a);
    vec![
        (g.clone(), a.clone()),
        (a.clone(), g.clone()),
        (g.clone(), g.clone()),
        (g.clone(), curve.opposite(g)),
        (curve.opposite(g), a.clone()),
        (a.clone(), a.clone()),
        (a.clone(), curve.opposite(&a)),
        (a.clone(), two_a),
        (a.clone(), image),
        (None, a.clone()),
        (a, None),
        (None, None),
    ]
}

/// What the entry that takes bytes may call, beside the entry that takes bits on the same
/// input: the two scalars, the number of sides the generator is on, and the calls of each.
type Expectation = fn(&Curve, &BigUint, &BigUint, usize, Calls, Calls);

/// The loop that takes the scalars whole, which asks the host nothing and builds no table for
/// the generator, whose multiples are constants: a doubling and thirteen additions fewer for
/// each side it is on.
fn whole(_: &Curve, _: &BigUint, _: &BigUint, generators: usize, calls: Calls, bit_calls: Calls) {
    assert_eq!((calls.requests, calls.field_multiplications), (0, 0));
    assert_eq!(bit_calls.curve - calls.curve, 14 * generators);
}

/// On secp256k1, two scalars below the order are split: the host is asked twice, and the loop
/// stays within the 279 curve operations of two split scalars, less the generator's tables. That
/// is not always fewer than the loop that takes them whole makes: a scalar such as 2^128 has one
/// digit that is not zero and two halves that have many. Other scalars are taken whole.
fn split_below_the_order(
    curve: &Curve,
    k: &BigUint,
    l: &BigUint,
    generators: usize,
    calls: Calls,
    bit_calls: Calls,
) {
    if *k < curve.n && *l < curve.n {
        assert_eq!(calls.requests, 2);
        assert!(
            calls.curve <= 279 - 14 * generators,
            "{} curve operations",
            calls.curve
        );
        // The check of each split; and, for a side that is not the generator, three for the
        // check of the point and fifteen for the images of its table.
        assert!(calls.field_multiplications <= 2 + 18 * (2 - generators));
    } else {
        whole(curve, k, l, generators, calls, bit_calls);
    }
}

/// Both entries, the one that takes the scalars as bytes and the one that takes their bits,
/// against the group in integers. The entry that takes bits asks the host nothing and stays
/// within the 407 curve operations of two 256-bit scalars.
fn the_entries_agree_with_the_group<P: AffinePoint<8>>(curve: &Curve, expectation: Expectation) {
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

            let sum = P::multi_scalar_multiplication(
                &bits_le(k),
                to_guest(&a),
                &bits_le(l),
                to_guest(&b),
            );
            let bit_calls = take_calls();
            assert_eq!(from_guest(&sum), expected);
            assert_eq!(
                (bit_calls.requests, bit_calls.field_multiplications),
                (0, 0)
            );
            assert!(bit_calls.curve <= 407);

            let generators = [&a, &b].iter().filter(|point| ***point == g).count();
            expectation(curve, k, l, generators, calls, bit_calls);
        }
    }
}

#[test]
fn secp256k1_linear_combinations() {
    the_entries_agree_with_the_group::<Secp256k1Point>(&secp256k1(), split_below_the_order);
}

#[test]
fn secp256r1_linear_combinations() {
    the_entries_agree_with_the_group::<Secp256r1Point>(&secp256r1(), whole);
}

/// What the generator saves the loop on split scalars, beside another point of the curve with
/// the same scalars: the fourteen curve operations of a table, the fifteen field multiplications
/// of its image, and the three of the check that it is on the curve.
#[test]
fn the_generator_brings_its_tables_to_the_split() {
    let curve = secp256k1();
    #[allow(deprecated)]
    let g = Some(coordinates(&Secp256k1Point::GENERATOR));
    let two_g = curve.mul(&BigUint::from(2u8), &g);
    let a = curve.mul(&hex("123456789abcdef1fedcba9876543210"), &g);
    let [both, first, second, neither] = split_scalars();
    for (k, l) in [(&both, &second), (&neither, &first)] {
        let calls = |first: &Point, second: &Point| {
            take_calls();
            let sum = Secp256k1Point::linear_combination(
                &be32(k),
                to_guest(first),
                &be32(l),
                to_guest(second),
            );
            assert_eq!(
                from_guest(&sum),
                curve.add(&curve.mul(k, first), &curve.mul(l, second))
            );
            take_calls()
        };
        for (with, without) in [
            (calls(&g, &a), calls(&two_g, &a)),
            (calls(&a, &g), calls(&a, &two_g)),
        ] {
            assert_eq!(with.requests, 2);
            assert_eq!(without.curve - with.curve, 14);
            assert_eq!(
                without.field_multiplications - with.field_multiplications,
                18
            );
            assert_eq!(with.field_multiplications, 2 + 18);
        }
    }
}

/// Limbs that hold no point of secp256k1 take the scalars whole, whichever side they are on:
/// the host is not asked, and the curve precompiles are called as the entry that takes bits
/// calls them.
#[test]
fn limbs_off_the_curve_take_the_scalars_whole() {
    let curve = secp256k1();
    #[allow(deprecated)]
    let g = coordinates(&Secp256k1Point::GENERATOR);
    // A point of the curve that is not the generator, whose table is a constant.
    let on: Secp256k1Point = to_guest(&curve.mul(&BigUint::from(2u8), &Some(g.clone())));
    let moved = Secp256k1Point::new(point_limbs(&(&g.0 + 1u8, g.1.clone())));
    let exchanged = Secp256k1Point::new(point_limbs(&(g.1.clone(), g.0.clone())));
    let [k, _, _, l] = &split_scalars();
    for (a, b) in [(moved, on), (on, moved), (exchanged, moved)] {
        take_calls();
        let sum = Secp256k1Point::linear_combination(&be32(k), a, &be32(l), b);
        let calls = take_calls();
        let whole = Secp256k1Point::multi_scalar_multiplication(&bits_le(k), a, &bits_le(l), b);
        let whole_calls = take_calls();
        assert_eq!(from_guest(&sum), from_guest(&whole));
        assert_eq!(calls.requests, 0);
        assert_eq!(calls.curve, whole_calls.curve);
        assert!(calls.curve > 279, "{} curve operations", calls.curve);
    }
}

/// Limbs one bit away from the generator's, in each of the eight limbs in turn, are not the
/// generator: the entry that takes bytes builds their table as the entry that takes bits does,
/// so the two make the same curve calls and give the same point. The scalars are ones secp256k1
/// would split, and such limbs are off the curve: the host is asked nothing.
fn one_bit_from_the_generator_is_not_the_generator<P: AffinePoint<8>>(curve: &Curve) {
    #[allow(deprecated)]
    let generator = P::GENERATOR;
    let g = Some(coordinates(&generator));
    let other: P = to_guest(&curve.mul(&hex("123456789abcdef1fedcba9876543210"), &g));
    let [k, _, l, _] = &split_scalars();

    for limb in 0..8 {
        let mut limbs = generator;
        limbs[limb] ^= 1;
        for near_first in [true, false] {
            let near = P::new(limbs);
            let (a, b) = if near_first {
                (near, other.clone())
            } else {
                (other.clone(), near)
            };

            take_calls();
            let by_bytes = P::linear_combination(&be32(k), a.clone(), &be32(l), b.clone());
            let calls = take_calls();
            let by_bits = P::multi_scalar_multiplication(&bits_le(k), a, &bits_le(l), b);
            let bit_calls = take_calls();

            assert_eq!(calls.requests, 0, "limb {limb}");
            assert_eq!(from_guest(&by_bytes), from_guest(&by_bits), "limb {limb}");
            assert_eq!(calls.curve, bit_calls.curve, "limb {limb}");
        }
    }
}

#[test]
fn every_limb_of_the_generator_counts() {
    one_bit_from_the_generator_is_not_the_generator::<Secp256k1Point>(&secp256k1());
    one_bit_from_the_generator_is_not_the_generator::<Secp256r1Point>(&secp256r1());
}

/// The split is the host's to choose. With a split other than the nearest, which most scalars
/// have within the width of an answer, the entries still agree with the group, on the same pairs
/// of points and scalars and within the same counts.
#[test]
fn another_split_of_a_scalar_gives_the_same_product() {
    let n = secp256k1().n;
    let with_another = scalars(&n)
        .iter()
        .filter(|k| **k < n && another_split(k).is_some())
        .count();
    assert!(
        with_another >= 12,
        "{with_another} scalars have another split"
    );
    for k in split_scalars() {
        let (k1, k2) = another_split(&k).unwrap();
        assert_ne!((&k1, &k2), (&nearest_split(&k).0, &nearest_split(&k).1));
        let sum = k1 + k2 * BigInt::from(lambda()) - BigInt::from(k);
        assert_eq!(sum % BigInt::from(n.clone()), BigInt::ZERO);
    }

    HOST.set(host_of_another_split);
    the_entries_agree_with_the_group::<Secp256k1Point>(&secp256k1(), split_below_the_order);
}

#[test]
#[should_panic(expected = "the host's split of the scalar fails its check")]
fn a_host_that_answers_with_another_scalars_split_panics() {
    HOST.set(host_of_another_scalar);
    #[allow(deprecated)]
    let g = Secp256k1Point::GENERATOR_T;
    let [k, l, ..] = &split_scalars();
    Secp256k1Point::linear_combination(&be32(k), g, &be32(l), g);
}

/// Two terms that are not the identity and cancel: `k * A + k * (-A)` and `k * A + (n - k) * A`,
/// the shape of a signature that verifies against nothing. Both entries give the identity.
fn two_terms_that_cancel<P: AffinePoint<8>>(curve: &Curve) {
    #[allow(deprecated)]
    let g = Some(coordinates(&P::GENERATOR));
    let other = curve.mul(&hex("123456789abcdef1fedcba9876543210"), &g);
    let mut scalars = split_scalars().to_vec();
    scalars.extend([BigUint::from(1u8), BigUint::from(0xf0u8), &curve.n - 1u8]);

    for a in [&g, &other] {
        for k in &scalars {
            let opposite_scalar = &curve.n - k;
            for (l, b) in [(k, curve.opposite(a)), (&opposite_scalar, a.clone())] {
                let by_bytes = P::linear_combination(&be32(k), to_guest(a), &be32(l), to_guest(&b));
                assert_eq!(from_guest(&by_bytes), None);
                let by_bits = P::multi_scalar_multiplication(
                    &bits_le(k),
                    to_guest(a),
                    &bits_le(l),
                    to_guest(&b),
                );
                assert_eq!(from_guest(&by_bits), None);
            }
        }
    }
}

#[test]
fn terms_that_cancel_give_the_identity() {
    two_terms_that_cancel::<Secp256k1Point>(&secp256k1());
    two_terms_that_cancel::<Secp256r1Point>(&secp256r1());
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
