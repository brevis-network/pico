pub trait AffinePoint<const N: usize>: Clone + Sized + 'static {
    /// The generator.
    #[deprecated = "This const will have the `Self` type in the next major version."]
    const GENERATOR: [u64; N];

    const GENERATOR_T: Self;

    /// Creates a new [`AffinePoint`] from the given limbs.
    fn new(limbs: [u64; N]) -> Self;

    /// Creates a new [`AffinePoint`] that corresponds to the identity point.
    fn identity() -> Self;

    /// Returns a reference to the limbs.
    fn limbs_ref(&self) -> &[u64; N];

    /// Returns a mutable reference to the limbs. If the point is the infinity point, this will
    /// panic.
    fn limbs_mut(&mut self) -> &mut [u64; N];

    fn is_identity(&self) -> bool;

    /// Creates a new [`AffinePoint`] from the given x and y coordinates.
    ///
    /// The bytes are the concatenated little endian representations of the coordinates.
    fn from(x: &[u8], y: &[u8]) -> Self {
        debug_assert!(x.len() == N * 4);
        debug_assert!(y.len() == N * 4);

        let mut limbs = [0u64; N];
        let x = bytes_to_words_le(x);
        let y = bytes_to_words_le(y);

        debug_assert!(x.len() == N / 2);
        debug_assert!(y.len() == N / 2);

        limbs[..(N / 2)].copy_from_slice(&x);
        limbs[(N / 2)..].copy_from_slice(&y);
        Self::new(limbs)
    }

    /// Creates a new [`AffinePoint`] from the given bytes in little endian.
    fn from_le_bytes(bytes: &[u8]) -> Self {
        let limbs = bytes_to_words_le(bytes);
        debug_assert!(limbs.len() == N);
        Self::new(limbs.try_into().unwrap())
    }

    /// Creates a new [`AffinePoint`] from the given bytes in big endian.
    fn to_le_bytes(&self) -> Vec<u8> {
        let le_bytes = words_to_bytes_le(self.limbs_ref());
        debug_assert!(le_bytes.len() == N * 8);
        le_bytes
    }

    /// Adds the given [`AffinePoint`] to `self`.
    fn add_assign(&mut self, other: &Self);

    /// Adds the given [`AffinePoint`] to `self`, whatever the two points are. A type whose
    /// [`Self::add_assign`] does not take every pair, as on a Weierstrass curve, where equal
    /// points, opposite points and the point at infinity are cases apart, has to override this:
    /// [`Self::multi_scalar_multiplication`] adds a point to itself for every table it builds.
    fn complete_add_assign(&mut self, other: &Self) {
        self.add_assign(other);
    }

    /// Doubles `self`.
    fn double(&mut self);

    /// Multiplies `self` by the given scalar.
    fn mul_assign(&mut self, scalar: &[u64]) {
        debug_assert_eq!(scalar.len(), N / 2);

        let mut res: Self = Self::identity();
        let mut temp = self.clone();

        for &words in scalar.iter() {
            for i in 0..u64::BITS {
                if (words >> i) & 1 == 1 {
                    res.complete_add_assign(&temp);
                }
                temp.double();
            }
        }

        *self = res;
    }

    /// Computes `k * a + l * b`, where `a_bits_le` and `b_bits_le` are the bits of the scalars
    /// `k` and `l`, least significant first.
    ///
    /// Both products go into one accumulator, so a doubling serves both scalars, and the bits are
    /// taken four at a time, each window adding one of the first fifteen multiples of its point.
    /// For 256-bit scalars that is at most 407 curve operations.
    fn multi_scalar_multiplication(
        a_bits_le: &[bool],
        a: Self,
        b_bits_le: &[bool],
        b: Self,
    ) -> Self {
        double_scalar_multiplication(a_bits_le, a, b_bits_le, b)
    }

    /// The multiples of [`Self::GENERATOR_T`] that the windowed loop adds, `table[i]` being
    /// `i * G`, for a curve that has them as constants: ECDSA multiplies the generator every time.
    fn generator_multiples() -> Option<&'static Multiples<Self>> {
        None
    }

    /// Computes `k * a + l * b` for scalars given as big-endian bytes, at most 32 each. This is
    /// the entry of the ECDSA arithmetic. Panics: If a scalar has more than 32 bytes.
    ///
    /// It runs the loop of [`Self::multi_scalar_multiplication`] on the scalars' 64 digits, with
    /// [`Self::generator_multiples`] in place of a built table for a point that is the generator,
    /// unless the curve has a cheaper way, as secp256k1 does.
    fn linear_combination(k_be: &[u8], a: Self, l_be: &[u8], b: Self) -> Self {
        double_scalar_multiplication_be(k_be, &a, l_be, &b)
    }
}

/// The digits in base 16 of a scalar of at most 32 big-endian bytes, least significant first:
/// the two halves of each byte. Panics: If the bytes have len > 32.
#[inline]
fn be_bytes_to_le_digits(be_bytes: &[u8]) -> [u8; 64] {
    assert!(be_bytes.len() <= 32);
    let mut digits = [0; 64];
    for (pair, byte) in digits
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(be_bytes.iter().rev())
    {
        *pair = [byte & 15, byte >> 4];
    }
    digits
}

/// The bits of a scalar that one window takes: a digit in base 16.
pub(crate) const WINDOW: usize = 4;

/// The multiples of a point that a window adds: `table[i]` is `i * point`.
pub type Multiples<P> = [P; 1 << WINDOW];

/// `table[i]` is `i * point`, for the digits of a window.
pub(crate) fn multiples<const N: usize, P: AffinePoint<N>>(point: &P) -> Multiples<P> {
    let mut table: Multiples<P> = core::array::from_fn(|_| P::identity());
    table[1] = point.clone();
    for i in 2..table.len() {
        let mut multiple = table[i - 1].clone();
        multiple.complete_add_assign(point);
        table[i] = multiple;
    }
    table
}

/// The sum of `k * point` over the terms, each given as the digits of its scalar `k` in base 16,
/// least significant first, and the multiples of its point. The scalars have the same number of
/// digits, and a digit of 16 or more panics.
///
/// All the products go into one accumulator, so a doubling serves every scalar, and each digit
/// adds one of the first fifteen multiples of its point.
pub(crate) fn windowed_sum<const N: usize, P: AffinePoint<N>>(
    terms: &[(&[u8], &Multiples<P>)],
) -> P {
    let Some(((first_digits, _), rest)) = terms.split_first() else {
        return P::identity();
    };
    let len = first_digits.len();
    for (digits, _) in rest {
        assert_eq!(digits.len(), len);
    }

    let mut res = P::identity();
    for window in (0..len).rev() {
        // A point's `double` need not accept the identity, whose double is itself.
        if !res.is_identity() {
            for _ in 0..WINDOW {
                res.double();
            }
        }
        for (digits, table) in terms {
            let digit = usize::from(digits[window]);
            if digit != 0 {
                res.complete_add_assign(&table[digit]);
            }
        }
    }
    res
}

/// `k * a + l * b` for any point type, from the bits of `k` and `l`, least significant first, four
/// bits to a window: the body of [`AffinePoint::multi_scalar_multiplication`].
fn double_scalar_multiplication<const N: usize, P: AffinePoint<N>>(
    a_bits_le: &[bool],
    a: P,
    b_bits_le: &[bool],
    b: P,
) -> P {
    // The length of the bit vectors must be the same.
    assert_eq!(a_bits_le.len(), b_bits_le.len());
    // Four bits to a digit. Only the top digit can have fewer.
    let digits = |bits_le: &[bool]| -> Vec<u8> {
        bits_le
            .chunks(WINDOW)
            .map(|window_le| {
                window_le
                    .iter()
                    .rev()
                    .fold(0, |value, bit| (value << 1) | u8::from(*bit))
            })
            .collect()
    };

    windowed_sum(&[
        (&digits(a_bits_le), &multiples(&a)),
        (&digits(b_bits_le), &multiples(&b)),
    ])
}

/// `k * a + l * b` for any point type, from `k` and `l` as big-endian bytes, at most 32 each:
/// what [`AffinePoint::linear_combination`] does unless the curve has a cheaper way. It makes the
/// curve operations of [`double_scalar_multiplication`] on the scalars' 256 bits, less the
/// fourteen of a table for each point that is the generator of a curve with
/// [`AffinePoint::generator_multiples`]. Panics: If a scalar has more than 32 bytes.
pub(crate) fn double_scalar_multiplication_be<const N: usize, P: AffinePoint<N>>(
    k_be: &[u8],
    a: &P,
    l_be: &[u8],
    b: &P,
) -> P {
    let (built_a, built_b);
    let table_a = match generator_multiples_for(a) {
        Some(table) => table,
        None => {
            built_a = multiples(a);
            &built_a
        }
    };
    let table_b = match generator_multiples_for(b) {
        Some(table) => table,
        None => {
            built_b = multiples(b);
            &built_b
        }
    };
    windowed_sum(&[
        (&be_bytes_to_le_digits(k_be), table_a),
        (&be_bytes_to_le_digits(l_be), table_b),
    ])
}

/// Whether `point` is the curve's generator.
pub(crate) fn is_generator<const N: usize, P: AffinePoint<N>>(point: &P) -> bool {
    #[allow(deprecated)]
    let generator = &P::GENERATOR;
    !point.is_identity() && point.limbs_ref() == generator
}

/// The constant table of the generator's multiples, when `point` is the generator and the curve
/// has one.
fn generator_multiples_for<const N: usize, P: AffinePoint<N>>(
    point: &P,
) -> Option<&'static Multiples<P>> {
    if is_generator(point) {
        P::generator_multiples()
    } else {
        None
    }
}

/// Errors that can occur during scalar multiplication of an [`AffinePoint`].
#[derive(Debug)]
pub enum MulAssignError {
    ScalarIsZero,
}

/// Converts a slice of words to a byte array in little endian.
pub fn words_to_bytes_le(words: &[u64]) -> Vec<u8> {
    words
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect::<Vec<_>>()
}

/// Converts a byte array in little endian to a slice of words.
pub fn bytes_to_words_le(bytes: &[u8]) -> Vec<u64> {
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .collect::<Vec<_>>()
}

#[derive(Copy, Clone, Debug)]
/// A representation of a point on a Weierstrass curve.
pub enum WeierstrassPoint<const N: usize> {
    Infinity,
    Affine([u64; N]),
}

/// A trait for affine points on Weierstrass curves.
pub trait WeierstrassAffinePoint<const N: usize>: AffinePoint<N> {
    /// The infinity point representation of the Weierstrass curve. Typically an enum variant.
    fn infinity() -> Self;

    /// Returns true if the point is the infinity point.
    fn is_infinity(&self) -> bool;

    /// Performs the complete addition of two [`AffinePoint`]'s on a Weierstrass curve.
    /// For an addition of two points P1 and P2, the cases are:
    ///     1. P1 is infinity
    ///     2. P2 is infinity
    ///     3. P1 equals P2
    ///     4. P1 is the negation of P2
    ///     5. Default addition.
    ///
    /// Implements the complete addition cases according to the
    /// [Zcash complete addition spec](https://zcash.github.io/halo2/design/gadgets/ecc/addition.html#complete-addition).
    fn weierstrass_add_assign(&mut self, other: &Self) {
        // Case 1: p1 is infinity.
        if self.is_infinity() {
            *self = other.clone();
            return;
        }

        // Case 2: p2 is infinity.
        if other.is_infinity() {
            return;
        }

        // Once it's known the points are not infinity, their limbs can be safely used.
        let p1 = self.limbs_mut();
        let p2 = other.limbs_ref();

        // Two points of the curve with the same x are equal or opposite, and nearly every
        // addition is of points whose x differ in the first limb: so x is compared first, a limb
        // at a time.
        let half = N / 2;
        if (0..half).all(|i| p1[i] == p2[i]) {
            if (half..N).all(|i| p1[i] == p2[i]) {
                // Case 3: p1 equals p2.
                self.double();
            } else {
                // Case 4: p1 is the negation of p2. If p1 and p2 are valid elliptic curve points
                // with p1.x == p2.x, then either p1.y == p2.y or p1.y + p2.y == p, and the first
                // is ruled out.
                *self = Self::infinity();
            }
            return;
        }

        // Case 5: Default addition.
        self.add_assign(other);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use num_bigint::BigUint;
    use std::{cell::Cell, sync::LazyLock};

    thread_local! {
        /// The calls to `add_assign` and `double` that reached the group operation.
        pub(crate) static CURVE_OPERATIONS: Cell<usize> = const { Cell::new(0) };
    }

    fn count_operation() {
        CURVE_OPERATIONS.set(CURVE_OPERATIONS.get() + 1);
    }

    pub(crate) fn eq<const N: usize>(a: &WeierstrassPoint<N>, b: &WeierstrassPoint<N>) -> bool {
        match (a, b) {
            (WeierstrassPoint::Infinity, WeierstrassPoint::Infinity) => true,
            (WeierstrassPoint::Affine(a), WeierstrassPoint::Affine(b)) => a == b,
            _ => false,
        }
    }

    /// The traits of a test point: a wrapper of [`WeierstrassPoint`] whose `add_assign` and
    /// `double` refuse what the curve precompiles cannot prove, the identity as an operand and
    /// an addition of points with the same `x`.
    macro_rules! test_point {
        ($point:ident, $generator:expr, $generator_multiples:expr, $add:expr, $double:expr) => {
            #[derive(Copy, Clone, Debug)]
            pub(crate) struct $point(pub(crate) WeierstrassPoint<2>);

            impl PartialEq for $point {
                fn eq(&self, other: &Self) -> bool {
                    eq(&self.0, &other.0)
                }
            }

            impl WeierstrassAffinePoint<2> for $point {
                fn infinity() -> Self {
                    Self(WeierstrassPoint::Infinity)
                }

                fn is_infinity(&self) -> bool {
                    matches!(self.0, WeierstrassPoint::Infinity)
                }
            }

            impl AffinePoint<2> for $point {
                const GENERATOR: [u64; 2] = $generator;

                #[allow(deprecated)]
                const GENERATOR_T: Self = Self(WeierstrassPoint::Affine(Self::GENERATOR));

                fn new(limbs: [u64; 2]) -> Self {
                    Self(WeierstrassPoint::Affine(limbs))
                }

                fn generator_multiples() -> Option<&'static Multiples<Self>> {
                    $generator_multiples
                }

                fn identity() -> Self {
                    Self::infinity()
                }

                fn is_identity(&self) -> bool {
                    self.is_infinity()
                }

                fn limbs_ref(&self) -> &[u64; 2] {
                    match &self.0 {
                        WeierstrassPoint::Infinity => panic!("Infinity point has no limbs"),
                        WeierstrassPoint::Affine(limbs) => limbs,
                    }
                }

                fn limbs_mut(&mut self) -> &mut [u64; 2] {
                    match &mut self.0 {
                        WeierstrassPoint::Infinity => panic!("Infinity point has no limbs"),
                        WeierstrassPoint::Affine(limbs) => limbs,
                    }
                }

                fn add_assign(&mut self, other: &Self) {
                    count_operation();
                    let other = *other.limbs_ref();
                    let limbs = self.limbs_mut();
                    assert_ne!(
                        limbs[0], other[0],
                        "the add precompile cannot prove equal x coordinates"
                    );
                    *limbs = $add(*limbs, other);
                }

                fn complete_add_assign(&mut self, other: &Self) {
                    self.weierstrass_add_assign(other);
                }

                fn double(&mut self) {
                    count_operation();
                    let limbs = self.limbs_mut();
                    *limbs = $double(*limbs);
                }
            }
        };
    }

    /// The first fifteen multiples of a point of `y^2 = x^3 + a * x + b` over the field of `p`
    /// elements, in integers: `multiples[i - 1]` is `i` times the point, as eight limbs, `x` then
    /// `y`. It is what a curve's constant table of its generator's multiples must hold.
    pub(crate) fn multiples_in_integers(
        p: &str,
        a: &str,
        b: &str,
        point: [u64; 8],
    ) -> Vec<[u64; 8]> {
        let hex = |digits: &str| BigUint::parse_bytes(digits.as_bytes(), 16).unwrap();
        let (p, a, b) = (hex(p), hex(a), hex(b));
        let big = |limbs: &[u64]| {
            BigUint::from_bytes_le(
                &limbs
                    .iter()
                    .flat_map(|l| l.to_le_bytes())
                    .collect::<Vec<_>>(),
            )
        };
        let limbs = |x: &BigUint, y: &BigUint| -> [u64; 8] {
            let mut bytes = x.to_bytes_le();
            bytes.resize(32, 0);
            bytes.extend(y.to_bytes_le());
            bytes.resize(64, 0);
            core::array::from_fn(|i| {
                u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap())
            })
        };
        let inverse = |x: BigUint| x.modpow(&(&p - 2u8), &p);
        let (gx, gy) = (big(&point[..4]), big(&point[4..]));
        assert_eq!(&gy * &gy % &p, (&gx * &gx * &gx + &a * &gx + &b) % &p);

        let mut multiples = vec![(gx.clone(), gy.clone())];
        for _ in 2..16 {
            let (x, y) = multiples.last().unwrap();
            // A tangent for the second multiple, a chord through the generator after it.
            let slope = if *x == gx {
                (3u8 * x * x + &a) * inverse(2u8 * y % &p) % &p
            } else {
                (&p + y - &gy) * inverse((&p + x - &gx) % &p) % &p
            };
            let x3 = (&slope * &slope + &p + &p - x - &gx) % &p;
            let y3 = (&slope * (&p + x - &x3) + &p - y) % &p;
            multiples.push((x3, y3));
        }
        multiples.iter().map(|(x, y)| limbs(x, y)).collect()
    }

    /// The field of the small curve.
    pub(crate) const P: u64 = 43;
    /// The number of points on the small curve.
    pub(crate) const ORDER: usize = 31;

    fn inverse(x: u64) -> u64 {
        (0..P - 2).fold(1, |inverse, _| inverse * x % P)
    }

    fn chord([x1, y1]: [u64; 2], [x2, y2]: [u64; 2]) -> [u64; 2] {
        let slope = (y2 + P - y1) * inverse(x2 + P - x1) % P;
        let x3 = (slope * slope + 2 * P - x1 - x2) % P;
        [x3, (slope * (x1 + P - x3) + P - y1) % P]
    }

    fn tangent([x, y]: [u64; 2]) -> [u64; 2] {
        let slope = 3 * x * x % P * inverse(2 * y) % P;
        let x3 = (slope * slope + 2 * P - 2 * x) % P;
        [x3, (slope * (x + P - x3) + P - y) % P]
    }

    // A point of `y^2 = x^3 + 7` over the field of 43 elements. The curve has 31 points, a prime,
    // so every point but the identity generates the group and none has `y = 0`. A group this
    // small makes the accumulator meet the identity, a table entry and its opposite all the time.
    test_point!(SmallCurvePoint, [7, 7], None, chord, tangent);

    /// The order of the large group, a prime.
    pub(crate) const N: u64 = (1 << 62) - 57;

    // The integer `k` modulo `N` as the "point" `(min(k, N - k), k)`, so that, as on a curve,
    // two points have the same `x` exactly when they are equal or opposite. In a group this
    // large the accumulator meets no special case by accident, and the operations can be counted.
    // Its generator is the integer 1, and it has the table of the generator's multiples as a
    // curve with one has it: not built with the group operation, so not counted.
    test_point!(
        LargeGroupPoint,
        [1, 1],
        Some(&LARGE_GROUP_GENERATOR_MULTIPLES),
        |[_, k1]: [u64; 2], [_, k2]: [u64; 2]| large_group_point((k1 + k2) % N),
        |[_, k]: [u64; 2]| large_group_point(2 * k % N)
    );

    static LARGE_GROUP_GENERATOR_MULTIPLES: LazyLock<Multiples<LargeGroupPoint>> =
        LazyLock::new(|| {
            core::array::from_fn(|i| match i {
                0 => LargeGroupPoint::identity(),
                _ => LargeGroupPoint::new(large_group_point(i as u64)),
            })
        });

    pub(crate) fn large_group_point(k: u64) -> [u64; 2] {
        assert_ne!(k, 0, "the identity has no coordinates");
        [k.min(N - k), k]
    }

    /// `points[k]` is `k` times the generator, for every element of the small curve's group.
    pub(crate) fn small_curve() -> Vec<SmallCurvePoint> {
        #[allow(deprecated)]
        let [x, y] = SmallCurvePoint::GENERATOR;
        assert_eq!(y * y % P, (x * x * x + 7) % P);

        let mut points = vec![SmallCurvePoint::identity()];
        for _ in 1..ORDER {
            let mut next = *points.last().unwrap();
            next.complete_add_assign(&SmallCurvePoint::GENERATOR_T);
            points.push(next);
        }
        let mut wrapped = *points.last().unwrap();
        wrapped.complete_add_assign(&SmallCurvePoint::GENERATOR_T);
        assert!(wrapped.is_identity());
        points
    }

    /// Every pair of points of the small curve, the identity, equal points and opposite points
    /// among them: `i * G + j * G = (i + j) * G`.
    #[test]
    fn the_complete_addition_is_the_groups() {
        let points = small_curve();
        for (i, a) in points.iter().enumerate() {
            for (j, b) in points.iter().enumerate() {
                let mut sum = *a;
                sum.complete_add_assign(b);
                assert_eq!(sum, points[(i + j) % ORDER], "{i}G + {j}G");
            }
        }
    }

    thread_local! {
        /// The operations a [`WidePoint`] was asked for.
        static WIDE_CALLS: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    }

    /// Four limbs to a coordinate, as on the 256-bit curves, and operations that only count
    /// that they were called: for the cases the complete addition tells apart, which a point of
    /// one limb to a coordinate cannot put to the test a limb at a time.
    #[derive(Clone, Debug, PartialEq)]
    struct WidePoint(Option<[u64; 8]>);

    impl WeierstrassAffinePoint<8> for WidePoint {
        fn infinity() -> Self {
            Self(None)
        }

        fn is_infinity(&self) -> bool {
            self.0.is_none()
        }
    }

    impl AffinePoint<8> for WidePoint {
        const GENERATOR: [u64; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

        #[allow(deprecated)]
        const GENERATOR_T: Self = Self(Some(Self::GENERATOR));

        fn new(limbs: [u64; 8]) -> Self {
            Self(Some(limbs))
        }

        fn identity() -> Self {
            Self::infinity()
        }

        fn is_identity(&self) -> bool {
            self.is_infinity()
        }

        fn limbs_ref(&self) -> &[u64; 8] {
            self.0.as_ref().unwrap()
        }

        fn limbs_mut(&mut self) -> &mut [u64; 8] {
            self.0.as_mut().unwrap()
        }

        fn add_assign(&mut self, _: &Self) {
            let (adds, doubles) = WIDE_CALLS.get();
            WIDE_CALLS.set((adds + 1, doubles));
        }

        fn complete_add_assign(&mut self, other: &Self) {
            self.weierstrass_add_assign(other);
        }

        fn double(&mut self) {
            let (adds, doubles) = WIDE_CALLS.get();
            WIDE_CALLS.set((adds, doubles + 1));
        }
    }

    /// Which case the complete addition takes for two points that differ in some limbs: an
    /// addition, a doubling, or neither, which leaves the identity.
    fn wide_case(differing: &[usize]) -> (usize, usize, bool) {
        #[allow(deprecated)]
        let mut limbs = WidePoint::GENERATOR;
        for i in differing {
            limbs[*i] ^= 1 << 40;
        }
        let mut sum = WidePoint::GENERATOR_T;
        WIDE_CALLS.set((0, 0));
        sum.complete_add_assign(&WidePoint::new(limbs));
        let (adds, doubles) = WIDE_CALLS.get();
        (adds, doubles, sum.is_identity())
    }

    /// Every limb counts, of x and of y: two points are added when any limb of x differs,
    /// whatever y is, doubled when no limb differs, and opposite when x agrees and any limb of y
    /// differs.
    #[test]
    fn the_complete_addition_compares_every_limb() {
        const ADDED: (usize, usize, bool) = (1, 0, false);
        const DOUBLED: (usize, usize, bool) = (0, 1, false);
        const OPPOSITE: (usize, usize, bool) = (0, 0, true);

        assert_eq!(wide_case(&[]), DOUBLED);
        for x in 0..4 {
            assert_eq!(wide_case(&[x]), ADDED, "limb {x} of x differs");
            for y in 4..8 {
                assert_eq!(wide_case(&[x, y]), ADDED, "limbs {x} and {y} differ");
            }
        }
        for y in 4..8 {
            assert_eq!(wide_case(&[y]), OPPOSITE, "limb {y} of y differs");
        }
        assert_eq!(wide_case(&[0, 1, 2, 3]), ADDED);
        assert_eq!(wide_case(&[4, 5, 6, 7]), OPPOSITE);

        // The identity on either side takes no operation.
        let mut sum = WidePoint::identity();
        WIDE_CALLS.set((0, 0));
        sum.complete_add_assign(&WidePoint::GENERATOR_T);
        assert_eq!(sum, WidePoint::GENERATOR_T);
        sum.complete_add_assign(&WidePoint::identity());
        assert_eq!(sum, WidePoint::GENERATOR_T);
        assert_eq!(WIDE_CALLS.get(), (0, 0));
    }

    fn bits_le(scalar: u128, len: usize) -> Vec<bool> {
        (0..len).map(|i| (scalar >> i) & 1 == 1).collect()
    }

    /// Against the group's own arithmetic: `k * (i * G) + l * (j * G) = (k * i + l * j) * G`.
    #[test]
    fn the_double_scalar_multiplication_agrees_with_the_group() {
        let points = small_curve();
        // Between them these have every digit from 0 to 15, and bits in every position up to
        // the fifteenth, so that a top window of one, two or three bits is not always zero.
        let scalars = [
            0, 1, 2, 15, 16, 31, 33, 0xff, 0x1ff, 0x5a5, 0xfff, 0x1234, 0x3789, 0x5bcd, 0x7e6f,
        ];
        // No bits at all, less than a window, whole windows, and a narrower window at the top.
        for len in [0, 1, 3, 4, 5, 12, 13, 14, 15] {
            for (i, a) in points.iter().enumerate() {
                for (j, b) in points.iter().enumerate() {
                    for k in scalars {
                        for l in scalars {
                            let (k, l) = (k % (1 << len), l % (1 << len));
                            let product = SmallCurvePoint::multi_scalar_multiplication(
                                &bits_le(k, len),
                                *a,
                                &bits_le(l, len),
                                *b,
                            );
                            let expected = (k as usize * i + l as usize * j) % ORDER;
                            assert_eq!(product, points[expected], "{k} * {i}G + {l} * {j}G");
                        }
                    }
                }
            }
        }
    }

    /// The 256 bits of a scalar of at most 32 big-endian bytes, least significant first.
    fn be_bytes_to_le_bits(be_bytes: &[u8]) -> [bool; 256] {
        let mut bits = [false; 256];
        for (i, &byte) in be_bytes.iter().rev().enumerate() {
            for j in 0..8 {
                bits[i * 8 + j] = ((byte >> j) & 1) == 1;
            }
        }
        bits
    }

    #[test]
    fn the_digits_of_bytes_are_the_digits_of_their_bits() {
        // Every value of a byte, in scalars of 32 bytes; then shorter scalars.
        let mut scalars: Vec<Vec<u8>> = (0..8u8)
            .map(|i| (0..32).map(|j| 32 * i + j).collect())
            .collect();
        scalars.extend([0, 1, 2, 31].map(|len| vec![0xa5; len]));
        for be_bytes in scalars {
            let bits = be_bytes_to_le_bits(&be_bytes);
            let digits = be_bytes_to_le_digits(&be_bytes);
            for (digit, window_le) in digits.iter().zip(bits.as_chunks::<WINDOW>().0) {
                let of_bits = (0..WINDOW).fold(0, |value, j| value | u8::from(window_le[j]) << j);
                assert_eq!(*digit, of_bits);
            }
        }
    }

    /// The entry that takes the scalars as bytes, against the group's own arithmetic.
    #[test]
    fn the_entry_for_bytes_agrees_with_the_group() {
        let points = small_curve();
        let scalars: [u16; 12] = [
            0, 1, 2, 15, 16, 0xff, 0x100, 0x5a5, 0x1234, 0x7e6f, 0xfedc, 0xffff,
        ];
        // Two bytes, and one byte or none for the scalars that fit.
        let be_bytes = |k: u16, short: bool| match k {
            0 if short => vec![],
            1..=0xff if short => vec![k as u8],
            _ => k.to_be_bytes().to_vec(),
        };
        for (i, a) in points.iter().enumerate() {
            for (j, b) in points.iter().enumerate() {
                for k in scalars {
                    for l in scalars {
                        for short in [false, true] {
                            let product = SmallCurvePoint::linear_combination(
                                &be_bytes(k, short),
                                *a,
                                &be_bytes(l, !short),
                                *b,
                            );
                            let expected = (k as usize * i + l as usize * j) % ORDER;
                            assert_eq!(product, points[expected], "{k} * {i}G + {l} * {j}G");
                        }
                    }
                }
            }
        }
    }

    /// No term, one, two and three, against the group.
    #[test]
    fn the_windowed_sum_takes_any_number_of_terms() {
        let points = small_curve();
        assert!(windowed_sum::<2, SmallCurvePoint>(&[]).is_identity());

        // Scalars 0x2b, 0x10 and 0x0f, as digits, of the points 3G, 5G and 11G.
        let (indices, scalars) = ([3, 5, 11], [0x2b, 0x10, 0x0f]);
        let digits: [&[u8]; 3] = [&[11, 2], &[0, 1], &[15, 0]];
        let tables = indices.map(|i| multiples(&points[i]));
        for count in 1..=3 {
            let terms: Vec<_> = (0..count).map(|t| (digits[t], &tables[t])).collect();
            let expected: usize = (0..count).map(|t| scalars[t] * indices[t]).sum();
            assert_eq!(
                windowed_sum(&terms),
                points[expected % ORDER],
                "{count} term(s)"
            );
        }
    }

    #[test]
    #[should_panic(expected = "assertion `left == right` failed")]
    fn terms_with_different_numbers_of_digits_are_refused() {
        let table = multiples(&SmallCurvePoint::GENERATOR_T);
        // The second has more digits, which the loop would not read.
        windowed_sum(&[(&[1][..], &table), (&[1, 2][..], &table)]);
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn a_digit_of_sixteen_is_refused() {
        let table = multiples(&SmallCurvePoint::GENERATOR_T);
        windowed_sum(&[(&[16][..], &table)]);
    }

    #[test]
    #[should_panic(expected = "assertion `left == right` failed")]
    fn scalars_with_different_numbers_of_bits_are_refused() {
        let g = SmallCurvePoint::GENERATOR_T;
        // Four bits and three, which are one digit each.
        SmallCurvePoint::multi_scalar_multiplication(&[true; 4], g, &[true; 3], g);
    }

    #[test]
    #[should_panic(expected = "be_bytes.len() <= 32")]
    fn a_scalar_of_33_bytes_is_refused() {
        let g = SmallCurvePoint::GENERATOR_T;
        SmallCurvePoint::linear_combination(&[1], g, &[0; 33], g);
    }

    #[test]
    fn two_256_bit_scalars_take_407_curve_operations() {
        let ones = vec![true; 256];
        // 2^256 - 1 modulo the group order.
        let all_ones = (0..256).fold(0, |k, _| (2 * k + 1) % u128::from(N));
        let (i, j) = (0x1234_5678_9abc_def1, 0x0fed_cba9_8765_4321);
        let a = LargeGroupPoint::new(large_group_point(i));
        let b = LargeGroupPoint::new(large_group_point(j));
        let multiple =
            |k: u128| WeierstrassPoint::Affine(large_group_point((k % u128::from(N)) as u64));

        CURVE_OPERATIONS.set(0);
        let product = LargeGroupPoint::multi_scalar_multiplication(&ones, a, &ones, b);

        assert!(eq(&product.0, &multiple(all_ones * u128::from(i + j))));
        // Two tables of a doubling and thirteen additions each; four doublings before each of
        // the 63 windows after the first; and two additions for each of the 64 windows, less the
        // first, which only copies its point into the empty accumulator. A point type whose
        // identity is an ordinary point, as on an Edwards curve, pays for that one too.
        assert_eq!(CURVE_OPERATIONS.get(), 2 * 14 + 63 * 4 + 64 * 2 - 1);

        // With one scalar zero, only the other's windows add.
        CURVE_OPERATIONS.set(0);
        let product = LargeGroupPoint::multi_scalar_multiplication(&ones, a, &[false; 256], b);

        assert!(eq(&product.0, &multiple(all_ones * u128::from(i))));
        assert_eq!(CURVE_OPERATIONS.get(), 2 * 14 + 63 * 4 + 64 - 1);

        // The entry that takes the scalars as bytes makes the same operations.
        CURVE_OPERATIONS.set(0);
        let product = LargeGroupPoint::linear_combination(&[0xff; 32], a, &[0xff; 32], b);

        assert!(eq(&product.0, &multiple(all_ones * u128::from(i + j))));
        assert_eq!(CURVE_OPERATIONS.get(), 2 * 14 + 63 * 4 + 64 * 2 - 1);

        CURVE_OPERATIONS.set(0);
        let product = LargeGroupPoint::linear_combination(&[0xff; 32], a, &[], b);

        assert!(eq(&product.0, &multiple(all_ones * u128::from(i))));
        assert_eq!(CURVE_OPERATIONS.get(), 2 * 14 + 63 * 4 + 64 - 1);
    }

    /// The entry that takes bytes builds no table for the generator of a curve that has one as a
    /// constant: fourteen operations fewer for each side the generator is on.
    #[test]
    fn the_generator_brings_its_table() {
        let all_ones = (0..256).fold(0, |k, _| (2 * k + 1) % u128::from(N));
        let j = 0x0fed_cba9_8765_4321;
        let g = LargeGroupPoint::GENERATOR_T;
        let b = LargeGroupPoint::new(large_group_point(j));
        let multiple =
            |k: u128| WeierstrassPoint::Affine(large_group_point((k % u128::from(N)) as u64));
        let loop_only = 63 * 4 + 64 * 2 - 1;

        for (first, second, sum, tables) in [(g, b, 1 + j, 1), (b, g, j + 1, 1), (g, g, 2, 0)] {
            CURVE_OPERATIONS.set(0);
            let product =
                LargeGroupPoint::linear_combination(&[0xff; 32], first, &[0xff; 32], second);

            assert!(eq(&product.0, &multiple(all_ones * u128::from(sum))));
            assert_eq!(CURVE_OPERATIONS.get(), tables * 14 + loop_only);
        }

        // The entry that takes bits builds both tables.
        CURVE_OPERATIONS.set(0);
        let ones = vec![true; 256];
        let product = LargeGroupPoint::multi_scalar_multiplication(&ones, g, &ones, b);

        assert!(eq(&product.0, &multiple(all_ones * u128::from(1 + j))));
        assert_eq!(CURVE_OPERATIONS.get(), 2 * 14 + loop_only);
    }
}
