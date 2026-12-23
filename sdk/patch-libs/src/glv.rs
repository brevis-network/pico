//! Double-scalar multiplication on a curve with an endomorphism that is cheap to apply.
//!
//! Such a curve has a map `phi` on its points that is the multiplication by a fixed scalar
//! `lambda` and costs a field multiplication. A scalar `k` written as `k1 + k2 * lambda` modulo
//! the group's order, with `k1` and `k2` of half its length, gives
//! `[k]P = [k1]P + [k2]phi(P)`: the two products share their doublings, of which there are half
//! as many.
//!
//! The functions here take the split as given. Where it comes from, and the check that it is a
//! split of the scalar, belong to the curve: see [`crate::secp256k1`].

use crate::utils::{is_generator, multiples, windowed_sum, AffinePoint, Multiples, WINDOW};

/// A point of a curve with such an endomorphism.
pub trait EndomorphismPoint<const N: usize>: AffinePoint<N> {
    /// Replaces the point by `phi` of it. The identity stays.
    fn endomorphism_assign(&mut self);

    /// Replaces the point by its opposite. The identity stays.
    fn neg_assign(&mut self);

    /// The tables the loop reads for the generator, for a curve that has them as constants: the
    /// multiples of `G`, of `-G`, of `phi(G)` and of `-phi(G)`, in that order, `table[i]` being
    /// `i` times the point. ECDSA multiplies the generator every time.
    fn generator_tables() -> Option<[&'static Multiples<Self>; 4]> {
        None
    }
}

/// The digits of a half: [`WINDOW`] bits each.
const DIGITS: usize = u128::BITS as usize / WINDOW;

/// The digits of a half, least significant first.
fn digits(half: u128) -> [u8; DIGITS] {
    // On 64-bit limbs: a shift of 128 bits by a variable amount is a call on a 64-bit machine.
    let limbs = [half as u64, (half >> 64) as u64];
    let per_limb = DIGITS / limbs.len();
    core::array::from_fn(|i| {
        ((limbs[i / per_limb] >> (WINDOW * (i % per_limb))) as usize % (1 << WINDOW)) as u8
    })
}

/// A scalar as `k1 + k2 * lambda`: for each of `k1` and `k2`, whether it is negative, and its
/// absolute value.
///
/// Nothing here checks that it is a split of the scalar it stands for: that is the caller's to
/// have done, in proven code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Split {
    pub(crate) negative: [bool; 2],
    pub(crate) halves: [u128; 2],
}

/// The multiples of `sign(k1) * point` that the windows of `k1` add.
fn first_table<const N: usize, P: EndomorphismPoint<N>>(point: &P, split: &Split) -> Multiples<P> {
    if split.negative[0] {
        let mut opposite = point.clone();
        opposite.neg_assign();
        multiples(&opposite)
    } else {
        multiples(point)
    }
}

/// The multiples of `sign(k2) * phi(point)` that the windows of `k2` add, from the table of `k1`.
///
/// `phi` is additive, `phi(i * P) = i * phi(P)`, so this table is the image of that one, with
/// the sign of `k1` taken back out and that of `k2` put in.
fn second_table<const N: usize, P: EndomorphismPoint<N>>(
    first: &Multiples<P>,
    split: &Split,
) -> Multiples<P> {
    let flip = split.negative[0] != split.negative[1];
    let mut second = first.clone();
    for image in &mut second[1..] {
        image.endomorphism_assign();
        if flip {
            image.neg_assign();
        }
    }
    second
}

/// The two tables of the generator for a split, where the curve has them as constants and
/// `point` is the generator.
fn constant_tables<const N: usize, P: EndomorphismPoint<N>>(
    point: &P,
    split: &Split,
) -> Option<[&'static Multiples<P>; 2]> {
    if !is_generator(point) {
        return None;
    }
    let tables = P::generator_tables()?;
    Some([
        tables[usize::from(split.negative[0])],
        tables[2 + usize::from(split.negative[1])],
    ])
}

/// `k * a + l * b`, from a split of `k` and a split of `l`.
///
/// It is [`windowed_sum`] on four scalars of half the length: one accumulator, a digit of each
/// scalar at a time. The two extra tables come from `phi` and not from the curve's addition, and
/// the generator's are constants where the curve has them.
pub(crate) fn split_double_scalar_multiplication<const N: usize, P: EndomorphismPoint<N>>(
    a: &P,
    k: &Split,
    b: &P,
    l: &Split,
) -> P {
    // A table is over a kilobyte: each is built where it stays.
    let (a_first, a_second, b_first, b_second);
    let [a_k1, a_k2] = match constant_tables(a, k) {
        Some(tables) => tables,
        None => {
            a_first = first_table(a, k);
            a_second = second_table(&a_first, k);
            [&a_first, &a_second]
        }
    };
    let [b_l1, b_l2] = match constant_tables(b, l) {
        Some(tables) => tables,
        None => {
            b_first = first_table(b, l);
            b_second = second_table(&b_first, l);
            [&b_first, &b_second]
        }
    };
    windowed_sum(&[
        (&digits(k.halves[0]), a_k1),
        (&digits(k.halves[1]), a_k2),
        (&digits(l.halves[0]), b_l1),
        (&digits(l.halves[1]), b_l2),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::{
        tests::{
            eq, large_group_point, small_curve, LargeGroupPoint, SmallCurvePoint, CURVE_OPERATIONS,
            N, ORDER, P,
        },
        WeierstrassPoint,
    };

    /// A cube root of 1 in the small curve's field: 6^3 = 216 = 5 * 43 + 1. The curve is
    /// `y^2 = x^3 + 7`, so `(x, y)` to `(BETA * x, y)` maps it to itself.
    const BETA: u64 = 6;

    impl EndomorphismPoint<2> for SmallCurvePoint {
        fn endomorphism_assign(&mut self) {
            if !self.is_identity() {
                let [x, _] = self.limbs_mut();
                *x = BETA * *x % P;
            }
        }

        fn neg_assign(&mut self) {
            if !self.is_identity() {
                // No point of this curve has `y = 0`.
                let [_, y] = self.limbs_mut();
                *y = P - *y;
            }
        }
    }

    fn endomorphism<const N: usize, T: EndomorphismPoint<N>>(point: &T) -> T {
        let mut image = point.clone();
        image.endomorphism_assign();
        image
    }

    fn negated<const N: usize, T: EndomorphismPoint<N>>(point: &T) -> T {
        let mut opposite = point.clone();
        opposite.neg_assign();
        opposite
    }

    /// The scalar by which the small curve's endomorphism multiplies: a cube root of 1 modulo the
    /// group's order.
    fn lambda(points: &[SmallCurvePoint]) -> usize {
        let image = endomorphism(&points[1]);
        let lambda = points.iter().position(|point| *point == image).unwrap();
        assert_eq!((lambda * lambda + lambda + 1) % ORDER, 0);
        assert_ne!(lambda, 1);
        lambda
    }

    /// `k1 + k2 * lambda` modulo the small group's order.
    fn scalar_of(split: &Split, lambda: usize) -> usize {
        let signed = |half: u128, negative: bool| {
            let half = (half % ORDER as u128) as usize;
            if negative {
                (ORDER - half) % ORDER
            } else {
                half
            }
        };
        (signed(split.halves[0], split.negative[0])
            + signed(split.halves[1], split.negative[1]) * lambda)
            % ORDER
    }

    const ZERO: Split = Split {
        negative: [false; 2],
        halves: [0; 2],
    };

    #[test]
    fn the_endomorphism_and_the_opposite_are_the_groups() {
        let points = small_curve();
        let lambda = lambda(&points);
        for (i, point) in points.iter().enumerate() {
            assert_eq!(endomorphism(point), points[i * lambda % ORDER]);
            assert_eq!(negated(point), points[(ORDER - i) % ORDER]);
        }
    }

    /// Whatever the split, short or not, the product is that of the scalar it is a split of:
    /// every point, both halves from 0 to 39, which reach into the second window, every pair of
    /// signs. A group this small makes the accumulator meet the identity, a table entry and its
    /// opposite all the time.
    #[test]
    fn every_split_gives_the_product_of_its_scalar() {
        let points = small_curve();
        let lambda = lambda(&points);
        for (i, a) in points.iter().enumerate() {
            for k1 in 0..40 {
                for k2 in 0..40 {
                    for signs in 0..4 {
                        let k = Split {
                            negative: [signs & 1 == 1, signs & 2 == 2],
                            halves: [k1, k2],
                        };
                        let expected = points[scalar_of(&k, lambda) * i % ORDER];
                        // As the first term and as the second, beside a term that adds nothing.
                        let first = split_double_scalar_multiplication(a, &k, &points[1], &ZERO);
                        assert_eq!(first, expected, "{k:?} of {i}G, first");
                        let second = split_double_scalar_multiplication(&points[1], &ZERO, a, &k);
                        assert_eq!(second, expected, "{k:?} of {i}G, second");
                    }
                }
            }
        }
    }

    /// Two terms at once: every pair of points, the same point twice and opposite points among
    /// them, and splits with halves in every window and of every sign.
    #[test]
    fn two_splits_give_the_sum_of_their_products() {
        let points = small_curve();
        let lambda = lambda(&points);
        let halves = [
            (0, 0),
            (1, 0),
            (0, 1),
            (15, 15),
            (16, 1),
            (0x1234, 0x0fed),
            (u128::MAX, 1),
            (1 << 127, u128::MAX),
            (
                0x0123_4567_89ab_cdef_0f1e_2d3c_4b5a_6978,
                0xfedc_ba98_7654_3210_8796_a5b4_c3d2_e1f0,
            ),
        ];
        let splits: Vec<Split> = halves
            .iter()
            .flat_map(|&(k1, k2)| {
                (0..4).map(move |signs| Split {
                    negative: [signs & 1 == 1, signs & 2 == 2],
                    halves: [k1, k2],
                })
            })
            .collect();
        for (i, a) in points.iter().enumerate() {
            for (j, b) in points.iter().enumerate() {
                for k in &splits {
                    for l in &splits {
                        let product = split_double_scalar_multiplication(a, k, b, l);
                        let expected =
                            (scalar_of(k, lambda) * i + scalar_of(l, lambda) * j) % ORDER;
                        assert_eq!(product, points[expected], "{k:?} of {i}G and {l:?} of {j}G");
                    }
                }
            }
        }
    }

    /// In the large group, where the integer `k` stands for a point, the multiplication by 3 is
    /// a map of the kind an endomorphism is: additive, and cheap.
    const LARGE_LAMBDA: u64 = 3;

    impl EndomorphismPoint<2> for LargeGroupPoint {
        fn endomorphism_assign(&mut self) {
            if !self.is_identity() {
                let [_, k] = *self.limbs_ref();
                *self.limbs_mut() = large_group_point(LARGE_LAMBDA * k % N);
            }
        }

        fn neg_assign(&mut self) {
            if !self.is_identity() {
                let [_, k] = *self.limbs_ref();
                *self.limbs_mut() = large_group_point(N - k);
            }
        }
    }

    #[test]
    fn two_split_scalars_take_279_curve_operations() {
        let ones = Split {
            negative: [false; 2],
            halves: [u128::MAX; 2],
        };
        // 2^128 - 1 modulo the group order.
        let all_ones = u128::MAX % u128::from(N);
        let (i, j) = (0x1234_5678_9abc_def1, 0x0fed_cba9_8765_4321);
        let a = LargeGroupPoint::new(large_group_point(i));
        let b = LargeGroupPoint::new(large_group_point(j));
        let multiple =
            |k: u128| WeierstrassPoint::Affine(large_group_point((k % u128::from(N)) as u64));
        let scalar = all_ones * u128::from(1 + LARGE_LAMBDA) % u128::from(N);

        CURVE_OPERATIONS.set(0);
        let product = split_double_scalar_multiplication(&a, &ones, &b, &ones);

        assert!(eq(&product.0, &multiple(scalar * u128::from((i + j) % N))));
        // Two tables of a doubling and thirteen additions each, the other two being their
        // images; four doublings before each of the 31 windows after the first; and four
        // additions for each of the 32 windows, less the first, which only copies its point into
        // the empty accumulator.
        assert_eq!(CURVE_OPERATIONS.get(), 2 * 14 + 31 * 4 + 32 * 4 - 1);

        // With one scalar zero, only the other's two halves add.
        CURVE_OPERATIONS.set(0);
        let product = split_double_scalar_multiplication(&a, &ones, &b, &ZERO);

        assert!(eq(&product.0, &multiple(scalar * u128::from(i))));
        assert_eq!(CURVE_OPERATIONS.get(), 2 * 14 + 31 * 4 + 32 * 2 - 1);
    }
}
