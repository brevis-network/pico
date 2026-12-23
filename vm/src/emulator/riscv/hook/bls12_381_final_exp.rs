//! A witness that the final exponentiation of a BLS12-381 Miller loop's output is 1.
//!
//! The pairing check asks whether `f^h = 1` for `h = (q^12 - 1) / r`. That holds exactly when
//! there is a `c != 0` with `c^lambda = f * s` for some `s` in `Fq6`, where `lambda = q - x` is a
//! multiple of `r`: Novakovic and Eagen, "On Proving Pairings", ePrint 2024/640, in the form gnark
//! checks for BLS12-381. The guest checks, in place of the final exponentiation, that
//! `c^lambda * conj(f)` lies in `Fq6`, computing `c^lambda` as `c^q * c^|x|`: the product is then
//! `s * f * conj(f)`, and `f * conj(f)` is in `Fq6`. This hook finds `c`, or says there is none.
//!
//! The check suffices because `q^6 - 1` divides `h`, so that `s^h = 1`, while `c^(lambda * h)` is
//! `c` raised to a multiple of `q^12 - 1`. It needs `s`: `lambda = 3 * p^2 * r` for
//! `p = (1 - x) / 3`, and `h` holds 27 and `p` once, so not every `f` with `f^h = 1` is a
//! `lambda`-th power. `Fq6*` holds the parts it lacks.
//!
//! `c^lambda = f * s` says that `c^lambda` and `f` are equal up to `Fq6*`. Raising to `q^6 - 1`,
//! which is conjugating and dividing, maps `Fq12*` modulo `Fq6*` onto `U`, the elements of norm 1
//! over `Fq6`: a cyclic group of order `q^6 + 1`, which `lambda` meets only in `r`. So
//! `u = f^(q^6 - 1)` has a `lambda`-th root in `U` exactly when `f^h = 1`, and every `c` with
//! `c^(q^6 - 1)` equal to that root is a witness: `1 + conj(root)` is one (Hilbert's theorem 90),
//! and `w` when the root is `-1`.
//!
//! The root is found in two parts. `q^6 + 1 = (q^2 + 1) * Phi` for `Phi = q^4 - q^2 + 1`, which
//! are prime to each other, so `U` is the product of its part of order `q^2 + 1`, which lies in
//! `Fq4 = Fq2 + Fq2 * s^3`, and the cyclotomic subgroup, of order `Phi`, where a square is cheaper.
//! `u^(q^2 + 1)` and `u^Phi`, a few Frobenius maps and products away, are `u`'s two parts raised to
//! powers prime to their orders. So the root is `u^(q^2 + 1)` raised to
//! `1 / ((q^2 + 1) * lambda)` modulo `Phi / r`, times `u^Phi` raised to `1 / (Phi * lambda)`
//! modulo `q^2 + 1`. In base `q` the first exponent has four digits of at most 381 bits and the
//! second two, and `v^(q^k)` is a Frobenius map, so each power is a product of powers with 381-bit
//! exponents, which share their squarings. How the host finds `c` changes nothing in the guest;
//! the emulation waits for the hook, so its time counts.

use ark_bls12_381::{Fq, Fq12, Fq2, Fq6, Fr};
use ark_ff::{AdditiveGroup, BigInteger, CyclotomicMultSubgroup, Field, PrimeField};
use num_bigint::BigUint;
use std::sync::LazyLock;

/// The bytes of a coefficient in `Fq`, and of an element of `Fq12`.
const FQ_BYTES: usize = 48;
const FQ12_BYTES: usize = 12 * FQ_BYTES;

/// `|x|`, for the curve's parameter `x = -|x|`: `lambda = q + |x|`.
const ABS_X: u64 = 0xd201_0000_0001_0000;

/// An exponent in base `q`: `N` digits, the lowest first, each as six 64-bit limbs, the lowest
/// first.
type Digits<const N: usize> = [[u64; 6]; N];

/// An element `a + b * s^3` of `Fq4`, where `(s^3)^2 = s^6 = 1 + u`, as `(a, b)`. In `Fq12` it is
/// `a` in `c0.c0` and `b` in `c1.c1`.
type Fq4 = (Fq2, Fq2);

struct Constants {
    /// `1 / ((q^2 + 1) * lambda)` modulo `Phi / r`.
    root_in_cyclotomic: Digits<4>,
    /// `1 / (Phi * lambda)` modulo `q^2 + 1`.
    root_in_fq4: Digits<2>,
    /// `(1 + u)^((q - 1) / 2)`: `(s^3)^q` is `s^3` times it.
    s3_frobenius: Fq2,
}

static CONSTANTS: LazyLock<Constants> = LazyLock::new(|| {
    let x = BigUint::from(ABS_X);
    // q = (x - 1)^2 (x^4 - x^2 + 1) / 3 + x and r = x^4 - x^2 + 1, for x = -|x|.
    let r = x.pow(4) - x.pow(2) + 1u8;
    let q = (&x + 1u8).pow(2) * &r / 3u8 - &x;
    assert_eq!(q, BigUint::from(Fq::MODULUS));
    assert_eq!(r, BigUint::from(Fr::MODULUS));
    let lambda = &q + &x;
    let phi = q.pow(4) - q.pow(2) + 1u8;
    let q2_plus_1 = q.pow(2) + 1u8;
    let inverse = |a: BigUint, m: &BigUint| a.modinv(m).expect("prime to the order");
    Constants {
        root_in_cyclotomic: in_base_q(&inverse(&q2_plus_1 * &lambda, &(&phi / &r)), &q),
        root_in_fq4: in_base_q(&inverse(&phi * &lambda, &q2_plus_1), &q),
        s3_frobenius: Fq2::new(Fq::ONE, Fq::ONE).pow(((&q - 1u8) / 2u8).to_u64_digits()),
    }
});

/// `e`, which is below `q^N`, in base `q`.
fn in_base_q<const N: usize>(e: &BigUint, q: &BigUint) -> Digits<N> {
    let mut rest = e.clone();
    let mut digits = [[0; 6]; N];
    for digit in &mut digits {
        for (limb, value) in digit.iter_mut().zip((&rest % q).to_u64_digits()) {
            *limb = value;
        }
        rest /= q;
    }
    assert_eq!(rest.bits(), 0, "an exponent below q^{N}");
    digits
}

/// `v^e`, for `e` in base `q`: the product over `k` of `v^(q^k)` to the `k`-th digit, taking four
/// bits of every digit at a time, from tables of each `v^(q^k)` to the powers 0 to 15.
fn pow_in_base_q<T: Copy, const N: usize>(
    v: &T,
    e: &Digits<N>,
    one: T,
    frobenius: impl Fn(&T, usize) -> T,
    mul: impl Fn(&T, &T) -> T,
    square: impl Fn(&mut T),
) -> T {
    let mut tables = vec![[one; 16]; N];
    for (k, table) in tables.iter_mut().enumerate() {
        let base = frobenius(v, k);
        for d in 1..16 {
            table[d] = mul(&table[d - 1], &base);
        }
    }
    let mut power = one;
    for window in (0..96).rev() {
        if window != 95 {
            for _ in 0..4 {
                square(&mut power);
            }
        }
        for (table, digit) in tables.iter().zip(e) {
            let bits = (digit[window / 16] >> (4 * (window % 16))) & 0xf;
            if bits != 0 {
                power = mul(&power, &table[bits as usize]);
            }
        }
    }
    power
}

/// `a * (1 + u)`.
fn mul_by_nonresidue(a: Fq2) -> Fq2 {
    Fq2::new(a.c0 - a.c1, a.c0 + a.c1)
}

/// `(a + b s^3)(c + d s^3) = (ac + (1 + u) bd) + (ad + bc) s^3`.
fn fq4_mul(x: &Fq4, y: &Fq4) -> Fq4 {
    let (ac, bd) = (x.0 * y.0, x.1 * y.1);
    let cross = (x.0 + x.1) * (y.0 + y.1) - ac - bd;
    (ac + mul_by_nonresidue(bd), cross)
}

fn fq4_square(x: &mut Fq4) {
    let ab = x.0 * x.1;
    *x = (x.0.square() + mul_by_nonresidue(x.1.square()), ab.double());
}

/// `x^(q^k)`: conjugate both coefficients, and `s^3` to `s^3 * (1 + u)^((q - 1) / 2)`, `k` times.
fn fq4_frobenius(x: &Fq4, k: usize) -> Fq4 {
    let mut y = *x;
    for _ in 0..k {
        y = (
            y.0.frobenius_map(1),
            y.1.frobenius_map(1) * CONSTANTS.s3_frobenius,
        );
    }
    y
}

/// A `lambda`-th root of `u`, an element of norm 1, if it has one: then the only one whose order
/// is prime to `r`.
fn lambda_root(u: &Fq12) -> Fq12 {
    let constants = &*CONSTANTS;
    // u^(q^2 + 1), in the cyclotomic subgroup; u^Phi = u^(q^4) * u^(-q^2) * u, of order dividing
    // q^2 + 1, in Fq4. The inverse of an element of norm 1 is its conjugate.
    let u_q2 = u.frobenius_map(2);
    let cyclotomic = u_q2 * u;
    let mut in_fq4 = u_q2;
    in_fq4.conjugate_in_place();
    in_fq4 *= u.frobenius_map(4) * u;
    debug_assert!([in_fq4.c0.c1, in_fq4.c0.c2, in_fq4.c1.c0, in_fq4.c1.c2] == [Fq2::ZERO; 4]);

    let root_cyclotomic = pow_in_base_q(
        &cyclotomic,
        &constants.root_in_cyclotomic,
        Fq12::ONE,
        |v: &Fq12, k| v.frobenius_map(k),
        |a: &Fq12, b: &Fq12| *a * b,
        |v: &mut Fq12| {
            v.cyclotomic_square_in_place();
        },
    );
    let (a, b) = pow_in_base_q(
        &(in_fq4.c0.c0, in_fq4.c1.c1),
        &constants.root_in_fq4,
        (Fq2::ONE, Fq2::ZERO),
        fq4_frobenius,
        fq4_mul,
        fq4_square,
    );
    root_cyclotomic
        * Fq12::new(
            Fq6::new(a, Fq2::ZERO, Fq2::ZERO),
            Fq6::new(Fq2::ZERO, b, Fq2::ZERO),
        )
}

/// `f` as its twelve coefficients in `Fq`, big-endian in 48 bytes each and below the modulus:
/// those of `c0` before those of `c1`, and in each the three coefficients in `Fq2` in order,
/// real part first. Answered with the one byte 0 when the final exponentiation of `f` is not 1,
/// and otherwise with the byte 1, then `c` in the same layout, where `c^lambda * conj(f)` is in
/// `Fq6`.
pub fn hook_bls12_381_final_exp(buf: &[u8]) -> Vec<Vec<u8>> {
    assert_eq!(
        buf.len(),
        FQ12_BYTES,
        "BLS12-381 final exponentiation hook: the element takes 576 bytes"
    );
    let coefficients: Vec<Fq> = buf
        .as_chunks::<FQ_BYTES>()
        .0
        .iter()
        .map(|bytes| {
            assert!(
                BigUint::from_bytes_be(bytes) < BigUint::from(Fq::MODULUS),
                "BLS12-381 final exponentiation hook: a coefficient that is not below the modulus"
            );
            Fq::from_be_bytes_mod_order(bytes)
        })
        .collect();
    let c = |i: usize| Fq2::new(coefficients[2 * i], coefficients[2 * i + 1]);
    let f = Fq12::new(Fq6::new(c(0), c(1), c(2)), Fq6::new(c(3), c(4), c(5)));

    let Some(c) = witness(&f) else {
        return vec![vec![0]];
    };
    let mut answer = vec![1];
    for fq6 in [c.c0, c.c1] {
        for fq2 in [fq6.c0, fq6.c1, fq6.c2] {
            for fq in [fq2.c0, fq2.c1] {
                answer.extend(fq.into_bigint().to_bytes_be());
            }
        }
    }
    vec![answer]
}

/// `c != 0` with `c^lambda * conj(f)` in `Fq6`, if the final exponentiation of `f` is 1.
fn witness(f: &Fq12) -> Option<Fq12> {
    // u = f^(q^6 - 1) = conj(f) / f, of norm 1. 0 has no inverse, and no witness.
    let mut u = *f;
    u.conjugate_in_place();
    u *= f.inverse()?;
    let root = lambda_root(&u);
    let c = if root == -Fq12::ONE {
        // conj(w) = -w.
        Fq12::new(Fq6::ZERO, Fq6::ONE)
    } else {
        let mut c = root;
        c.conjugate_in_place();
        c + Fq12::ONE
    };
    // `root` is a lambda-th root of `u` exactly when the final exponentiation of `f` is 1. This is
    // the guest's check: `c^lambda * conj(f)` has no part in `w`.
    let c_lambda = c.frobenius_map(1) * c.pow([ABS_X]);
    (c_lambda.c1 * f.c0 == c_lambda.c0 * f.c1).then_some(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::Zero;
    use std::time::Instant;

    /// Elements with no structure, from a fixed seed.
    struct Elements(u64);

    impl Elements {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn fq(&mut self) -> Fq {
            let bytes: Vec<u8> = (0..6).flat_map(|_| self.next().to_le_bytes()).collect();
            Fq::from_le_bytes_mod_order(&bytes)
        }

        fn fq2(&mut self) -> Fq2 {
            Fq2::new(self.fq(), self.fq())
        }

        fn fq12(&mut self) -> Fq12 {
            Fq12::new(
                Fq6::new(self.fq2(), self.fq2(), self.fq2()),
                Fq6::new(self.fq2(), self.fq2(), self.fq2()),
            )
        }
    }

    /// The integers the hook and its tests use.
    struct Integers {
        q: BigUint,
        r: BigUint,
        h: BigUint,
        /// `1 / lambda` modulo `(q^6 + 1) / r`: the root in `U` taken whole.
        lambda_root_in_u: BigUint,
    }

    fn integers() -> Integers {
        let q = BigUint::from(Fq::MODULUS);
        let r = BigUint::from(Fr::MODULUS);
        let order = (q.pow(6) + 1u8) / &r;
        Integers {
            h: (q.pow(12) - 1u8) / &r,
            lambda_root_in_u: (&q + ABS_X).modinv(&order).unwrap(),
            q,
            r,
        }
    }

    fn embed(x: &Fq4) -> Fq12 {
        Fq12::new(
            Fq6::new(x.0, Fq2::ZERO, Fq2::ZERO),
            Fq6::new(Fq2::ZERO, x.1, Fq2::ZERO),
        )
    }

    #[test]
    fn a_digit_in_base_q_is_below_q_and_the_digits_give_the_exponent() {
        let q = integers().q;
        let e = q.pow(4) - 2u8;
        let digits: Digits<4> = in_base_q(&e, &q);
        let mut back = BigUint::default();
        for digit in digits.iter().rev() {
            let digit = BigUint::from_slice(
                &digit
                    .iter()
                    .flat_map(|l| [*l as u32, (*l >> 32) as u32])
                    .collect::<Vec<_>>(),
            );
            assert!(digit < q);
            back = back * &q + digit;
        }
        assert_eq!(back, e);
    }

    /// `Fq4`'s arithmetic is `Fq12`'s on the elements with only `c0.c0` and `c1.c1`.
    #[test]
    fn fq4_is_a_subfield_of_fq12() {
        let mut elements = Elements(4);
        for _ in 0..4 {
            let (x, y) = (
                (elements.fq2(), elements.fq2()),
                (elements.fq2(), elements.fq2()),
            );
            assert_eq!(embed(&fq4_mul(&x, &y)), embed(&x) * embed(&y));
            let mut square = x;
            fq4_square(&mut square);
            assert_eq!(embed(&square), embed(&x).square());
            for k in 0..4 {
                assert_eq!(embed(&fq4_frobenius(&x, k)), embed(&x).frobenius_map(k));
            }
        }
    }

    /// The root found in two parts is the root taken whole, `u^e` for `e = 1 / lambda` modulo
    /// `(q^6 + 1) / r`, for every `u` that has one: `u = f^(q^6 - 1)` for an `r`-th power `f`.
    #[test]
    fn the_root_in_two_parts_is_the_root_taken_whole() {
        let integers = integers();
        let e = integers.lambda_root_in_u.to_u64_digits();
        let mut elements = Elements(169);
        for _ in 0..4 {
            let f = elements.fq12().pow(integers.r.to_u64_digits());
            let mut u = f;
            u.conjugate_in_place();
            u *= f.inverse().unwrap();
            assert_eq!(lambda_root(&u), u.pow(&e));
        }
    }

    /// The hook has a witness exactly when `f^h = 1`, computed whole: for `r`-th powers and for
    /// elements that are not.
    #[test]
    fn there_is_a_witness_exactly_when_the_final_exponentiation_is_1() {
        let integers = integers();
        let h = integers.h.to_u64_digits();
        let mut elements = Elements(381);
        for _ in 0..4 {
            let g = elements.fq12();
            let f = g.pow(integers.r.to_u64_digits());
            assert_eq!(f.pow(&h), Fq12::ONE);
            let c = witness(&f).expect("an r-th power has a witness");
            assert!(!c.is_zero());
            assert_ne!(g.pow(&h), Fq12::ONE);
            assert_eq!(witness(&g), None);
        }
        // Fq6 and the elements w * Fq6, where the root is -1, are inside: q^6 - 1 divides h.
        let in_fq6 = Fq12::new(elements.fq12().c0, Fq6::ZERO);
        assert!(witness(&in_fq6).is_some());
        let w = Fq12::new(Fq6::ZERO, Fq6::ONE);
        assert_eq!(witness(&w), Some(w));
        assert!(witness(&(w * in_fq6)).is_some());
        assert_eq!(witness(&Fq12::ZERO), None);
    }

    /// The time of a request: run it alone and in release,
    /// `cargo test --release -p pico-vm --lib -- --ignored --nocapture bls12_381_final_exp::tests::timing`.
    #[test]
    #[ignore = "a measurement: run it alone, in release, with --nocapture"]
    fn timing() {
        LazyLock::force(&CONSTANTS);
        let r = integers().r.to_u64_digits();
        let mut elements = Elements(7);
        let without: Vec<Fq12> = (0..24).map(|_| elements.fq12()).collect();
        let with: Vec<Fq12> = without.iter().map(|g| g.pow(&r)).collect();
        let time = |name: &str, inputs: &[Fq12]| {
            let start = Instant::now();
            for f in inputs {
                std::hint::black_box(witness(std::hint::black_box(f)));
            }
            println!(
                "{name}: {:?} a request",
                start.elapsed() / inputs.len() as u32
            );
        };
        for _ in 0..2 {
            time("with a witness", &with);
            time("without", &without);
        }
    }
}
