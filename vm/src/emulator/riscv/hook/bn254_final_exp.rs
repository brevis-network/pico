//! A witness that the final exponentiation of a BN254 Miller loop's output is 1.
//!
//! The pairing check asks whether `f^h = 1` for `h = (q^12 - 1) / r`. That holds exactly when
//! there are `c != 0` and `i` in `{0, 1, 2}` with `f * w^i = c^lambda`, where
//! `lambda = 6x + 2 + q - q^2 + q^3` is the multiple of `r` the Miller loop walks and `w` a 27th
//! root of unity: Novakovic and Eagen, "On Proving Pairings", ePrint 2024/640. The guest checks
//! that equation in place of the final exponentiation, and its result depends on nothing else.
//! This hook finds `c` and `i`, or says there are none.
//!
//! The elements with `f^h = 1` are a cyclic group of order `h = 27 * l`, with 3 not in `l`: the
//! product of its part of order 27, the powers of `w`, and its part of order `l`. In the second
//! `lambda` has an inverse; in the first the equation is solved by looking.
//!
//! Each part is a power of `f` with an exponent of about 2,790 bits. In base `q` such an exponent
//! has twelve digits of at most 254 bits, and `f^(q^k)` is a Frobenius map, so the power is a
//! product of twelve powers with 254-bit exponents, which share their squarings. How the host
//! finds `c` changes nothing in the guest; the emulation waits for the hook, so its time counts.

use ark_bn254::{Fq, Fq12, Fq2, Fq6};
use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField, Zero};
use num_bigint::BigUint;
use std::sync::LazyLock;

/// The bytes of a coefficient in `Fq`, and of an element of `Fq12`.
const FQ_BYTES: usize = 32;
const FQ12_BYTES: usize = 12 * FQ_BYTES;

/// An exponent below `q^12` in base `q`: twelve digits, the lowest first, each as four 64-bit
/// limbs, the lowest first.
type Digits = [[u64; 4]; 12];

/// For each `k` below 12, `f^(q^k)` to the powers 0 to 15.
type Tables = [[Fq12; 16]; 12];

struct Constants {
    /// The powers of `w`, the 27th root of unity the guest multiplies by.
    roots: [Fq12; 27],
    /// Raising to this is the projection to the part of order 27.
    to_part_27: Digits,
    /// Raising to this is the projection to the part of order `l`, then the inverse of raising
    /// to `lambda` there.
    lambda_root_in_part_l: Digits,
    lambda_mod_27: usize,
    /// `6x + 2`, the power of `c` in the guest's equation.
    six_x_plus_two: Vec<u64>,
}

static CONSTANTS: LazyLock<Constants> = LazyLock::new(|| {
    let x = BigUint::from(4965661367192848881u64);
    let q = 36u8 * x.pow(4) + 36u8 * x.pow(3) + 24u8 * x.pow(2) + 6u8 * &x + 1u8;
    let r = 36u8 * x.pow(4) + 36u8 * x.pow(3) + 18u8 * x.pow(2) + 6u8 * &x + 1u8;
    let order = q.pow(12) - 1u8;
    let h = &order / &r;
    let lambda = 6u8 * &x + 2u8 + &q + q.pow(3) - q.pow(2);
    let twenty_seven = BigUint::from(27u8);
    let l = &h / &twenty_seven;
    let inverse = |a: &BigUint, m: &BigUint| a.modinv(m).expect("coprime");

    // `w` is the tower's generator to the power (q^12 - 1) / 27: a multiple of `v`.
    let generator = Fq12::new(Fq6::ZERO, Fq6::ONE);
    let w = generator.pow((&order / &twenty_seven).to_u64_digits());
    let mut roots = [Fq12::ONE; 27];
    for j in 1..27 {
        roots[j] = roots[j - 1] * w;
    }
    assert!(roots[26] * w == Fq12::ONE && roots[9] != Fq12::ONE);

    Constants {
        roots,
        to_part_27: in_base_q(&(&l * inverse(&l, &twenty_seven) % &h), &q),
        lambda_root_in_part_l: in_base_q(
            &(&twenty_seven * inverse(&twenty_seven, &l) % &h * inverse(&lambda, &l) % &h),
            &q,
        ),
        lambda_mod_27: (&lambda % &twenty_seven)
            .to_u64_digits()
            .first()
            .copied()
            .unwrap_or(0) as usize,
        six_x_plus_two: (6u8 * &x + 2u8).to_u64_digits(),
    }
});

/// `e`, which is below `q^12`, in base `q`.
fn in_base_q(e: &BigUint, q: &BigUint) -> Digits {
    let mut rest = e.clone();
    let mut digits = [[0; 4]; 12];
    for digit in &mut digits {
        for (limb, value) in digit.iter_mut().zip((&rest % q).to_u64_digits()) {
            *limb = value;
        }
        rest /= q;
    }
    assert_eq!(rest.bits(), 0, "an exponent below q^12");
    digits
}

/// The tables [`pow_in_base_q`] takes for `f`.
fn tables(f: &Fq12) -> Box<Tables> {
    let mut tables = Box::new([[Fq12::ONE; 16]; 12]);
    for (k, table) in tables.iter_mut().enumerate() {
        let base = f.frobenius_map(k);
        for d in 1..16 {
            table[d] = table[d - 1] * base;
        }
    }
    tables
}

/// `f^e`, for the tables of `f` and `e` in base `q`: the product over `k` of `f^(q^k)` to the
/// `k`-th digit, taking four bits of every digit at a time.
fn pow_in_base_q(tables: &Tables, e: &Digits) -> Fq12 {
    let mut power = Fq12::ONE;
    for window in (0..64).rev() {
        if window != 63 {
            for _ in 0..4 {
                power.square_in_place();
            }
        }
        for (table, digit) in tables.iter().zip(e) {
            let bits = (digit[window / 16] >> (4 * (window % 16))) & 0xf;
            if bits != 0 {
                power *= table[bits as usize];
            }
        }
    }
    power
}

/// `f` as its twelve coefficients in `Fq`, big-endian in 32 bytes each and below the modulus:
/// those of `c0` before those of `c1`, and in each the three coefficients in `Fq2` in order,
/// real part first. Answered with the one byte 0 when the final exponentiation of `f` is not 1,
/// and otherwise with the byte 1, then `i`, then `c` in the same layout, where
/// `f * w^i = c^lambda`.
pub fn hook_bn254_final_exp(buf: &[u8]) -> Vec<Vec<u8>> {
    assert_eq!(
        buf.len(),
        FQ12_BYTES,
        "final exponentiation hook: the element takes 384 bytes"
    );
    let coefficients: Vec<Fq> = buf
        .as_chunks::<FQ_BYTES>()
        .0
        .iter()
        .map(|bytes| {
            assert!(
                BigUint::from_bytes_be(bytes) < BigUint::from(Fq::MODULUS),
                "final exponentiation hook: a coefficient that is not below the modulus"
            );
            Fq::from_be_bytes_mod_order(bytes)
        })
        .collect();
    let c = |i: usize| Fq2::new(coefficients[2 * i], coefficients[2 * i + 1]);
    let f = Fq12::new(Fq6::new(c(0), c(1), c(2)), Fq6::new(c(3), c(4), c(5)));

    let Some((c, i)) = witness(&f) else {
        return vec![vec![0]];
    };
    let mut answer = vec![1, i];
    for fq6 in [c.c0, c.c1] {
        for fq2 in [fq6.c0, fq6.c1, fq6.c2] {
            for fq in [fq2.c0, fq2.c1] {
                answer.extend(fq.into_bigint().to_bytes_be());
            }
        }
    }
    vec![answer]
}

/// `c` and `i` with `f * w^i = c^lambda`, if the final exponentiation of `f` is 1.
fn witness(f: &Fq12) -> Option<(Fq12, u8)> {
    let constants = &*CONSTANTS;
    if f.is_zero() {
        return None;
    }
    let tables = tables(f);
    // The part of order 27 is `w^j`. An `f` whose final exponentiation is not 1 need not have
    // one among the powers of `w`.
    let part_27 = pow_in_base_q(&tables, &constants.to_part_27);
    let j = constants.roots.iter().position(|root| *root == part_27)?;
    // `c`'s part of order 27 is `w^t` with `lambda * t = j + i` modulo 27. 3 divides `lambda`
    // once, so exactly one `i` has such a `t`.
    let (i, t) = (0..3).find_map(|i| {
        (0..27)
            .find(|t| (constants.lambda_mod_27 * t) % 27 == (j + i) % 27)
            .map(|t| (i, t))
    })?;
    let c = constants.roots[t] * pow_in_base_q(&tables, &constants.lambda_root_in_part_l);
    // The formulas give a witness exactly when the final exponentiation of `f` is 1. This is the
    // equation the guest checks: `f * w^i = c^lambda`, with the power of `q^2` on the left.
    let left = *f * constants.roots[i] * c.frobenius_map(2);
    let right = c.pow(&constants.six_x_plus_two) * c.frobenius_map(1) * c.frobenius_map(3);
    (left == right).then_some((c, i as u8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Fr;
    use std::time::Instant;

    /// The first version: each power with its exponent whole, and the check as
    /// `c^lambda = f * w^i`.
    struct Plain {
        to_part_27: Vec<u64>,
        lambda_root_in_part_l: Vec<u64>,
        lambda: Vec<u64>,
    }

    impl Plain {
        fn new() -> Self {
            let x = BigUint::from(4965661367192848881u64);
            let q = 36u8 * x.pow(4) + 36u8 * x.pow(3) + 24u8 * x.pow(2) + 6u8 * &x + 1u8;
            let r = 36u8 * x.pow(4) + 36u8 * x.pow(3) + 18u8 * x.pow(2) + 6u8 * &x + 1u8;
            let h = (q.pow(12) - 1u8) / &r;
            let lambda = 6u8 * &x + 2u8 + &q + q.pow(3) - q.pow(2);
            let twenty_seven = BigUint::from(27u8);
            let l = &h / &twenty_seven;
            let inverse = |a: &BigUint, m: &BigUint| a.modinv(m).unwrap();
            Self {
                to_part_27: (&l * inverse(&l, &twenty_seven) % &h).to_u64_digits(),
                lambda_root_in_part_l: (&twenty_seven * inverse(&twenty_seven, &l) % &h
                    * inverse(&lambda, &l)
                    % &h)
                    .to_u64_digits(),
                lambda: lambda.to_u64_digits(),
            }
        }

        fn witness(&self, f: &Fq12) -> Option<(Fq12, u8)> {
            let constants = &*CONSTANTS;
            if f.is_zero() {
                return None;
            }
            let part_27 = f.pow(&self.to_part_27);
            let j = constants.roots.iter().position(|root| *root == part_27)?;
            let (i, t) = (0..3).find_map(|i| {
                (0..27)
                    .find(|t| (constants.lambda_mod_27 * t) % 27 == (j + i) % 27)
                    .map(|t| (i, t))
            })?;
            let c = constants.roots[t] * f.pow(&self.lambda_root_in_part_l);
            (c.pow(&self.lambda) == *f * constants.roots[i]).then_some((c, i as u8))
        }
    }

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
            let bytes: Vec<u8> = (0..4).flat_map(|_| self.next().to_le_bytes()).collect();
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

    #[test]
    fn a_digit_in_base_q_is_below_q_and_the_digits_give_the_exponent() {
        let q = BigUint::from(Fq::MODULUS);
        let e = q.pow(12) - 2u8;
        let digits = in_base_q(&e, &q);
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

    /// The witness in base `q` is the first version's, byte for byte, on elements with a witness
    /// (r-th powers) and on elements without.
    #[test]
    fn the_witness_in_base_q_is_the_first_versions() {
        let plain = Plain::new();
        let mut elements = Elements(169);
        let mut seen = [false; 3];
        for _ in 0..8 {
            let g = elements.fq12();
            let f = g.pow(Fr::MODULUS);
            let ours = witness(&f);
            assert_eq!(ours, plain.witness(&f));
            let (_, i) = ours.expect("an r-th power has a witness");
            seen[usize::from(i)] = true;
            assert_eq!(witness(&g), None);
            assert_eq!(plain.witness(&g), None);
        }
        assert!(seen.iter().filter(|seen| **seen).count() >= 2);
    }

    /// The time of a request, against the first version's: run it alone and in release,
    /// `cargo test --release -p pico-vm --lib -- --ignored --nocapture bn254_final_exp::tests::timing`.
    #[test]
    #[ignore = "a measurement: run it alone, in release, with --nocapture"]
    fn timing() {
        let plain = Plain::new();
        LazyLock::force(&CONSTANTS);
        let mut elements = Elements(7);
        let without: Vec<Fq12> = (0..24).map(|_| elements.fq12()).collect();
        let with: Vec<Fq12> = without.iter().map(|g| g.pow(Fr::MODULUS)).collect();
        let time = |name: &str, run: &dyn Fn(&Fq12) -> Option<(Fq12, u8)>, inputs: &[Fq12]| {
            let start = Instant::now();
            for f in inputs {
                std::hint::black_box(run(std::hint::black_box(f)));
            }
            println!(
                "{name}: {:?} a request",
                start.elapsed() / inputs.len() as u32
            );
        };
        for _ in 0..2 {
            time("base q, with a witness", &witness, &with);
            time(
                "first version, with a witness",
                &|f: &Fq12| plain.witness(f),
                &with,
            );
            time("base q, without", &witness, &without);
            time(
                "first version, without",
                &|f: &Fq12| plain.witness(f),
                &without,
            );
        }
    }
}
