use crate::chips::gadgets::utils::polynomial::Polynomial;
use num::{BigUint, Zero};
use p3_field::PrimeField32;

/// `b^(p - 2) mod p` for a prime `p`: the inverse of `b`, and 0 for `b = 0`, as Fermat's little
/// theorem gives it. The inverse comes from an extended GCD, the same number at a small fraction of
/// the cost of the power: about 1 µs against 35–85 µs for 381 bits.
pub fn inverse_mod_prime(b: &BigUint, p: &BigUint) -> BigUint {
    use dashu::integer::{fast_div::ConstDivisor, UBig};

    let ring = ConstDivisor::new(UBig::from_le_bytes(&p.to_bytes_le()));
    match ring.reduce(UBig::from_le_bytes(&b.to_bytes_le())).inv() {
        Some(inverse) => BigUint::from_bytes_le(&inverse.residue().to_le_bytes()),
        // Modulo a prime only 0 has no inverse, and its power is 0.
        None => BigUint::zero(),
    }
}

#[inline]
fn biguint_to_field<F: PrimeField32>(num: BigUint) -> F {
    let mut x = F::ZERO;
    let mut power = F::from_u32(1u32);
    let base = F::from_u64((1 << 32) % F::ORDER_U64);
    let digits = num.iter_u32_digits();
    for digit in digits.into_iter() {
        x += F::from_u32(digit) * power;
        power *= base;
    }
    x
}

#[inline]
pub fn compute_root_quotient_and_shift<F: PrimeField32>(
    p_vanishing: &Polynomial<F>,
    offset: usize,
    nb_bits_per_limb: u32,
    nb_limbs: usize,
) -> Vec<F> {
    // Evaluate the vanishing polynomial at x = 2^nb_bits_per_limb.

    let p_vanishing_eval = p_vanishing
        .coefficients()
        .iter()
        .enumerate()
        .map(|(i, x)| {
            biguint_to_field::<F>(BigUint::from(2u32) << (nb_bits_per_limb * i as u32)) * *x
        })
        .sum::<F>();
    debug_assert_eq!(p_vanishing_eval, F::ZERO);

    // Compute the witness polynomial by witness(x) = vanishing(x) / (x - 2^nb_bits_per_limb).
    let root_monomial = F::from_u32(2u32.pow(nb_bits_per_limb));
    let p_quotient = p_vanishing.root_quotient(root_monomial);
    debug_assert_eq!(p_quotient.degree(), p_vanishing.degree() - 1);

    // Sanity Check #1: For all i, |w_i| < 2^20 to prevent overflows.
    let offset_u64 = offset as u64;
    for c in p_quotient.coefficients().iter() {
        debug_assert!(c.neg().as_canonical_u64() < offset_u64 || c.as_canonical_u64() < offset_u64);
    }

    // Sanity Check #2: w(x) * (x - 2^nb_bits_per_limb) = vanishing(x).
    let x_minus_root = Polynomial::<F>::from_coefficients(&[-root_monomial, F::ONE]);
    debug_assert_eq!((&p_quotient * &x_minus_root), *p_vanishing);

    let mut p_quotient_coefficients = p_quotient.as_coefficients();
    p_quotient_coefficients.resize(nb_limbs, F::ZERO);

    // Shifting the witness polynomial to make it positive
    p_quotient_coefficients
        .into_iter()
        .map(|x| x + F::from_u64(offset_u64))
        .collect::<Vec<F>>()
}

#[inline]
pub fn split_u16_limbs_to_u8_limbs<F: PrimeField32>(slice: &[F]) -> (Vec<F>, Vec<F>) {
    (
        slice
            .iter()
            .map(|x| x.as_canonical_u64() as u8)
            .map(|x| F::from_u8(x))
            .collect(),
        slice
            .iter()
            .map(|x| (x.as_canonical_u64() >> 8) as u8)
            .map(|x| F::from_u8(x))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::inverse_mod_prime;
    use crate::chips::gadgets::{
        curves::{
            edwards::ed25519::Ed25519BaseField,
            weierstrass::{
                bls381::Bls381BaseField, bn254::Bn254BaseField, secp256k1::Secp256k1BaseField,
                secp256r1::Secp256r1BaseField,
            },
        },
        utils::field_params::FieldParameters,
    };
    use num::{BigUint, One, Zero};

    /// The extended GCD gives what the power gives, 0 and numbers past the modulus included, in
    /// the base fields of the curves whose chips divide.
    #[test]
    fn inverse_mod_prime_is_the_power() {
        for p in [
            Bls381BaseField::modulus(),
            Bn254BaseField::modulus(),
            Secp256k1BaseField::modulus(),
            Secp256r1BaseField::modulus(),
            Ed25519BaseField::modulus(),
        ] {
            let mut x = BigUint::from(0x1234_5678_9abc_def0u64);
            let mut cases = vec![
                BigUint::zero(),
                BigUint::one(),
                BigUint::from(2u32),
                &p - 1u32,
                p.clone(),
                &p + 5u32,
            ];
            for _ in 0..64 {
                x = (&x * &x + 7u32) % &p;
                cases.push(x.clone());
            }
            for b in cases {
                assert_eq!(
                    inverse_mod_prime(&b, &p),
                    b.modpow(&(&p - 2u32), &p),
                    "b = {b}, p = {p}"
                );
            }
        }
    }
}
