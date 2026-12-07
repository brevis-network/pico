use super::PrecompileMemory;
use ark_bls12_381::{Fq2Config as Bls381Fq2Config, FqConfig as Bls381FqConfig};
use ark_bn254::{Fq2Config as Bn254Fq2Config, FqConfig as Bn254FqConfig};
use ark_ff::{BigInt, BigInteger, Fp, Fp2, Fp2Config, MontBackend, MontConfig, PrimeField};
use ark_secp256k1::Fq as Secp256k1Fq;
use hybrid_array::typenum::Unsigned;
use pico_vm::chips::gadgets::{
    field::field_op::FieldOperation,
    utils::field_params::{FpOpField, NumWords},
};

/// Field operation (Fp) syscall implementation with span memory operations.
#[inline(always)]
pub fn fp_op<P: FpOpField>(
    core: &mut impl PrecompileMemory,
    op: FieldOperation,
    x_ptr: u64,
    y_ptr: u64,
) {
    assert!(x_ptr.is_multiple_of(4), "x_ptr is unaligned");
    assert!(y_ptr.is_multiple_of(4), "y_ptr is unaligned");

    use pico_vm::chips::gadgets::utils::field_params::FieldType;

    let clk = core.clk();
    let num_words = <P as NumWords>::WordsFieldElement::USIZE;

    // Dispatch based on field type to use appropriate limb size
    match P::FIELD_TYPE {
        FieldType::Secp256k1 => fp_op_secp256k1(core, op, x_ptr, y_ptr, clk, num_words),
        FieldType::Bn254 => fp_op_limbs::<Bn254FqConfig, 4>(core, op, x_ptr, y_ptr, clk, num_words),
        FieldType::Bls381 => {
            fp_op_limbs::<Bls381FqConfig, 6>(core, op, x_ptr, y_ptr, clk, num_words)
        }
    }
}

fn fp_op_secp256k1(
    core: &mut impl PrecompileMemory,
    op: FieldOperation,
    x_ptr: u64,
    y_ptr: u64,
    clk: u32,
    num_words: usize,
) {
    assert!(x_ptr.is_multiple_of(8), "x_ptr is unaligned");
    assert!(y_ptr.is_multiple_of(8), "y_ptr is unaligned");
    let num_dwords = num_words;
    let mut x_buf = [0u64; 4];
    let mut y_buf = [0u64; 4];

    core.read_mem_dword_span_snapshot_syscall(x_ptr, &mut x_buf[..num_dwords]);
    core.read_mem_dword_span_at_clk(y_ptr, &mut y_buf[..num_dwords], clk);

    let a_bytes = dwords_to_bytes(&x_buf[..num_dwords]);
    let b_bytes = dwords_to_bytes(&y_buf[..num_dwords]);
    let a = Secp256k1Fq::from_le_bytes_mod_order(&a_bytes);
    let b = Secp256k1Fq::from_le_bytes_mod_order(&b_bytes);

    let result = match op {
        FieldOperation::Add => a + b,
        FieldOperation::Sub => a - b,
        FieldOperation::Mul => a * b,
        _ => panic!("Unsupported operation"),
    };

    let result_dwords = result.into_bigint().0;
    core.write_mem_dword_span_at_clk(x_ptr, &result_dwords[..num_dwords], clk + 1);
}

/// Field operation (Fp2 Add/Sub) syscall implementation with span operations.
#[inline(always)]
pub fn fp2_addsub<P: FpOpField>(
    core: &mut impl PrecompileMemory,
    op: FieldOperation,
    x_ptr: u64,
    y_ptr: u64,
) {
    assert!(x_ptr.is_multiple_of(4), "x_ptr is unaligned");
    assert!(y_ptr.is_multiple_of(4), "y_ptr is unaligned");
    assert!(
        matches!(op, FieldOperation::Add | FieldOperation::Sub),
        "Invalid operation"
    );

    use pico_vm::chips::gadgets::utils::field_params::FieldType;

    let clk = core.clk();
    let num_words = <P as NumWords>::WordsCurvePoint::USIZE;

    // Dispatch based on field type
    match P::FIELD_TYPE {
        FieldType::Secp256k1 => fp2_addsub_secp256k1(core, op, x_ptr, y_ptr, clk, num_words),
        FieldType::Bn254 => {
            fp2_op_limbs::<Bn254FqConfig, Bn254Fq2Config, 4>(core, op, x_ptr, y_ptr, clk, num_words)
        }
        FieldType::Bls381 => fp2_op_limbs::<Bls381FqConfig, Bls381Fq2Config, 6>(
            core, op, x_ptr, y_ptr, clk, num_words,
        ),
    }
}

fn fp2_addsub_secp256k1(
    _core: &mut impl PrecompileMemory,
    _op: FieldOperation,
    _x_ptr: u64,
    _y_ptr: u64,
    _clk: u32,
    _num_words: usize,
) {
    panic!("secp256k1 does not use Fp2");
}

/// Field operation (Fp2 Mul) syscall implementation with span operations.
#[inline(always)]
pub fn fp2_mul<P: FpOpField>(core: &mut impl PrecompileMemory, x_ptr: u64, y_ptr: u64) {
    assert!(x_ptr.is_multiple_of(4), "x_ptr is unaligned");
    assert!(y_ptr.is_multiple_of(4), "y_ptr is unaligned");

    use pico_vm::chips::gadgets::utils::field_params::FieldType;

    let clk = core.clk();
    let num_words = <P as NumWords>::WordsCurvePoint::USIZE;

    // Dispatch based on field type
    match P::FIELD_TYPE {
        FieldType::Secp256k1 => fp2_mul_secp256k1(core, x_ptr, y_ptr, clk, num_words),
        FieldType::Bn254 => fp2_op_limbs::<Bn254FqConfig, Bn254Fq2Config, 4>(
            core,
            FieldOperation::Mul,
            x_ptr,
            y_ptr,
            clk,
            num_words,
        ),
        FieldType::Bls381 => fp2_op_limbs::<Bls381FqConfig, Bls381Fq2Config, 6>(
            core,
            FieldOperation::Mul,
            x_ptr,
            y_ptr,
            clk,
            num_words,
        ),
    }
}

fn fp2_mul_secp256k1(
    _core: &mut impl PrecompileMemory,
    _x_ptr: u64,
    _y_ptr: u64,
    _clk: u32,
    _num_words: usize,
) {
    panic!("secp256k1 does not use Fp2");
}

fn dwords_to_bytes(values: &[u64]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect::<Vec<u8>>()
}

/// bn254 and bls12-381 elements in `N` 64-bit limbs, computed on the guest's limbs as they are:
/// no byte vector and no conversion into or out of Montgomery form.
///
/// arkworks keeps an element `v` as the limbs of `v·R mod p`. Handing it the guest's limbs `a`
/// unconverted makes it hold `a·R⁻¹`, and its arithmetic is exact on that value. Sums and
/// differences keep the factor, so their limbs are `a ± b mod p`. A product holds `a·b·R⁻²`; one
/// multiplication by the element held as `R²` (that is, `R`) makes it `a·b·R⁻¹`, whose limbs are
/// `a·b mod p`. The result is canonical, as the interpreter's is.
type Mont<C, const N: usize> = Fp<MontBackend<C, N>, N>;

/// The guest's limbs reduced below the modulus, held unconverted. The interpreter's `Fp` ops reduce
/// each operand first; its `Fp2` ops reduce only the result, which is the same value, except that
/// its `Fp2` sub panics when a coordinate of `y` exceeds `x`'s by more than `p`. Guest values are almost always canonical; the loop runs at most `2^(64N) / p` times.
#[inline(always)]
fn unconverted<C: MontConfig<N>, const N: usize>(limbs: [u64; N]) -> Mont<C, N> {
    let mut value = BigInt(limbs);
    while value >= C::MODULUS {
        value.sub_with_borrow(&C::MODULUS);
    }
    Fp::new_unchecked(value)
}

#[inline(always)]
fn fp_limbs<C: MontConfig<N>, const N: usize>(
    op: FieldOperation,
    x: [u64; N],
    y: [u64; N],
) -> [u64; N] {
    let (a, b) = (unconverted::<C, N>(x), unconverted::<C, N>(y));
    let result = match op {
        FieldOperation::Add => a + b,
        FieldOperation::Sub => a - b,
        FieldOperation::Mul => a * b * Mont::<C, N>::new_unchecked(C::R2),
        _ => panic!("Unsupported operation"),
    };
    result.0 .0
}

#[inline(always)]
fn fp2_limbs<C: MontConfig<N>, P: Fp2Config<Fp = Mont<C, N>>, const N: usize>(
    op: FieldOperation,
    [x0, x1]: [[u64; N]; 2],
    [y0, y1]: [[u64; N]; 2],
) -> [[u64; N]; 2] {
    let a = Fp2::<P>::new(unconverted(x0), unconverted(x1));
    let b = Fp2::<P>::new(unconverted(y0), unconverted(y1));
    let result = match op {
        FieldOperation::Add => a + b,
        FieldOperation::Sub => a - b,
        FieldOperation::Mul => {
            let mut product = a * b;
            let r2 = Mont::<C, N>::new_unchecked(C::R2);
            product.c0 *= r2;
            product.c1 *= r2;
            product
        }
        _ => panic!("Invalid operation"),
    };
    [result.c0.0 .0, result.c1.0 .0]
}

fn fp_op_limbs<C: MontConfig<N>, const N: usize>(
    core: &mut impl PrecompileMemory,
    op: FieldOperation,
    x_ptr: u64,
    y_ptr: u64,
    clk: u32,
    num_dwords: usize,
) {
    assert!(x_ptr.is_multiple_of(8), "x_ptr is unaligned");
    assert!(y_ptr.is_multiple_of(8), "y_ptr is unaligned");
    assert_eq!(num_dwords, N);
    let mut x = [0u64; N];
    let mut y = [0u64; N];
    core.read_mem_dword_span_snapshot_syscall(x_ptr, &mut x);
    core.read_mem_dword_span_at_clk(y_ptr, &mut y, clk);
    core.write_mem_dword_span_at_clk(x_ptr, &fp_limbs::<C, N>(op, x, y), clk + 1);
}

/// An fp2 element in guest memory is `c0` then `c1`, `N` dwords each.
fn fp2_op_limbs<C: MontConfig<N>, P: Fp2Config<Fp = Mont<C, N>>, const N: usize>(
    core: &mut impl PrecompileMemory,
    op: FieldOperation,
    x_ptr: u64,
    y_ptr: u64,
    clk: u32,
    num_dwords: usize,
) {
    assert!(x_ptr.is_multiple_of(8), "x_ptr is unaligned");
    assert!(y_ptr.is_multiple_of(8), "y_ptr is unaligned");
    assert_eq!(num_dwords, 2 * N);
    let mut x = [[0u64; N]; 2];
    let mut y = [[0u64; N]; 2];
    core.read_mem_dword_span_snapshot_syscall(x_ptr, x.as_flattened_mut());
    core.read_mem_dword_span_at_clk(y_ptr, y.as_flattened_mut(), clk);
    let result = fp2_limbs::<C, P, N>(op, x, y);
    core.write_mem_dword_span_at_clk(x_ptr, result.as_flattened(), clk + 1);
}

#[cfg(test)]
mod tests {
    //! The fixed-limb handlers against the arithmetic they replace (arkworks through bytes and
    //! Montgomery form) and against the interpreter's (`BigUint`), which the replay workers run,
    //! on every operand it does not panic on. `FIELD_LIMBS_CASES` sets the random cases per operation and
    //! field (default 20,000).
    use super::*;
    use num::{BigUint, One, Zero};

    const OPS: [FieldOperation; 3] = [
        FieldOperation::Add,
        FieldOperation::Sub,
        FieldOperation::Mul,
    ];

    /// Today's handler arithmetic, as it was before the fixed limbs.
    fn ark_fp<F: PrimeField<BigInt = BigInt<N>>, const N: usize>(
        op: FieldOperation,
        x: [u64; N],
        y: [u64; N],
    ) -> [u64; N] {
        let a = F::from_le_bytes_mod_order(&dwords_to_bytes(&x));
        let b = F::from_le_bytes_mod_order(&dwords_to_bytes(&y));
        let result = match op {
            FieldOperation::Add => a + b,
            FieldOperation::Sub => a - b,
            FieldOperation::Mul => a * b,
            _ => unreachable!(),
        };
        result.into_bigint().0
    }

    fn ark_fp2<P: Fp2Config, const N: usize>(
        op: FieldOperation,
        [x0, x1]: [[u64; N]; 2],
        [y0, y1]: [[u64; N]; 2],
    ) -> [[u64; N]; 2]
    where
        P::Fp: PrimeField<BigInt = BigInt<N>>,
    {
        let fq = |limbs: [u64; N]| P::Fp::from_le_bytes_mod_order(&dwords_to_bytes(&limbs));
        let a = Fp2::<P>::new(fq(x0), fq(x1));
        let b = Fp2::<P>::new(fq(y0), fq(y1));
        let result = match op {
            FieldOperation::Add => a + b,
            FieldOperation::Sub => a - b,
            FieldOperation::Mul => a * b,
            _ => unreachable!(),
        };
        [result.c0.into_bigint().0, result.c1.into_bigint().0]
    }

    fn big<const N: usize>(limbs: [u64; N]) -> BigUint {
        BigUint::from_slice(
            &limbs
                .iter()
                .flat_map(|d| [*d as u32, (*d >> 32) as u32])
                .collect::<Vec<_>>(),
        )
    }

    fn limbs<const N: usize>(value: &BigUint) -> [u64; N] {
        let mut out = [0u64; N];
        for (o, d) in out.iter_mut().zip(value.to_u64_digits()) {
            *o = d;
        }
        out
    }

    /// The interpreter's formula, `vm`'s `FpSyscall`.
    fn interpreter(op: FieldOperation, a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
        let (a, b) = (a % p, b % p);
        match op {
            FieldOperation::Add => (a + b) % p,
            FieldOperation::Sub => ((a + p) - b) % p,
            FieldOperation::Mul => (a * b) % p,
            _ => unreachable!(),
        }
    }

    /// The interpreter's formulas, `vm`'s `Fp2AddSubSyscall` and `Fp2MulSyscall`, with `u² = -1`,
    /// both fields' non-residue. Add and sub take the operands unreduced; `None` where its sub
    /// panics (a coordinate of `b` above `a`'s plus `p`).
    fn interpreter_fp2(
        op: FieldOperation,
        [a0, a1]: [&BigUint; 2],
        [b0, b1]: [&BigUint; 2],
        p: &BigUint,
    ) -> Option<[BigUint; 2]> {
        match op {
            FieldOperation::Add => Some([(a0 + b0) % p, (a1 + b1) % p]),
            FieldOperation::Sub if b0 > &(a0 + p) || b1 > &(a1 + p) => None,
            FieldOperation::Sub => Some([(a0 + p - b0) % p, (a1 + p - b1) % p]),
            FieldOperation::Mul => {
                let (a0b0, a1b1) = ((a0 * b0) % p, (a1 * b1) % p);
                Some([(p + a0b0 - a1b1) % p, ((a0 * b1) % p + (a1 * b0) % p) % p])
            }
            _ => unreachable!(),
        }
    }

    /// splitmix64: fixed seed, no dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    /// 0, 1, p − 1, p, p + 1, the largest multiple of p below 2^(64N) and its neighbours, and
    /// 2^(64N) − 1.
    fn edges<const N: usize>(p: &BigUint) -> Vec<[u64; N]> {
        let top = (BigUint::one() << (64 * N)) - 1u32;
        let k_p = &top / p * p;
        [
            BigUint::zero(),
            BigUint::one(),
            p - 1u32,
            p.clone(),
            p + 1u32,
            &k_p - 1u32,
            k_p.clone(),
            &k_p + 1u32,
            top,
        ]
        .iter()
        .map(limbs::<N>)
        .collect()
    }

    /// Half the draws below p (the guest's usual operand), half anywhere in 2^(64N).
    fn draw<const N: usize>(rng: &mut Rng, p: &BigUint) -> [u64; N] {
        let raw: [u64; N] = std::array::from_fn(|_| rng.next());
        if rng.next() & 1 == 0 {
            limbs(&(big(raw) % p))
        } else {
            raw
        }
    }

    fn cases() -> usize {
        std::env::var("FIELD_LIMBS_CASES").map_or(20_000, |v| v.parse().unwrap())
    }

    fn check_fp<C: MontConfig<N>, const N: usize>(seed: u64) {
        let p = big(C::MODULUS.0);
        let edges = edges::<N>(&p);
        let mut rng = Rng(seed);
        for op in OPS {
            let pairs = edges
                .iter()
                .flat_map(|x| edges.iter().map(move |y| (*x, *y)))
                .chain((0..cases()).map(|_| (draw::<N>(&mut rng, &p), draw::<N>(&mut rng, &p))))
                .collect::<Vec<_>>();
            for (x, y) in pairs {
                let got = fp_limbs::<C, N>(op, x, y);
                assert_eq!(
                    got,
                    ark_fp::<Mont<C, N>, N>(op, x, y),
                    "{op:?} {x:x?} {y:x?}"
                );
                assert_eq!(got, limbs(&interpreter(op, &big(x), &big(y), &p)), "{op:?}");
            }
        }
    }

    fn check_fp2<C: MontConfig<N>, P: Fp2Config<Fp = Mont<C, N>>, const N: usize>(seed: u64) {
        let p = big(C::MODULUS.0);
        let edges = edges::<N>(&p);
        let mut rng = Rng(seed);
        for op in OPS {
            // Every edge in each coordinate against a random partner, then random elements.
            let mut pairs = Vec::new();
            for e in &edges {
                let mut r = || draw::<N>(&mut rng, &p);
                pairs.push(([*e, r()], [r(), *e]));
                pairs.push(([r(), *e], [*e, *e]));
                pairs.push(([*e, *e], [r(), r()]));
            }
            for _ in 0..cases() {
                let mut r = || draw::<N>(&mut rng, &p);
                pairs.push(([r(), r()], [r(), r()]));
            }
            for (x, y) in pairs {
                let got = fp2_limbs::<C, P, N>(op, x, y);
                let ark = ark_fp2::<P, N>(op, x, y);
                assert_eq!(got, ark, "{op:?} {x:x?} {y:x?}");
                let want =
                    interpreter_fp2(op, [&big(x[0]), &big(x[1])], [&big(y[0]), &big(y[1])], &p);
                if let Some(want) = want {
                    assert_eq!(got, [limbs(&want[0]), limbs(&want[1])], "{op:?}");
                }
            }
        }
    }

    #[test]
    fn bn254_fp_on_fixed_limbs_equals_todays_handler_and_the_interpreter() {
        check_fp::<Bn254FqConfig, 4>(1);
    }

    #[test]
    fn bls12_381_fp_on_fixed_limbs_equals_todays_handler_and_the_interpreter() {
        check_fp::<Bls381FqConfig, 6>(2);
    }

    #[test]
    fn bn254_fp2_on_fixed_limbs_equals_todays_handler_and_the_interpreter() {
        check_fp2::<Bn254FqConfig, Bn254Fq2Config, 4>(3);
    }

    #[test]
    fn bls12_381_fp2_on_fixed_limbs_equals_todays_handler_and_the_interpreter() {
        check_fp2::<Bls381FqConfig, Bls381Fq2Config, 6>(4);
    }
}
