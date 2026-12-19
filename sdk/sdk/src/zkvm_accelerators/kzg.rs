//! EIP-4844 point evaluation: the KZG proof check, on the BLS12-381 pairing. The caller checks
//! the versioned hash.

use bls12_381::{multi_miller_loop, G1Affine, G1Projective, G2LineCoeffs, G2Prepared, Scalar};

use super::{arg, out, ZkvmStatus, ZKVM_EFAIL, ZKVM_EOK};

// `NEG_G2_RAW` and `TAU_G2_RAW`: the lines of `-G2` and `[τ]G2`, from the build script.
include!(concat!(env!("OUT_DIR"), "/kzg_lines.rs"));

/// The Miller-loop lines of `-G2`.
static NEG_G2: [G2LineCoeffs; G2Prepared::LINES] = lines(&NEG_G2_RAW);
/// The Miller-loop lines of `[τ]G2`.
static TAU_G2: [G2LineCoeffs; G2Prepared::LINES] = lines(&TAU_G2_RAW);

/// A prepared point's lines from the build script's limbs, at compile time.
const fn lines(raw: &[[[u64; 6]; 6]; G2Prepared::LINES]) -> [G2LineCoeffs; G2Prepared::LINES] {
    let mut lines = [G2LineCoeffs::from_raw_unchecked([[0; 6]; 6]); G2Prepared::LINES];
    let mut i = 0;
    while i < G2Prepared::LINES {
        lines[i] = G2LineCoeffs::from_raw_unchecked(raw[i]);
        i += 1;
    }
    lines
}

/// `zkvm_status zkvm_kzg_point_eval(const zkvm_kzg_commitment* commitment, const
/// zkvm_kzg_field_element* z, const zkvm_kzg_field_element* y, const zkvm_kzg_proof* proof, bool*
/// verified)`: whether `proof` shows that the polynomial committed to evaluates to `y` at `z`.
/// A malformed point or field element fails.
///
/// # Safety
///
/// `commitment` and `proof` point to 48 bytes, `z` and `y` to 32, `verified` to a `bool`.
#[cfg_attr(target_os = "zkvm", no_mangle)]
pub unsafe extern "C" fn zkvm_kzg_point_eval(
    commitment: *const [u8; 48],
    z: *const [u8; 32],
    y: *const [u8; 32],
    proof: *const [u8; 48],
    verified: *mut bool,
) -> ZkvmStatus {
    const F: &str = "zkvm_kzg_point_eval";
    let (commitment, proof) = (arg(commitment, F, "commitment"), arg(proof, F, "proof"));
    let (z, y) = (arg(z, F, "z"), arg(y, F, "y"));
    let verified = out(verified, F, "verified");
    let decoded = (|| {
        Some((
            g1_compressed(&commitment)?,
            field_element(&z)?,
            field_element(&y)?,
            g1_compressed(&proof)?,
        ))
    })();
    let Some((commitment, z, y, proof)) = decoded else {
        return ZKVM_EFAIL;
    };
    verified.write(verify(commitment, z, y, proof));
    ZKVM_EOK
}

/// `e(C - [y]G1 + [z]π, -G2) * e(π, [τ]G2) == 1`, the same check as `e(C - [y]G1, -G2) *
/// e(π, [τ - z]G2) == 1` with `[z]π` moved to the first pairing: both G2 points are then
/// constants, prepared at compile time, and there is no product on G2.
fn verify(commitment: G1Affine, z: Scalar, y: Scalar, proof: G1Affine) -> bool {
    // `[z]π - [y]G1` as one variable-time multiscalar multiplication: in the zkVM it runs on the
    // curve precompiles. The inputs are public, and both points are in the subgroup, as the
    // endomorphism split needs: the generator, and a proof that `from_compressed` checked.
    let lhs = G1Affine::from(
        G1Projective::msm_variable_base(
            &[G1Projective::from(proof), G1Projective::generator()],
            &[z, -y],
        ) + commitment,
    );
    let (neg_g2, tau_g2) = (
        G2Prepared::from_line_coeffs(&NEG_G2),
        G2Prepared::from_line_coeffs(&TAU_G2),
    );
    // Only whether the product is 1: from the host's witness where there is one (see
    // `zkvm_bls12_pairing`).
    multi_miller_loop(&[(&lhs, &neg_g2), (&proof, &tau_g2)]).final_exponentiation_is_identity()
}

/// A compressed G1 point. Its x is checked against the modulus first: the library parses it with
/// `Fp::from_bytes`, which multiplies even a value it then rejects (see `super::below`).
fn g1_compressed(bytes: &[u8; 48]) -> Option<G1Affine> {
    let mut x = *bytes;
    x[0] &= 0x1f;
    if !super::below(&x, &super::bls12_381::P) {
        return None;
    }
    G1Affine::from_compressed(bytes).into()
}

/// A BLS scalar field element: 32 bytes, big-endian, below the modulus.
fn field_element(bytes: &[u8; 32]) -> Option<Scalar> {
    const R: [u8; 32] =
        super::hex_literal(b"73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001");
    if !super::below(bytes, &R) {
        return None;
    }
    let mut le = *bytes;
    le.reverse();
    Scalar::from_bytes(&le).into()
}

#[cfg(test)]
mod tests {
    use bls12_381::{G2Affine, G2Projective, Gt};

    use super::*;

    include!("kzg_setup.rs");

    /// The check as it was before the points were prepared at compile time: `e(C - [y]G1, -G2) *
    /// e(π, [τ - z]G2) == 1`, everything computed at the call.
    fn verify_unprepared(commitment: G1Affine, z: Scalar, y: Scalar, proof: G1Affine) -> bool {
        let tau_g2 = G2Affine::from_compressed(&super::super::hex_literal(TAU_G2_HEX)).unwrap();
        let x_minus_z = G2Affine::from(G2Projective::from(tau_g2) - G2Projective::generator() * z);
        let p_minus_y =
            G1Affine::from(G1Projective::from(commitment) - G1Projective::generator() * y);
        let terms = [
            (&p_minus_y, &G2Prepared::from(-G2Affine::generator())),
            (&proof, &G2Prepared::from(x_minus_z)),
        ];
        multi_miller_loop(&terms).final_exponentiation() == Gt::identity()
    }

    /// The constant lines are those of `-G2` and of the ceremony's `[τ]G2`.
    #[test]
    fn the_constant_lines_are_the_points() {
        let tau_g2 = G2Affine::from_compressed(&super::super::hex_literal(TAU_G2_HEX)).unwrap();
        for (lines, point) in [(&NEG_G2, -G2Affine::generator()), (&TAU_G2, tau_g2)] {
            assert_eq!(
                G2Prepared::from_line_coeffs(lines).to_raw_line_coeffs(),
                G2Prepared::from(point).to_raw_line_coeffs()
            );
        }
    }

    /// A scalar from a splitmix64 stream: deterministic, and enough for the statements below.
    fn scalar(state: &mut u64) -> Scalar {
        let mut next = || {
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        Scalar::from_raw([next(), next(), next(), next() >> 2])
    }

    /// The prepared check agrees with the unprepared one on random statements, with identity
    /// commitments and proofs among them. Random ones are false; with the identity as the proof,
    /// `C = [y]G1` makes a true one. The EIP-4844 vectors (`eip4844_vectors`) hold true and false
    /// statements of the ceremony's setup.
    #[test]
    fn agrees_with_the_unprepared_check() {
        let mut rng = 166u64;
        let g1 = |s: Scalar| G1Affine::from(G1Projective::generator() * s);
        for i in 0..64 {
            let (z, y) = (scalar(&mut rng), scalar(&mut rng));
            let commitment = match i % 8 {
                0 => G1Affine::identity(),
                _ => g1(scalar(&mut rng)),
            };
            let proof = match i % 8 {
                1 => G1Affine::identity(),
                _ => g1(scalar(&mut rng)),
            };
            assert_eq!(
                verify(commitment, z, y, proof),
                verify_unprepared(commitment, z, y, proof),
                "case {i}"
            );
            let commitment = g1(y);
            assert!(
                verify(commitment, z, y, G1Affine::identity()),
                "case {i}, true"
            );
            assert!(verify_unprepared(commitment, z, y, G1Affine::identity()));
        }
    }

    /// The EIP-4844 `verify_kzg_proof` vectors of c-kzg-4844 (`tests/verify_kzg_proof`), when
    /// `$PICO_KZG_VECTORS` names that directory: each case's `data.yaml` gives the inputs and
    /// `true`, `false`, or `null` for inputs that do not decode. Through the C function, and
    /// with the decoded statements through the unprepared check too.
    #[test]
    fn eip4844_vectors() {
        let Some(dir) = std::env::var_os("PICO_KZG_VECTORS") else {
            eprintln!("PICO_KZG_VECTORS not set; skipping the EIP-4844 vectors");
            return;
        };
        let mut cases = Vec::new();
        for entry in walk(std::path::Path::new(&dir)) {
            if entry.file_name().is_some_and(|n| n == "data.yaml") {
                cases.push(entry);
            }
        }
        assert!(!cases.is_empty(), "no data.yaml under {dir:?}");
        let mut counts = std::collections::BTreeMap::new();
        for case in &cases {
            let text = std::fs::read_to_string(case).unwrap();
            let field = |k: &str| -> Vec<u8> {
                let line = text
                    .lines()
                    .find(|l| l.trim_start().starts_with(&format!("{k}:")))
                    .unwrap_or_else(|| panic!("{k} in {case:?}"));
                let v = line.split_once(':').unwrap().1.trim().trim_matches('\'');
                hex::decode(v.trim_start_matches("0x")).unwrap_or_default()
            };
            let output = text
                .lines()
                .find_map(|l| l.strip_prefix("output:"))
                .unwrap()
                .trim();
            let (commitment, z, y, proof) =
                (field("commitment"), field("z"), field("y"), field("proof"));
            let sized =
                commitment.len() == 48 && z.len() == 32 && y.len() == 32 && proof.len() == 48;
            let mut verified = false;
            let status = if sized {
                unsafe {
                    zkvm_kzg_point_eval(
                        &commitment.clone().try_into().unwrap(),
                        &z.clone().try_into().unwrap(),
                        &y.clone().try_into().unwrap(),
                        &proof.clone().try_into().unwrap(),
                        &mut verified,
                    )
                }
            } else {
                ZKVM_EFAIL
            };
            let got = match status {
                ZKVM_EOK => {
                    if verified {
                        "true"
                    } else {
                        "false"
                    }
                }
                _ => "null",
            };
            assert_eq!(got, output, "{case:?}");
            if status == ZKVM_EOK {
                let commitment = g1_compressed(&commitment.try_into().unwrap()).unwrap();
                let proof = g1_compressed(&proof.try_into().unwrap()).unwrap();
                let (z, y) = (
                    field_element(&z.try_into().unwrap()).unwrap(),
                    field_element(&y.try_into().unwrap()).unwrap(),
                );
                assert_eq!(
                    verify_unprepared(commitment, z, y, proof),
                    verified,
                    "{case:?}"
                );
            }
            *counts.entry(output.to_string()).or_insert(0) += 1;
        }
        eprintln!("EIP-4844 vectors: {counts:?}");
    }

    fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else {
                out.push(path);
            }
        }
        out
    }
}
