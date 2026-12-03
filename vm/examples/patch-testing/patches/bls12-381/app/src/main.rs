#![no_main]
pico_sdk::entrypoint!(main);

use bls12_381::{
    fp::Fp, fp2::Fp2, multi_miller_loop, pairing, G1Projective, G2Affine, G2Prepared, G2Projective,
    Gt, Scalar,
};
use pico_sdk::{
    io::{commit_bytes, read_vec},
    zkvm_accelerators::{
        zkvm_bls12_g1_add, zkvm_bls12_g1_msm, zkvm_bls12_g2_add, zkvm_bls12_g2_msm,
        zkvm_bls12_map_fp2_to_g2, zkvm_bls12_map_fp_to_g1, zkvm_kzg_point_eval, Bls12G1MsmPair,
        Bls12G2MsmPair, ZKVM_EFAIL, ZKVM_EOK,
    },
};

/// The bytes a hex string spells.
fn unhex<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

/// A G1 point as the SDK's entry points encode it: `x || y`, and all zeros for the point at
/// infinity.
fn encoded_g1(p: &bls12_381::g1::G1Affine) -> [u8; 96] {
    if bool::from(p.is_identity()) {
        [0; 96]
    } else {
        p.to_uncompressed()
    }
}

/// A G2 point as the SDK's entry points encode it: `x.c0 || x.c1 || y.c0 || y.c1`, and all zeros
/// for the point at infinity. The crate's own encoding puts `c1` first.
fn encoded_g2(p: &G2Affine) -> [u8; 192] {
    let mut out = [0; 192];
    if !bool::from(p.is_identity()) {
        let own = p.to_uncompressed();
        out[..48].copy_from_slice(&own[48..96]);
        out[48..96].copy_from_slice(&own[..48]);
        out[96..144].copy_from_slice(&own[144..]);
        out[144..].copy_from_slice(&own[96..144]);
    }
    out
}

pub fn main() {
    // The inputs: an empty one, which takes no memory to read, and the one after it.
    assert!(read_vec().is_empty());
    assert_eq!(read_vec(), [7u8; 8]);

    // The prover's expected commits are computed for this count.
    const ITERATIONS: usize = 16;

    // Add
    use bls12_381::g1::G1Affine;

    let mut val_affine = G1Affine::generator();
    let val2_affine = G1Affine::generator();

    for _ in 0..ITERATIONS {
        val_affine = val_affine.add_affine(&val2_affine);
    }
    let final_bytes = val_affine.to_uncompressed();
    commit_bytes(&final_bytes);

    // Double
    let mut val_affine = G1Affine::generator();
    for _ in 0..ITERATIONS {
        val_affine = val_affine.add_affine(&val_affine);
    }
    let final_bytes = val_affine.to_uncompressed();
    commit_bytes(&final_bytes);

    // Decompress
    let mut compressed_bytes = G1Affine::generator().to_compressed();
    let step_point = G1Affine::generator();
    for _ in 0..ITERATIONS {
        // Step A: Decompress
        let point = G1Affine::from_compressed(&compressed_bytes).unwrap();

        // Step B: Add(just to change data)
        let next_point = point.add_affine(&step_point);

        // Step C: Compress (for next round)
        compressed_bytes = next_point.to_compressed();
    }
    commit_bytes(&compressed_bytes);

    // Every case of the affine addition, on points of the subgroup and outside it: two points, a
    // point and itself, two opposite points, and the point at infinity on either side.
    {
        let g = G1Affine::generator();
        let two_g = G1Affine::from(G1Projective::generator().double());
        let id = G1Affine::identity();
        // (0, 2) has order 3, and its sum with a point of the subgroup is outside the subgroup.
        let mut t = [0u8; 96];
        t[95] = 2;
        let t = G1Affine::from_uncompressed_unchecked(&t).unwrap();
        let r = t.add_affine(&g);
        for (a, b) in [
            (g, two_g),
            (g, g),
            (g, -g),
            (g, id),
            (id, g),
            (id, id),
            (t, t),
            (t, -t),
            (t, g),
            (r, r),
            (r, -r),
            (r, t),
        ] {
            let sum = a.add_affine(&b);
            commit_bytes(&sum.to_uncompressed());
            // The SDK's G1ADD gives the same point.
            let mut out = [0xcc; 96];
            let status = unsafe { zkvm_bls12_g1_add(&encoded_g1(&a), &encoded_g1(&b), &mut out) };
            assert_eq!(status, ZKVM_EOK);
            assert_eq!(out, encoded_g1(&sum));
        }

        let h = G2Affine::generator();
        let two_h = G2Affine::from(G2Projective::generator().double());
        let id = G2Affine::identity();
        // The point of x = 2, outside the subgroup, as `x.c1 || x.c0 || y.c1 || y.c0`.
        let s = G2Affine::from_uncompressed_unchecked(&unhex(concat!(
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
            "02d27e0ec3356299a346a09ad7dc4ef68a483c3aed53f9139d2f929a3eecebf72082e5e58c6da24ee32e03040c406d4f",
            "013a59858b6809fca4d9a3b6539246a70051a3c88899964a42bc9a69cf9acdd9dd387cfa9086b894185b9a46a402be73",
        )))
        .unwrap();
        for (a, b) in [
            (h, two_h),
            (h, h),
            (h, -h),
            (h, id),
            (id, h),
            (id, id),
            (s, s),
            (s, -s),
            (s, h),
            (s, id),
        ] {
            let sum = a.add_affine(&b);
            commit_bytes(&sum.to_uncompressed());
            // The SDK's G2ADD gives the same point.
            let mut out = [0xcc; 192];
            let status = unsafe { zkvm_bls12_g2_add(&encoded_g2(&a), &encoded_g2(&b), &mut out) };
            assert_eq!(status, ZKVM_EOK);
            assert_eq!(out, encoded_g2(&sum));
        }

        // What is refused. A field element that is not below the modulus decodes to nothing, in
        // the library and at the SDK's entry points, and so does a point that is not on the curve.
        let mut modulus = (-Fp::one()).to_bytes();
        modulus[47] += 1;
        assert!(bool::from(Fp::from_bytes(&modulus).is_none()));
        assert!(bool::from(Fp::from_bytes(&[0xff; 48]).is_none()));
        let mut compressed = modulus;
        compressed[0] |= 0x80;
        assert!(bool::from(G1Affine::from_compressed(&compressed).is_none()));

        let g = encoded_g1(&g);
        let mut out = [0xcc; 96];
        let mut x_is_the_modulus = g;
        x_is_the_modulus[..48].copy_from_slice(&modulus);
        let status = unsafe { zkvm_bls12_g1_add(&x_is_the_modulus, &g, &mut out) };
        assert_eq!(status, ZKVM_EFAIL);
        // (1, 1) is not on y^2 = x^3 + 4.
        let mut off_the_curve = [0u8; 96];
        off_the_curve[47] = 1;
        off_the_curve[95] = 1;
        let status = unsafe { zkvm_bls12_g1_add(&g, &off_the_curve, &mut out) };
        assert_eq!(status, ZKVM_EFAIL);
    }

    // Fp operations
    {
        let lhs = Fp::one();
        let rhs = Fp::one();

        println!("cycle-tracker-start: bls12_381-add-fp");
        let _ = lhs + rhs;
        println!("cycle-tracker-end: bls12_381-add-fp");

        println!("cycle-tracker-start: bls12_381-sub-fp");
        let _ = lhs - rhs;
        println!("cycle-tracker-end: bls12_381-sub-fp");

        println!("cycle-tracker-start: bls12_381-mul-fp");
        let _ = lhs * rhs;
        println!("cycle-tracker-end: bls12_381-mul-fp");

        println!("cycle-tracker-start: bls12_381-inverse-fp");
        let _ = lhs.invert().into_option().map(|v| v.to_bytes().to_vec());
        println!("cycle-tracker-end: bls12_381-inverse-fp");
    }

    // Fp2 operations
    {
        let lhs = Fp2::one();
        let rhs = Fp2::one();

        println!("cycle-tracker-start: bls12_381-add-fp2");
        let _ = lhs + rhs;
        println!("cycle-tracker-end: bls12_381-add-fp2");

        println!("cycle-tracker-start: bls12_381-sub-fp2");
        let _ = lhs - rhs;
        println!("cycle-tracker-end: bls12_381-sub-fp2");

        println!("cycle-tracker-start: bls12_381-mul-fp2");
        let _ = lhs * rhs;
        println!("cycle-tracker-end: bls12_381-mul-fp2");

        println!("cycle-tracker-start: bls12_381-inverse-fp2");
        let _ = lhs.invert().into_option().map(|v| v.to_bytes().to_vec());
        println!("cycle-tracker-end: bls12_381-inverse-fp2");
    }

    // Scalar operations
    {
        let lhs = Scalar::one();
        let rhs = Scalar::one();

        println!("cycle-tracker-start: bls12_381-add-scalar");
        let _ = lhs + rhs;
        println!("cycle-tracker-end: bls12_381-add-scalar");

        println!("cycle-tracker-start: bls12_381-sub-scalar");
        let _ = lhs - rhs;
        println!("cycle-tracker-end: bls12_381-sub-scalar");

        println!("cycle-tracker-start: bls12_381-mul-scalar");
        let _ = lhs * rhs;
        println!("cycle-tracker-end: bls12_381-mul-scalar");
    }

    // G1 operations
    {
        let scalar1 = Scalar::from(5u64);
        let scalar2 = Scalar::from(7u64);
        let scalar3 = Scalar::from(10u64);
        let lhs = G1Projective::generator() * scalar1;
        let rhs = G1Projective::generator() * scalar2;

        println!("cycle-tracker-start: bls12_381-double-g1");
        let _ = lhs.double();
        println!("cycle-tracker-end: bls12_381-double-g1");

        println!("cycle-tracker-start: bls12_381-add-g1");
        let _ = lhs + rhs;
        println!("cycle-tracker-end: bls12_381-add-g1");

        println!("cycle-tracker-start: bls12_381-mul-g1");
        let _ = lhs * scalar3;
        println!("cycle-tracker-end: bls12_381-mul-g1");
    }

    // G2 operations
    {
        let scalar1 = Scalar::from(5u64);
        let scalar2 = Scalar::from(7u64);
        let scalar3 = Scalar::from(10u64);
        let lhs = G2Projective::generator() * scalar1;
        let rhs = G2Projective::generator() * scalar2;

        println!("cycle-tracker-start: bls12_381-double-g2");
        let _ = lhs.double();
        println!("cycle-tracker-end: bls12_381-double-g2");

        println!("cycle-tracker-start: bls12_381-add-g2");
        let _ = lhs + rhs;
        println!("cycle-tracker-end: bls12_381-add-g2");

        println!("cycle-tracker-start: bls12_381-mul-g2");
        let _ = lhs * scalar3;
        println!("cycle-tracker-end: bls12_381-mul-g2");
    }

    // Pairing. The results of the field syscalls surface only here, so bilinearity is what checks
    // them: e(5P, 7Q) = e(7P, 5Q), and neither is the identity.
    {
        let scalar1 = Scalar::from(5u64);
        let scalar2 = Scalar::from(7u64);
        let p1 = G1Projective::generator() * scalar1;
        let p2 = G2Projective::generator() * scalar2;

        println!("cycle-tracker-start: bls12_381-pairing");
        let e = pairing(&p1.into(), &p2.into());
        println!("cycle-tracker-end: bls12_381-pairing");

        let swapped = pairing(
            &(G1Projective::generator() * scalar2).into(),
            &(G2Projective::generator() * scalar1).into(),
        );
        assert_eq!(e, swapped);
        assert_ne!(e, Gt::identity());
    }

    // Pairing Check
    {
        let scalar1 = Scalar::from(5u64);
        let scalar2 = Scalar::from(7u64);
        let p1 = G1Projective::generator() * scalar1;
        let q1 = G2Projective::generator() * scalar2;
        // e(5P, 7Q) * e(-7P, 5Q) = 1.
        let p2 = -(G1Projective::generator() * scalar2);
        let q2 = G2Projective::generator() * scalar1;
        let q1_affine: G2Affine = q1.into();
        let q2_affine: G2Affine = q2.into();
        let q1_prepared = G2Prepared::from(q1_affine);
        let q2_prepared = G2Prepared::from(q2_affine);

        println!("cycle-tracker-start: bls12_381-pairing-check");
        let product = multi_miller_loop(&[(&p1.into(), &q1_prepared), (&p2.into(), &q2_prepared)])
            .final_exponentiation();
        println!("cycle-tracker-end: bls12_381-pairing-check");

        assert_eq!(product, Gt::identity());
    }

    // Inverses and square roots. The guest takes each from a hint and only checks it, and which
    // of two roots it gets is the host's choice, so the values are committed.
    {
        let small = |x: u8| {
            let mut bytes = [0u8; 48];
            bytes[47] = x;
            Fp::from_bytes(&bytes).unwrap()
        };
        let a = Fp2 {
            c0: small(3),
            c1: small(5),
        };

        commit_bytes(&a.invert().unwrap().to_bytes());
        // (3 + 5u)^2 is a square, and 3 + 5u is not.
        commit_bytes(&a.square().sqrt().unwrap().to_bytes());
        commit_bytes(&[u8::from(bool::from(a.sqrt().is_some()))]);
        commit_bytes(&Scalar::from(5u64).invert().unwrap().to_bytes());
    }

    // Known answers for what only the zkVM build runs, where a field element holds its canonical
    // value: a pairing against the library's constant, which the build converts at compile time;
    // multiscalar multiplications and both maps through the SDK's entry points; and a point
    // evaluation through kzg-rs, whose build script writes its setup for that representation.
    {
        assert_eq!(
            pairing(&G1Affine::generator(), &G2Affine::generator()),
            <Gt as group::Group>::generator()
        );

        // G, 2G and 7G, times 2^256 - 1 (above the group order), 0x1111..11 and 5.
        let mut five = [0u8; 32];
        five[31] = 5;
        let scalars = [[0xff; 32], [0x11; 32], five];
        let multiples = [1u64, 2, 7].map(Scalar::from);
        let pairs = core::array::from_fn::<_, 3, _>(|i| Bls12G1MsmPair {
            point: encoded_g1(&(G1Projective::generator() * multiples[i]).into()),
            scalar: scalars[i],
        });
        let mut out = [0xcc; 96];
        assert_eq!(
            unsafe { zkvm_bls12_g1_msm(pairs.as_ptr(), 3, &mut out) },
            ZKVM_EOK
        );
        commit_bytes(&out);
        let pairs = core::array::from_fn::<_, 3, _>(|i| Bls12G2MsmPair {
            point: encoded_g2(&(G2Projective::generator() * multiples[i]).into()),
            scalar: scalars[i],
        });
        let mut out = [0xcc; 192];
        assert_eq!(
            unsafe { zkvm_bls12_g2_msm(pairs.as_ptr(), 3, &mut out) },
            ZKVM_EOK
        );
        commit_bytes(&out);

        let mut out = [0xcc; 96];
        assert_eq!(
            unsafe { zkvm_bls12_map_fp_to_g1(&[0x12; 48], &mut out) },
            ZKVM_EOK
        );
        commit_bytes(&out);
        let mut fp2 = [0x12; 96];
        fp2[48..].fill(0x0b);
        let mut out = [0xcc; 192];
        assert_eq!(
            unsafe { zkvm_bls12_map_fp2_to_g2(&fp2, &mut out) },
            ZKVM_EOK
        );
        commit_bytes(&out);

        // kzg-rs's setup as the guest reads it: the first and last G1 points and [tau]G2.
        let g1 = kzg_rs::get_g1_points();
        commit_bytes(&g1[0].to_compressed());
        commit_bytes(&g1[g1.len() - 1].to_compressed());
        commit_bytes(&kzg_rs::get_g2_points()[1].to_compressed());

        // geth's pointEvaluation1 (commitment, z, y, proof), then with y changed: kzg-rs and the
        // SDK each accept the first and refuse the second.
        let commitment: [u8; 48] = unhex("8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7");
        let z: [u8; 32] = unhex("564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96e206da11a5d36306");
        let y: [u8; 32] = unhex("24d25032e67a7e6a4910df5834b8fe70e6bcfeeac0352434196bdf4b2485d5a1");
        let proof: [u8; 48] = unhex("873033e038326e87ed3e1276fd140253fa08e9fc25fb2d9a98527fc22a2c9612fbeafdad446cbc7bcdbdcd780af2c16a");
        let mut wrong_y = y;
        wrong_y[31] ^= 1;
        let settings = kzg_rs::KzgSettings::load_trusted_setup_file().unwrap();
        for y in [y, wrong_y] {
            let by_kzg_rs = kzg_rs::KzgProof::verify_kzg_proof(
                &kzg_rs::Bytes48::from_slice(&commitment).unwrap(),
                &kzg_rs::Bytes32::from_slice(&z).unwrap(),
                &kzg_rs::Bytes32::from_slice(&y).unwrap(),
                &kzg_rs::Bytes48::from_slice(&proof).unwrap(),
                &settings,
            )
            .unwrap();
            let mut by_sdk = false;
            let status = unsafe { zkvm_kzg_point_eval(&commitment, &z, &y, &proof, &mut by_sdk) };
            assert_eq!(status, ZKVM_EOK);
            assert_eq!(by_kzg_rs, by_sdk);
            commit_bytes(&[u8::from(by_kzg_rs)]);
        }
    }
}
