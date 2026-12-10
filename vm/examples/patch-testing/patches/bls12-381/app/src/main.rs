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
        zkvm_bls12_map_fp2_to_g2, zkvm_bls12_map_fp_to_g1, zkvm_bls12_pairing, zkvm_kzg_point_eval,
        Bls12G1MsmPair, Bls12G2MsmPair, Bls12PairingPair, ZKVM_EFAIL, ZKVM_EOK,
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

    // MAP_FP2_TO_G2 on EIP-2537's vectors, which clears the cofactor of a point outside the
    // subgroup on the G2 precompiles. The input is `c0 || c1`, the output `x.c0 || x.c1 || y.c0
    // || y.c1`, without EIP-2537's padding.
    {
        for (i, (u, expected)) in [
            (
                // bls_g2map_
                "07355d25caf6e7f2f0cb2812ca0e513bd026ed09dda65b177500fa31714e09ea0ded3a078b526bed3307f804d4b93b04\
                 02829ce3c021339ccb5caf3e187f6370e1e2a311dec9b75363117063ab2015603ff52c3d3b98f19c2f65575e99e8b78c",
                "00e7f4568a82b4b7dc1f14c6aaa055edf51502319c723c4dc2688c7fe5944c213f510328082396515734b6612c4e7bb7\
                 126b855e9e69b1f691f816e48ac6977664d24d99f8724868a184186469ddfd4617367e94527d4b74fc86413483afb35b\
                 0caead0fd7b6176c01436833c79d305c78be307da5f6af6c133c47311def6ff1e0babf57a0fb5539fce7ee12407b0a42\
                 1498aadcf7ae2b345243e281ae076df6de84455d766ab6fcdaad71fab60abb2e8b980a440043cd305db09d283c895e3d",
            ),
            (
                // bls_g2map_616263
                "138879a9559e24cecee8697b8b4ad32cced053138ab913b99872772dc753a2967ed50aabc907937aefb2439ba06cc50c\
                 0a1ae7999ea9bab1dcc9ef8887a6cb6e8f1e22566015428d220b7eec90ffa70ad1f624018a9ad11e78d588bd3617f9f2",
                "108ed59fd9fae381abfd1d6bce2fd2fa220990f0f837fa30e0f27914ed6e1454db0d1ee957b219f61da6ff8be0d6441f\
                 0296238ea82c6d4adb3c838ee3cb2346049c90b96d602d7bb1b469b905c9228be25c627bffee872def773d5b2a2eb57d\
                 033f90f6057aadacae7963b0a0b379dd46750c1c94a6357c99b65f63b79e321ff50fe3053330911c56b6ceea08fee656\
                 153606c417e59fb331b7ae6bce4fbf7c5190c33ce9402b5ebe2b70e44fca614f3f1382a3625ed5493843d0b0a652fc3f",
            ),
            (
                // bls_g2map_6162636465663031
                "18c16fe362b7dbdfa102e42bdfd3e2f4e6191d479437a59db4eb716986bf08ee1f42634db66bde97d6c16bbfd342b3b8\
                 0e37812ce1b146d998d5f92bdd5ada2a31bfd63dfe18311aa91637b5f279dd045763166aa1615e46a50d8d8f475f184e",
                "038af300ef34c7759a6caaa4e69363cafeed218a1f207e93b2c70d91a1263d375d6730bd6b6509dcac3ba5b567e85bf3\
                 0da75be60fb6aa0e9e3143e40c42796edf15685cafe0279afd2a67c3dff1c82341f17effd402e4f1af240ea90f4b659b\
                 19b148cbdf163cf0894f29660d2e7bfb2b68e37d54cc83fd4e6e62c020eaa48709302ef8e746736c0e19342cc1ce3df4\
                 0492f4fed741b073e5a82580f7c663f9b79e036b70ab3e51162359cec4e77c78086fe879b65ca7a47d34374c8315ac5e",
            ),
            (
                // bls_g2map_713132385f717171
                "08d4a0997b9d52fecf99427abb721f0fa779479963315fe21c6445250de7183e3f63bfdf86570da8929489e421d4ee95\
                 16cb4ccad91ec95aab070f22043916cd6a59c4ca94097f7f510043d48515526dc8eaaea27e586f09151ae613688d5a89",
                "0c5ae723be00e6c3f0efe184fdc0702b64588fe77dda152ab13099a3bacd3876767fa7bbad6d6fd90b3642e902b208f9\
                 12c8c05c1d5fc7bfa847f4d7d81e294e66b9a78bc9953990c358945e1f042eedafce608b67fdd3ab0cb2e6e263b9b1ad\
                 04e77ddb3ede41b5ec4396b7421dd916efc68a358a0d7425bddd253547f2fb4830522358491827265dfc5bcc1928a569\
                 11c624c56dbe154d759d021eec60fab3d8b852395a89de497e48504366feedd4662d023af447d66926a28076813dd646",
            ),
            (
                // bls_g2map_613531325f616161
                "03f80ce4ff0ca2f576d797a3660e3f65b274285c054feccc3215c879e2c0589d376e83ede13f93c32f05da0f68fd6a10\
                 006488a837c5413746d868d1efb7232724da10eca410b07d8b505b9363bdccf0a1fc0029bad07d65b15ccfe6dd25e20d",
                "0ea4e7c33d43e17cc516a72f76437c4bf81d8f4eac69ac355d3bf9b71b8138d55dc10fd458be115afa798b55dac34be1\
                 1565c2f625032d232f13121d3cfb476f45275c303a037faa255f9da62000c2c864ea881e2bcddd111edc4a3c0da3e88d\
                 043b6f5fe4e52c839148dc66f2b3751e69a0f6ebb3d056d6465d50d4108543ecd956e10fa1640dfd9bc0030cc2558d28\
                 0f8991d2a1ad662e7b6f58ab787947f1fa607fce12dde171bc17903b012091b657e15333e11701edcf5b63ba2a561247",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let mut out = [0xcc; 192];
            if i == 0 {
                println!("cycle-tracker-start: bls12_381-map-fp2-to-g2");
            }
            let status = unsafe { zkvm_bls12_map_fp2_to_g2(&unhex(u), &mut out) };
            if i == 0 {
                println!("cycle-tracker-end: bls12_381-map-fp2-to-g2");
            }
            assert_eq!(status, ZKVM_EOK);
            assert_eq!(out, unhex::<192>(expected));
        }

        // EIP-2537's bls_mapg2_invalid_fq_element: c0 is above the modulus.
        let mut out = [0xcc; 192];
        let status = unsafe {
            zkvm_bls12_map_fp2_to_g2(
                &unhex(concat!(
                    "21366f100476ce8d3be6cfc90d59fe13349e388ed12b6dd6dc31ccd267ff000e2c993a063ca66beced06f804d4b8e5af",
                    "02829ce3c021339ccb5caf3e187f6370e1e2a311dec9b75363117063ab2015603ff52c3d3b98f19c2f65575e99e8b78c",
                )),
                &mut out,
            )
        };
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

        // The same product, asked only whether it is 1, which the host's witness answers.
        println!("cycle-tracker-start: bls12_381-pairing-check-witness");
        let holds = multi_miller_loop(&[(&p1.into(), &q1_prepared), (&p2.into(), &q2_prepared)])
            .final_exponentiation_is_identity();
        println!("cycle-tracker-end: bls12_381-pairing-check-witness");

        assert!(holds);
    }

    // Pairing checks through the crate and through the SDK's entry point: e(aG, bH) * e(-cG, H)
    // is 1 exactly when c = ab. Where it is, the host's witness answers (fd 18); where it is not,
    // the host has none and the final exponentiation is computed, which gives the same verdict.
    // A pair with the point at infinity counts as 1, and no pairs fail, as in EIP-2537.
    {
        let h = G2Affine::generator();
        for (a, b, c) in [(2u64, 3, 6), (2, 5, 10), (3, 3, 10), (5, 7, 36)] {
            let p1 = G1Affine::from(G1Projective::generator() * Scalar::from(a));
            let q1 = G2Affine::from(G2Projective::generator() * Scalar::from(b));
            let p2 = G1Affine::from(-(G1Projective::generator() * Scalar::from(c)));
            let holds = c == a * b;
            let product =
                multi_miller_loop(&[(&p1, &G2Prepared::from(q1)), (&p2, &G2Prepared::from(h))]);
            assert_eq!(product.final_exponentiation() == Gt::identity(), holds);
            assert_eq!(product.final_exponentiation_is_identity(), holds);

            let pairs = [
                Bls12PairingPair {
                    g1: encoded_g1(&p1),
                    g2: encoded_g2(&q1),
                },
                Bls12PairingPair {
                    g1: encoded_g1(&p2),
                    g2: encoded_g2(&h),
                },
            ];
            let mut verified = !holds;
            assert_eq!(
                unsafe { zkvm_bls12_pairing(pairs.as_ptr(), 2, &mut verified) },
                ZKVM_EOK
            );
            assert_eq!(verified, holds);
        }
        let pairs = [Bls12PairingPair {
            g1: [0; 96],
            g2: encoded_g2(&h),
        }];
        let mut verified = false;
        assert_eq!(
            unsafe { zkvm_bls12_pairing(pairs.as_ptr(), 1, &mut verified) },
            ZKVM_EOK
        );
        assert!(verified);
        assert_eq!(
            unsafe { zkvm_bls12_pairing(pairs.as_ptr(), 0, &mut verified) },
            ZKVM_EFAIL
        );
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

        // c-kzg-4844 `verify_kzg_proof` cases the zkVM's MSM and decoding take other paths for:
        // the identity as the proof (true, with z = 0), as both points (true, y = 0), a false one,
        // and inputs that do not decode (a point off the curve, z at the modulus). Each commits
        // the SDK's verdict, or 0xff where it fails, and kzg-rs gives the same.
        let zero = "0000000000000000000000000000000000000000000000000000000000000000";
        let infinity = "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
        let cases: [(&str, &str, &str, &str); 5] = [
            (
                "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e",
                zero,
                "0000000000000000000000000000000000000000000000000000000000000002",
                infinity,
            ),
            (infinity, zero, zero, infinity),
            (
                "a421e229565952cfff4ef3517100a97da1d4fe57956fa50a442f92af03b1bf37adacc8ad4ed209b31287ea5bb94d9d06",
                zero,
                "50625ad853cc21ba40594f79591e5d35c445ecf9453014da6524c0cf6367c359",
                infinity,
            ),
            (
                "a421e229565952cfff4ef3517100a97da1d4fe57956fa50a442f92af03b1bf37adacc8ad4ed209b31287ea5bb94d9d06",
                "0000000000000000000000000000000000000000000000000000000000000001",
                "1824b159acc5056f998c4fefecbc4ff55884b7fa0003480200000001fffffffe",
                "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            (
                "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7",
                "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001",
                "60f840641ec0d0c0d2b77b2d5a393b329442721fad05ab78c7b98f2aa3c20ec9",
                "b30b3d1e4faccc380557792c9a0374d58fa286f5f75fea48870585393f890909cd3c53cfe4897e799fb211b4be531e43",
            ),
        ];
        for (commitment, z, y, proof) in cases {
            let (commitment, z, y, proof): ([u8; 48], [u8; 32], [u8; 32], [u8; 48]) =
                (unhex(commitment), unhex(z), unhex(y), unhex(proof));
            let by_kzg_rs = kzg_rs::KzgProof::verify_kzg_proof(
                &kzg_rs::Bytes48::from_slice(&commitment).unwrap(),
                &kzg_rs::Bytes32::from_slice(&z).unwrap(),
                &kzg_rs::Bytes32::from_slice(&y).unwrap(),
                &kzg_rs::Bytes48::from_slice(&proof).unwrap(),
                &settings,
            )
            .ok();
            let mut verified = false;
            let by_sdk =
                match unsafe { zkvm_kzg_point_eval(&commitment, &z, &y, &proof, &mut verified) } {
                    ZKVM_EOK => Some(verified),
                    status => {
                        assert_eq!(status, ZKVM_EFAIL);
                        None
                    }
                };
            assert_eq!(by_kzg_rs, by_sdk);
            commit_bytes(&[by_sdk.map_or(0xff, u8::from)]);
        }
    }
}
