#![no_main]
pico_sdk::entrypoint!(main);

use pico_sdk::{
    io::commit_bytes,
    zkvm_accelerators::{zkvm_bn254_g1_mul, zkvm_bn254_pairing, Bn254PairingPair, ZKVM_EOK},
};
use substrate_bn::{
    pairing, pairing_batch, pairing_check, AffineG1, AffineG2, Fq, Fq2, Fr, Group, GroupError, Gt,
    G1, G2,
};

const ITERATIONS: usize = 6000;

/// The bytes a hex string spells.
fn unhex<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

pub fn main() {
    // ==========================================================
    // 1. Affine ADD Operation Loop (P + Q)
    // ==========================================================
    {
        let mut val = AffineG1::one();
        let step = AffineG1::one();

        for _ in 0..ITERATIONS {
            val = val + step;
        }

        let mut bytes = [0u8; 32];
        val.x()
            .to_big_endian(&mut bytes)
            .expect("Serialization failed");
        commit_bytes(&bytes);
    }

    // ==========================================================
    // 2. Affine DOUBLE Operation Loop (P + P)
    // ==========================================================
    {
        let mut val = AffineG1::one();

        for _ in 0..ITERATIONS {
            val = val + val;
        }

        let mut bytes = [0u8; 32];
        val.x()
            .to_big_endian(&mut bytes)
            .expect("Serialization failed");
        commit_bytes(&bytes);
    }

    // Fq operations
    {
        let lhs = Fq::one();
        let rhs = Fq::one();

        println!("cycle-tracker-start: bn254-add-fp");
        let _ = lhs + rhs;
        println!("cycle-tracker-end: bn254-add-fp");

        println!("cycle-tracker-start: bn254-sub-fp");
        let _ = lhs - rhs;
        println!("cycle-tracker-end: bn254-sub-fp");

        println!("cycle-tracker-start: bn254-mul-fp");
        let _ = lhs * rhs;
        println!("cycle-tracker-end: bn254-mul-fp");

        println!("cycle-tracker-start: bn254-inverse-fp");
        let _ = lhs.inverse().unwrap().into_u256();
        println!("cycle-tracker-end: bn254-inverse-fp");

        println!("cycle-tracker-start: bn254-sqrt-fp");
        let _ = lhs.sqrt().unwrap().into_u256();
        println!("cycle-tracker-end: bn254-sqrt-fp");
    }

    // Fr operations
    {
        let lhs = Fr::one();
        let rhs = Fr::one();

        println!("cycle-tracker-start: bn254-add-fr");
        let _ = lhs + rhs;
        println!("cycle-tracker-end: bn254-add-fr");

        println!("cycle-tracker-start: bn254-sub-fr");
        let _ = lhs - rhs;
        println!("cycle-tracker-end: bn254-sub-fr");

        println!("cycle-tracker-start: bn254-mul-fr");
        let _ = lhs * rhs;
        println!("cycle-tracker-end: bn254-mul-fr");

        println!("cycle-tracker-start: bn254-inverse-fr");
        let _ = lhs.inverse().unwrap().into_u256();
        println!("cycle-tracker-end: bn254-inverse-fr");
    }

    // Fq2 operations
    {
        let lhs = Fq2::new(Fq::one(), Fq::one());
        let rhs = Fq2::new(Fq::one(), Fq::one());

        println!("cycle-tracker-start: bn254-add-fq2");
        let _ = lhs + rhs;
        println!("cycle-tracker-end: bn254-add-fq2");

        println!("cycle-tracker-start: bn254-sub-fq2");
        let _ = lhs - rhs;
        println!("cycle-tracker-end: bn254-sub-fq2");

        println!("cycle-tracker-start: bn254-mul-fq2");
        let _ = lhs * rhs;
        println!("cycle-tracker-end: bn254-mul-fq2");
    }

    // G1 operations
    {
        let lhs = G1::one();
        let rhs = G1::one();

        println!("cycle-tracker-start: bn254-add-g1");
        let _ = lhs + rhs;
        println!("cycle-tracker-end: bn254-add-g1");

        println!("cycle-tracker-start: bn254-mul-g1");
        let _ = lhs * Fr::one();
        println!("cycle-tracker-end: bn254-mul-g1");

        println!("cycle-tracker-start: bn254-double-g1");
        let _ = lhs.double();
        println!("cycle-tracker-end: bn254-double-g1");
    }

    // G2 operations
    {
        let lhs = G2::one();
        let rhs = G2::one();

        println!("cycle-tracker-start: bn254-add-g2");
        let _ = lhs + rhs;
        println!("cycle-tracker-end: bn254-add-g2");

        println!("cycle-tracker-start: bn254-mul-g2");
        let _ = lhs * Fr::one();
        println!("cycle-tracker-end: bn254-mul-g2");
    }

    // Pairing. The results of the field syscalls surface only here, so bilinearity is what checks
    // them: e(5P, 7Q) = e(7P, 5Q), and neither is the identity.
    let five = Fr::from_str("5").unwrap();
    let seven = Fr::from_str("7").unwrap();
    {
        let p1 = G1::one() * five;
        let p2 = G2::one() * seven;

        println!("cycle-tracker-start: bn254-pairing");
        let e = pairing(p1, p2);
        println!("cycle-tracker-end: bn254-pairing");

        assert_eq!(e, pairing(G1::one() * seven, G2::one() * five));
        assert_ne!(e, Gt::one());
    }

    // Batch pairing: e(5P, 7Q) * e(-7P, 5Q) = 1. `pairing_batch` applies the final exponentiation.
    {
        let p1 = G1::one() * five;
        let q1 = G2::one() * seven;
        let p2 = -(G1::one() * seven);
        let q2 = G2::one() * five;

        println!("cycle-tracker-start: bn254-pairing-check");
        let product = pairing_batch(&[(p1, q1), (p2, q2)]);
        println!("cycle-tracker-end: bn254-pairing-check");

        assert_eq!(product, Gt::one());
    }

    // The same question without the value: `pairing_check` asks the host for a witness that the
    // product is 1 and checks it, and computes the final exponentiation only when the host has
    // none. One byte for each: 1 for a product that is 1.
    {
        let (p, q) = (G1::one(), G2::one());
        // Exercise the SDK entry point on the same nonempty product as the batch check above.
        let pairs = [(p * five, q * seven), (-(p * seven), q * five)].map(|(g1, g2)| {
            let g1 = AffineG1::from_jacobian(g1).unwrap();
            let g2 = AffineG2::from_jacobian(g2).unwrap();
            let mut pair = Bn254PairingPair {
                g1: [0; 64],
                g2: [0; 128],
            };
            g1.x().to_big_endian(&mut pair.g1[..32]).unwrap();
            g1.y().to_big_endian(&mut pair.g1[32..]).unwrap();
            // EIP-197 encodes each Fq2 coordinate with the imaginary coefficient first.
            let (x, y) = (g2.x(), g2.y());
            let coefficients = [x.imaginary(), x.real(), y.imaginary(), y.real()];
            for (coefficient, bytes) in coefficients.iter().zip(pair.g2.chunks_exact_mut(32)) {
                coefficient.to_big_endian(bytes).unwrap();
            }
            pair
        });

        println!("cycle-tracker-start: bn254-pairing-check-witness");
        let mut holds = false;
        let status = unsafe { zkvm_bn254_pairing(pairs.as_ptr(), pairs.len(), &mut holds) };
        println!("cycle-tracker-end: bn254-pairing-check-witness");
        assert_eq!(status, ZKVM_EOK);
        assert!(holds);
        commit_bytes(&[u8::from(holds)]);

        // e(5P, 7Q) * e(7P, 5Q) = e(P, Q)^70 is not 1, and neither is e(P, Q): no witness.
        commit_bytes(&[u8::from(pairing_check(&[
            (p * five, q * seven),
            (p * seven, q * five),
        ]))]);
        commit_bytes(&[u8::from(pairing_check(&[(p, q)]))]);
        // e(P, Q) * e(-P, Q) = 1, with a pair in between that the point at infinity leaves out.
        commit_bytes(&[u8::from(pairing_check(&[(p, q), (G1::zero(), q), (-p, q)]))]);
        // No pairs, and only pairs with the point at infinity: the empty product.
        commit_bytes(&[u8::from(pairing_check(&[]))]);
        commit_bytes(&[u8::from(pairing_check(&[(p, G2::zero())]))]);
        // e(aP, bQ) * e(-abP, Q) = 1 for three (a, b) whose witnesses take i = 0, 1 and 2, so that
        // the host's root of unity meets the fork's in each; the two above take i = 2. The fork's
        // test `the_patch_testing_guests_products_take_every_i` holds these values.
        for (a, b) in [("2", "3"), ("2", "5"), ("2", "2")] {
            let (a, b) = (Fr::from_str(a).unwrap(), Fr::from_str(b).unwrap());
            commit_bytes(&[u8::from(pairing_check(&[
                (p * a, q * b),
                (-(p * (a * b)), q),
            ]))]);
        }
    }

    // Inverses and square roots. The guest takes each from a hint and only checks it, and which
    // of two roots it gets is the host's choice, so the values are committed.
    {
        let commit_fq = |x: Fq| {
            let mut bytes = [0u8; 32];
            x.to_big_endian(&mut bytes).expect("Serialization failed");
            commit_bytes(&bytes);
        };
        let commit_fq2 = |x: Fq2| {
            commit_fq(x.real());
            commit_fq(x.imaginary());
        };
        let three = Fq::from_str("3").unwrap();
        let five = Fq::from_str("5").unwrap();

        commit_fq(three.inverse().unwrap());
        // 25 is a square, and 3 is not.
        commit_fq((five * five).sqrt().unwrap());
        commit_bytes(&[u8::from(three.sqrt().is_some())]);
        // Nor is 5, which is not the constant a "no root" answer is checked against.
        commit_bytes(&[u8::from(five.sqrt().is_some())]);

        let mut bytes = [0u8; 32];
        Fr::from_str("3")
            .unwrap()
            .inverse()
            .unwrap()
            .into_u256()
            .to_big_endian(&mut bytes)
            .expect("Serialization failed");
        commit_bytes(&bytes);

        let a = Fq2::new(three, five);
        commit_fq2(Fq2::one() / a);
        // (3 + 5u)^2 is a square, and 2 + u is not.
        commit_fq2((a * a).sqrt().unwrap());
        let non_square = Fq2::new(Fq::from_str("2").unwrap(), Fq::one());
        commit_bytes(&[u8::from(non_square.sqrt().is_some())]);
        // Nor is 1 + 3u, which is not that constant either.
        let non_square = Fq2::new(Fq::one(), three);
        commit_bytes(&[u8::from(non_square.sqrt().is_some())]);
    }

    // Membership in G2. The curve has more points over Fq2 than the group, and `AffineG2::new`
    // takes a point of the curve only if it is in the group. One byte for each point: 0 for one
    // it takes, 1 for one of the curve outside the group, 2 for one off the curve.
    {
        let verdict = |x: Fq2, y: Fq2| match AffineG2::new(x, y) {
            Ok(_) => 0u8,
            Err(GroupError::NotInSubgroup) => 1,
            Err(GroupError::NotOnCurve) => 2,
            Err(GroupError::InvalidInputLength) => 3,
        };

        // Of the group: the generator, 7 times it, and its opposite, r - 1 times it.
        for k in [
            "1",
            "7",
            "21888242871839275222246405745257275088548364400416034343698204186575808495616",
        ] {
            let p = AffineG2::from_jacobian(G2::one() * Fr::from_str(k).unwrap()).unwrap();

            println!("cycle-tracker-start: bn254-g2-membership");
            let v = verdict(p.x(), p.y());
            println!("cycle-tracker-end: bn254-g2-membership");

            commit_bytes(&[v]);
        }

        // Of the curve and outside the group, as x.c0, x.c1, y.c0, y.c1. The cofactor's prime
        // factors are 10069, 5864401, 1875725156269 and one of 178 bits.
        for [x0, x1, y0, y1] in OUTSIDE_G2 {
            let fq = |s: &str| Fq::from_str(s).unwrap();
            commit_bytes(&[verdict(Fq2::new(fq(x0), fq(x1)), Fq2::new(fq(y0), fq(y1)))]);
        }

        // Off the curve: the generator with 1 added to y.
        let g = AffineG2::one();
        commit_bytes(&[verdict(g.x(), g.y() + Fq2::one())]);
    }

    // ECMUL through the SDK's entry point, which multiplies with `AffineG1 * Fr`, against known
    // answers. The guest only asserts, so it commits the same bytes.
    for (i, (input, expected)) in ECMUL.into_iter().enumerate() {
        let point: [u8; 64] = unhex(&input[..128]);
        let scalar: [u8; 32] = unhex(&input[128..]);
        let mut out = [0xcc; 64];
        if i == 0 {
            println!("cycle-tracker-start: bn254-ecmul");
        }
        let status = unsafe { zkvm_bn254_g1_mul(&point, &scalar, &mut out) };
        if i == 0 {
            println!("cycle-tracker-end: bn254-ecmul");
        }
        assert_eq!(status, ZKVM_EOK);
        assert_eq!(out, unhex::<64>(expected));
    }
}

/// ECMUL inputs (`x || y || scalar`, big-endian) and outputs (`x || y`, all zeros for the point at
/// infinity): those of the 30M `bn128_mul` fixtures of tests-zkevm-benchmark v21.0.7, the first
/// one timed, then go-ethereum's `bn256ScalarMul.json`, each input cut or padded to 96 bytes as
/// the precompile reads it. The outputs of the fixtures are from an independent implementation
/// that reproduces go-ethereum's.
const ECMUL: [(&str, &str); 24] = [
    (
        // bn128_mul
        "1a87b0584ce92f4593d161480614f2989035225609f08058ccfa3d0f940febe3\
         1a2f3c951f6dadcc7ee9007dff81504b0fcd6d7cf59996efdc33d92bf7f9f8f6\
         ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "2cde5879ba6f13c0b5aa4ef627f159a3347df9722efce88a9afbb20b763b4c41\
         1aa7e43076f6aee272755a7f9b84832e71559ba0d2e0b17d5f9f01755e5b0d11",
    ),
    (
        // bn128_mul_1_2_2_scalar
        "0000000000000000000000000000000000000000000000000000000000000001\
         0000000000000000000000000000000000000000000000000000000000000002\
         0000000000000000000000000000000000000000000000000000000000000002",
        "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3\
         15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4",
    ),
    (
        // bn128_mul_1_2_32_byte_scalar
        "0000000000000000000000000000000000000000000000000000000000000001\
         0000000000000000000000000000000000000000000000000000000000000002\
         25f8c89ea3437f44f8fc8b6bfbb6312074dc6f983809a5e809ff4e1d076dd585",
        "1cac604339003de7adc2830d10633c636163d57f17f330ece0864aed13e620a5\
         053bf3ce58bd4c6df17b173e5bd5643edc3ef0e2b68cced2d1b2a06ee8ce6e1d",
    ),
    (
        // bn128_mul_32_byte_coord_and_2_scalar
        "089142debb13c461f61523586a60732d8b69c5b38a3380a74da7b2961d867dbf\
         2d5fc7bbc013c16d7945f190b232eacc25da675c0eb093fe6b9f1b4b4e107b36\
         0000000000000000000000000000000000000000000000000000000000000002",
        "05140b85cb47c0ee340183419ad8a8b506c10f29090143eed24fc18fa09cdf56\
         02c1260e6a7f64ea036462441b829a5a50e1dd9fdf59e0e6491998d40c197257",
    ),
    (
        // bn128_mul_32_byte_coord_and_scalar
        "089142debb13c461f61523586a60732d8b69c5b38a3380a74da7b2961d867dbf\
         2d5fc7bbc013c16d7945f190b232eacc25da675c0eb093fe6b9f1b4b4e107b36\
         25f8c89ea3437f44f8fc8b6bfbb6312074dc6f983809a5e809ff4e1d076dd585",
        "2941869105523b2a0f2b7a1a9d57bbb09cd4db8d2c9fa3493958c73ba2a858d1\
         2988fe69f24f379d94accb305909c984f836e3431a8e74b6bbdb584dc81beda8",
    ),
    (
        // go-ethereum chfast1
        "2bd3e6d0f3b142924f5ca7b49ce5b9d54c4703d7ae5648e61d02268b1a0a9fb7\
         21611ce0a6af85915e2f1d70300909ce2e49dfad4a4619c8390cae66cefdb204\
         00000000000000000000000000000000000000000000000011138ce750fa15c2",
        "070a8d6a982153cae4be29d434e8faef8a47b274a053f5a4ee2a6c9c13c31e5c\
         031b8ce914eba3a9ffb989f9cdd5b0f01943074bf4f0f315690ec3cec6981afc",
    ),
    (
        // go-ethereum chfast2
        "070a8d6a982153cae4be29d434e8faef8a47b274a053f5a4ee2a6c9c13c31e5c\
         031b8ce914eba3a9ffb989f9cdd5b0f01943074bf4f0f315690ec3cec6981afc\
         30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd46",
        "025a6f4181d2b4ea8b724290ffb40156eb0adb514c688556eb79cdea0752c2bb\
         2eff3f31dea215f1eb86023a133a996eb6300b44da664d64251d05381bb8a02e",
    ),
    (
        // go-ethereum chfast3
        "025a6f4181d2b4ea8b724290ffb40156eb0adb514c688556eb79cdea0752c2bb\
         2eff3f31dea215f1eb86023a133a996eb6300b44da664d64251d05381bb8a02e\
         183227397098d014dc2822db40c0ac2ecbc0b548b438e5469e10460b6c3e7ea3",
        "14789d0d4a730b354403b5fac948113739e276c23e0258d8596ee72f9cd9d323\
         0af18a63153e0ec25ff9f2951dd3fa90ed0197bfef6e2a1a62b5095b9d2b4a27",
    ),
    (
        // go-ethereum cdetrio1
        "1a87b0584ce92f4593d161480614f2989035225609f08058ccfa3d0f940febe3\
         1a2f3c951f6dadcc7ee9007dff81504b0fcd6d7cf59996efdc33d92bf7f9f8f6\
         ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "2cde5879ba6f13c0b5aa4ef627f159a3347df9722efce88a9afbb20b763b4c41\
         1aa7e43076f6aee272755a7f9b84832e71559ba0d2e0b17d5f9f01755e5b0d11",
    ),
    (
        // go-ethereum cdetrio2
        "1a87b0584ce92f4593d161480614f2989035225609f08058ccfa3d0f940febe3\
         1a2f3c951f6dadcc7ee9007dff81504b0fcd6d7cf59996efdc33d92bf7f9f8f6\
         30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000",
        "1a87b0584ce92f4593d161480614f2989035225609f08058ccfa3d0f940febe3\
         163511ddc1c3f25d396745388200081287b3fd1472d8339d5fecb2eae0830451",
    ),
    (
        // go-ethereum cdetrio3
        "1a87b0584ce92f4593d161480614f2989035225609f08058ccfa3d0f940febe3\
         1a2f3c951f6dadcc7ee9007dff81504b0fcd6d7cf59996efdc33d92bf7f9f8f6\
         0000000000000000000000000000000100000000000000000000000000000000",
        "1051acb0700ec6d42a88215852d582efbaef31529b6fcbc3277b5c1b300f5cf0\
         135b2394bb45ab04b8bd7611bd2dfe1de6a4e6e2ccea1ea1955f577cd66af85b",
    ),
    (
        // go-ethereum cdetrio4
        "1a87b0584ce92f4593d161480614f2989035225609f08058ccfa3d0f940febe3\
         1a2f3c951f6dadcc7ee9007dff81504b0fcd6d7cf59996efdc33d92bf7f9f8f6\
         0000000000000000000000000000000000000000000000000000000000000009",
        "1dbad7d39dbc56379f78fac1bca147dc8e66de1b9d183c7b167351bfe0aeab74\
         2cd757d51289cd8dbd0acf9e673ad67d0f0a89f912af47ed1be53664f5692575",
    ),
    (
        // go-ethereum cdetrio5
        "1a87b0584ce92f4593d161480614f2989035225609f08058ccfa3d0f940febe3\
         1a2f3c951f6dadcc7ee9007dff81504b0fcd6d7cf59996efdc33d92bf7f9f8f6\
         0000000000000000000000000000000000000000000000000000000000000001",
        "1a87b0584ce92f4593d161480614f2989035225609f08058ccfa3d0f940febe3\
         1a2f3c951f6dadcc7ee9007dff81504b0fcd6d7cf59996efdc33d92bf7f9f8f6",
    ),
    (
        // go-ethereum cdetrio6
        "17c139df0efee0f766bc0204762b774362e4ded88953a39ce849a8a7fa163fa9\
         01e0559bacb160664764a357af8a9fe70baa9258e0b959273ffc5718c6d4cc7c\
         ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "29e587aadd7c06722aabba753017c093f70ba7eb1f1c0104ec0564e7e3e21f60\
         22b1143f6a41008e7755c71c3d00b6b915d386de21783ef590486d8afa8453b1",
    ),
    (
        // go-ethereum cdetrio7
        "17c139df0efee0f766bc0204762b774362e4ded88953a39ce849a8a7fa163fa9\
         01e0559bacb160664764a357af8a9fe70baa9258e0b959273ffc5718c6d4cc7c\
         30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000",
        "17c139df0efee0f766bc0204762b774362e4ded88953a39ce849a8a7fa163fa9\
         2e83f8d734803fc370eba25ed1f6b8768bd6d83887b87165fc2434fe11a830cb",
    ),
    (
        // go-ethereum cdetrio8
        "17c139df0efee0f766bc0204762b774362e4ded88953a39ce849a8a7fa163fa9\
         01e0559bacb160664764a357af8a9fe70baa9258e0b959273ffc5718c6d4cc7c\
         0000000000000000000000000000000100000000000000000000000000000000",
        "221a3577763877920d0d14a91cd59b9479f83b87a653bb41f82a3f6f120cea7c\
         2752c7f64cdd7f0e494bff7b60419f242210f2026ed2ec70f89f78a4c56a1f15",
    ),
    (
        // go-ethereum cdetrio9
        "17c139df0efee0f766bc0204762b774362e4ded88953a39ce849a8a7fa163fa9\
         01e0559bacb160664764a357af8a9fe70baa9258e0b959273ffc5718c6d4cc7c\
         0000000000000000000000000000000000000000000000000000000000000009",
        "228e687a379ba154554040f8821f4e41ee2be287c201aa9c3bc02c9dd12f1e69\
         1e0fd6ee672d04cfd924ed8fdc7ba5f2d06c53c1edc30f65f2af5a5b97f0a76a",
    ),
    (
        // go-ethereum cdetrio10
        "17c139df0efee0f766bc0204762b774362e4ded88953a39ce849a8a7fa163fa9\
         01e0559bacb160664764a357af8a9fe70baa9258e0b959273ffc5718c6d4cc7c\
         0000000000000000000000000000000000000000000000000000000000000001",
        "17c139df0efee0f766bc0204762b774362e4ded88953a39ce849a8a7fa163fa9\
         01e0559bacb160664764a357af8a9fe70baa9258e0b959273ffc5718c6d4cc7c",
    ),
    (
        // go-ethereum cdetrio11
        "039730ea8dff1254c0fee9c0ea777d29a9c710b7e616683f194f18c43b43b869\
         073a5ffcc6fc7a28c30723d6e58ce577356982d65b833a5a5c15bf9024b43d98\
         ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "00a1a234d08efaa2616607e31eca1980128b00b415c845ff25bba3afcb81dc00\
         242077290ed33906aeb8e42fd98c41bcb9057ba03421af3f2d08cfc441186024",
    ),
    (
        // go-ethereum cdetrio12
        "039730ea8dff1254c0fee9c0ea777d29a9c710b7e616683f194f18c43b43b869\
         073a5ffcc6fc7a28c30723d6e58ce577356982d65b833a5a5c15bf9024b43d98\
         30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000",
        "039730ea8dff1254c0fee9c0ea777d29a9c710b7e616683f194f18c43b43b869\
         2929ee761a352600f54921df9bf472e66217e7bb0cee9032e00acc86b3c8bfaf",
    ),
    (
        // go-ethereum cdetrio13
        "039730ea8dff1254c0fee9c0ea777d29a9c710b7e616683f194f18c43b43b869\
         073a5ffcc6fc7a28c30723d6e58ce577356982d65b833a5a5c15bf9024b43d98\
         0000000000000000000000000000000100000000000000000000000000000000",
        "1071b63011e8c222c5a771dfa03c2e11aac9666dd097f2c620852c3951a4376a\
         2f46fe2f73e1cf310a168d56baa5575a8319389d7bfa6b29ee2d908305791434",
    ),
    (
        // go-ethereum cdetrio14
        "039730ea8dff1254c0fee9c0ea777d29a9c710b7e616683f194f18c43b43b869\
         073a5ffcc6fc7a28c30723d6e58ce577356982d65b833a5a5c15bf9024b43d98\
         0000000000000000000000000000000000000000000000000000000000000009",
        "19f75b9dd68c080a688774a6213f131e3052bd353a304a189d7a2ee367e3c258\
         2612f545fb9fc89fde80fd81c68fc7dcb27fea5fc124eeda69433cf5c46d2d7f",
    ),
    (
        // go-ethereum cdetrio15
        "039730ea8dff1254c0fee9c0ea777d29a9c710b7e616683f194f18c43b43b869\
         073a5ffcc6fc7a28c30723d6e58ce577356982d65b833a5a5c15bf9024b43d98\
         0000000000000000000000000000000000000000000000000000000000000001",
        "039730ea8dff1254c0fee9c0ea777d29a9c710b7e616683f194f18c43b43b869\
         073a5ffcc6fc7a28c30723d6e58ce577356982d65b833a5a5c15bf9024b43d98",
    ),
    (
        // go-ethereum zeroScalar
        "039730ea8dff1254c0fee9c0ea777d29a9c710b7e616683f194f18c43b43b869\
         073a5ffcc6fc7a28c30723d6e58ce577356982d65b833a5a5c15bf9024b43d98\
         0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000000000",
    ),
];

/// Points of the twist's curve over Fq2 that are not in G2.
const OUTSIDE_G2: [[&str; 4]; 6] = [
    // of order 10069
    [
        "4242634849718820627804129782679212846596216250800357153573377659391452783136",
        "4090691240069120759315065246361479212225481603880806462190371469740321855829",
        "4036134539015862464601354023457425837374351772731204885288899915281815968009",
        "14246355983925667385542481804049836001858086658182638075692928252062425245302",
    ],
    // of order 5864401
    [
        "20525178450060709551485105910910568386908746052614997316610714770322456752691",
        "8349188462385473271851183370399211320990557402257776390542997640146865097396",
        "19123853049010149751177720435523736305565120933827721296949328145385353607997",
        "7518493020955501002415962037867705774533549796051830874276788303564142354289",
    ],
    // of order 1875725156269
    [
        "2289838415268637141520513488810700307271997689754194419801660042241556276072",
        "20343840066414458489901414625626024399915984316789890697596908279792574878050",
        "20491858436579240604579726516165754374316082497044876231370818981788885861728",
        "15718810766284456241270174784176353057618881611734664827663928246262579178168",
    ],
    // of order 197620364512881247228717050342013327560683201906968909
    [
        "3872794501934505599737717565494147120172951447925606352508570574340421256517",
        "17206663593482922203986143927353354052656625556822137682489363374009797586738",
        "3407237486693709474067997143574287105221668184060509805262598904761727064231",
        "10953422586519882933163816594025465516830992812910385044558380733846179763505",
    ],
    // the generator moved by the point of order 10069
    [
        "5924770520218739268008814884232743786306851908351958773709127788739711704421",
        "13036622153163642629955551569991634572356798654961626494865631967314511838964",
        "10372373901104454802910863019193693135591444498033474043305492866709407514846",
        "19849104517389926172508049393726115656768380446489172477302433895542881226807",
    ],
    // of large order
    [
        "19974763377648819826340724986370432150060698532589812199810047327483801988852",
        "13758865295177977346249424499186594001765199271824762372862274351184619919189",
        "1339171964388596199918839740806201823179157739759348149067788207802041435282",
        "18155049543621767736690253161980101990509663820526455685159627627137370137292",
    ],
];
