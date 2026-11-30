#![no_main]
pico_sdk::entrypoint!(main);

use pico_sdk::io::commit_bytes;
use substrate_bn::{pairing, pairing_batch, AffineG1, Fq, Fq2, Fr, Group, Gt, G1, G2};

const ITERATIONS: usize = 6000;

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
}
