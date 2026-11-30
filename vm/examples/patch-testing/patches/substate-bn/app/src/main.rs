#![no_main]
pico_sdk::entrypoint!(main);

use pico_sdk::io::commit_bytes;
use substrate_bn::{
    pairing, pairing_batch, AffineG1, AffineG2, Fq, Fq2, Fr, Group, GroupError, Gt, G1, G2,
};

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
}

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
