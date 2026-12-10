use common::run_proof;

fn main() {
    // The big-endian x-coordinates of 6001 * G and 2^6000 * G, from upstream substrate-bn 0.6.0 on
    // the host: Jacobian arithmetic converted to affine, each cross-checked against scalar
    // multiplication.
    //
    // Then one byte for each product `pairing_check` is asked about, 1 for a product that is 1:
    // two pairings that cancel, two products that are not 1, a product that is 1 around a pair
    // with the point at infinity, two empty products, and three more pairings that cancel, whose
    // witnesses take the three values of `i`.
    //
    // Then, big-endian: in Fq, the inverse of 3, the root 25^((q + 1) / 4) = -5 of 25, and two
    // zero bytes, as 3 and 5 are not squares; the inverse of 3 in Fr; and in Fq2, as `c0`, `c1`,
    // the inverse of 3 + 5u, the root of (3 + 5u)^2 that Algorithm 9 of eprint 2012/685 gives,
    // which is -(3 + 5u), and two zero bytes, as 2 + u and 1 + 3u are not squares. These are from
    // integer arithmetic on the host, apart from any curve library.
    //
    // Then one byte for each point the guest asks `AffineG2::new` about: three of G2, six of
    // the curve outside it, one off the curve.
    let commits = common::hex(concat!(
        "1989717cd787a8aa374bb14212b72fa85e3b2667bc66f4f928b3e213b6f63e1d",
        "0bb5351414f358380b50fecf6731a6f908981d75a140cc01d6c157b425efed90",
        "010000010101010101",
        "2042def740cbc01bd03583cf0100e593ba56470b9af68708d2c05d6490535385",
        "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd42",
        "00",
        "00",
        "2042def740cbc01bd03583cf0100e59370229adafbd0f5b62d414e62a0000001",
        "29467f25c013bd50c2db0e48d7df43d75b9408129cd9871e1cb2595ec7b5e717",
        "2c1f3877cd52e4dabea38adb1bb9b273738c95deee49a2175c780742019f232a",
        "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd44",
        "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd42",
        "00",
        "00",
        "000000",
        "010101010101",
        "02",
    ));
    run_proof!(
        [
            BN254_ADD,
            BN254_DOUBLE,
            BN254_FP_ADD,
            BN254_FP2_ADD,
            BN254_FP2_SUB,
            BN254_FP2_MUL
        ],
        commits = commits,
        // The five products that are 1 take the host's witness. With the final exponentiation in
        // place of the witness, a product makes 2,953 more of these calls and commits the same
        // byte: the run makes 103,835 with every witness taken, and 118,600 with none. The cap is
        // halfway to one product without its witness. Count both again when the fork's counts
        // move, or the cap goes slack.
        at_most = [(BN254_FP2_MUL, 105_311)],
    );
}
