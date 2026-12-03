//! Host tests. A few known answers per function live here; `vectors` runs the full set that
//! zkevm-test-monitor's `gen_accel_vectors.py` produces, from JSON in `$PICO_ACCEL_VECTORS`.

use std::{collections::BTreeMap, path::PathBuf};

use serde_json::Value;

use super::{
    hash::{KECCAK_RATE, RATE_LANES},
    *,
};

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn unhex_array<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap()
}

/// `zkvm_keccak256` and the others, on a byte string.
fn hash(
    f: unsafe extern "C" fn(*const u8, usize, *mut [u8; 32]) -> ZkvmStatus,
    data: &[u8],
) -> [u8; 32] {
    let mut out = [0xcc; 32];
    assert_eq!(unsafe { f(data.as_ptr(), data.len(), &mut out) }, ZKVM_EOK);
    out
}

#[test]
fn hashes() {
    let k = |d: &[u8]| hex::encode(hash(zkvm_keccak256, d));
    assert_eq!(
        k(b""),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        k(b"abc"),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    let s = |d: &[u8]| hex::encode(hash(zkvm_sha256, d));
    assert_eq!(
        s(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        s(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let r = |d: &[u8]| hex::encode(hash(zkvm_ripemd160, d));
    assert_eq!(
        r(b"abc"),
        "0000000000000000000000008eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    );
}

/// Keccak-256 by the book, on the host's permutation.
fn keccak_reference(data: &[u8]) -> [u8; 32] {
    let mut padded = data.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(KECCAK_RATE) {
        padded.push(0);
    }
    *padded.last_mut().unwrap() ^= 0x80;
    let mut state = [0u64; 25];
    for block in padded.chunks(KECCAK_RATE) {
        for (lane, b) in state.iter_mut().zip(block.chunks(8)) {
            *lane ^= u64::from_le_bytes(b.try_into().unwrap());
        }
        keccak::f1600(&mut state);
    }
    let mut want = [0u8; 32];
    for (w, lane) in want.chunks_mut(8).zip(state) {
        w.copy_from_slice(&lane.to_le_bytes());
    }
    want
}

/// The misaligned absorb's word joins, at every offset, against the block's bytes read directly.
#[test]
fn keccak_absorb_shifted_matches_bytes() {
    let words: Vec<u64> = (0..=RATE_LANES as u64)
        .map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x0123_4567)
        .collect();
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    for offset in 1..8 {
        let mut got = [0u64; 25];
        super::hash::absorb_shifted(&mut got, offset, |i| words[i]);
        let mut want = [0u64; 25];
        for (lane, b) in want
            .iter_mut()
            .zip(bytes[offset..offset + KECCAK_RATE].chunks(8))
        {
            *lane = u64::from_le_bytes(b.try_into().unwrap());
        }
        assert_eq!(got, want, "offset {offset}");
    }
}

/// Every length across the block boundaries, from every start address within a word.
#[test]
fn hashes_any_length_and_alignment() {
    use sha2::Digest as _;
    let buf: Vec<u8> = (0..1100u32).map(|i| (i * 7 + 3) as u8).collect();
    for start in 0..8 {
        for len in (0..=300)
            .filter(|l| l % 17 < 3 || (130..=140).contains(l) || (54..=66).contains(l))
            .chain([1000])
        {
            let data = &buf[start..start + len];
            assert_eq!(
                hash(zkvm_sha256, data),
                <[u8; 32]>::from(sha2::Sha256::digest(data))
            );
            assert_eq!(
                hash(zkvm_keccak256, data),
                keccak_reference(data),
                "keccak len {len} start {start}"
            );
        }
    }
}

#[test]
fn null_with_zero_length_is_empty() {
    let mut out = [0u8; 32];
    assert_eq!(
        unsafe { zkvm_sha256(core::ptr::null(), 0, &mut out) },
        ZKVM_EOK
    );
    assert_eq!(out, hash(zkvm_sha256, b""));
    // A zero modulus length writes nothing, so the output may be NULL too.
    let null = core::ptr::null();
    let status = unsafe { zkvm_modexp(null, 0, null, 0, null, 0, core::ptr::null_mut()) };
    assert_eq!(status, ZKVM_EOK);
    let mut verified = false;
    assert_eq!(
        unsafe { zkvm_bn254_pairing(core::ptr::null(), 0, &mut verified) },
        ZKVM_EOK
    );
    assert!(verified);
}

/// A NULL argument aborts the run. The functions cannot unwind, so each call runs in a child
/// process: this test binary again, running only the ignored test named.
#[test]
fn null_pointers_abort() {
    for (test, message) in [
        ("null_data", "zkvm_sha256: `data` is NULL"),
        ("null_output", "zkvm_keccak256: `output` is NULL"),
        ("null_point_output", "zkvm_bn254_g1_add: `result` is NULL"),
    ] {
        let name = format!("zkvm_accelerators::tests::{test}");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([&name, "--exact", "--ignored", "--nocapture"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(!child.status.success(), "{test} returned");
        assert!(stderr.contains(message), "{test}: {stderr}");
    }
}

#[test]
#[ignore = "run by null_pointers_abort"]
fn null_data() {
    let mut out = [0u8; 32];
    unsafe { zkvm_sha256(core::ptr::null(), 32, &mut out) };
}

#[test]
#[ignore = "run by null_pointers_abort"]
fn null_output() {
    unsafe { zkvm_keccak256(b"abc".as_ptr(), 3, core::ptr::null_mut()) };
}

#[test]
#[ignore = "run by null_pointers_abort"]
fn null_point_output() {
    let p = [0u8; 64];
    unsafe { zkvm_bn254_g1_add(&p, &p, core::ptr::null_mut()) };
}

#[test]
fn modexp() {
    let run = |b: &str, e: &str, m: &str| {
        let (b, e, m) = (unhex(b), unhex(e), unhex(m));
        let mut out = vec![0xcc; m.len()];
        let status = unsafe {
            zkvm_modexp(
                b.as_ptr(),
                b.len(),
                e.as_ptr(),
                e.len(),
                m.as_ptr(),
                m.len(),
                out.as_mut_ptr(),
            )
        };
        assert_eq!(status, ZKVM_EOK);
        hex::encode(out)
    };
    // EIP-198's example: 3^(p-1) mod p = 1, for secp256k1's p.
    let p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
    let p_1 = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e";
    assert_eq!(run("03", p_1, p), format!("{:064x}", 1));
    assert_eq!(run("", p_1, p), format!("{:064}", 0));
    assert_eq!(run("05", "", "0007"), "0001");
    assert_eq!(run("05", "02", "0000"), "0000");
}

/// The `UINT256_MUL` path, with the host's software mulmod in place of the syscall, against revm's
/// software modexp: moduli of each width up to 256 bits, odd and even, around a limb's carry
/// (2^256 - 1) and behind zero bytes; bases and exponents around the 32-byte chunk. Moduli too
/// wide or zero take the software path and are checked too.
#[test]
fn modexp_matches_software() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut bytes = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect()
    };
    let bn254_r = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
    let secp256k1_p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
    let mut moduli: Vec<Vec<u8>> = ["01", "02", "07", "ff", bn254_r, secp256k1_p]
        .iter()
        .map(|m| unhex(m))
        .collect();
    moduli.push(vec![0xff; 32]);
    let mut top = bytes(32);
    top[0] |= 0x80;
    top[31] &= 0xfe;
    moduli.push(top);
    for len in [5, 16, 31, 32] {
        let mut m = bytes(len);
        m[0] |= 1;
        moduli.push(m);
    }
    let mut wide = bytes(33);
    wide[0] |= 1;
    moduli.push(wide);
    moduli.push(vec![0; 32]);

    for m in &moduli {
        let mut cases = vec![];
        for bl in [0usize, 1, 31, 32, 33, 64, 65, 100] {
            for el in [0usize, 1, 8, 32, 33] {
                cases.push((bytes(bl), bytes(el)));
            }
        }
        cases.push((vec![0xff; 64], vec![0xff; 32]));
        cases.push((m.clone(), vec![3]));
        for (base, exp) in &cases {
            for pad in [0usize, 1, 7] {
                let mut padded = vec![0u8; pad];
                padded.extend_from_slice(m);
                let mut out = vec![0xcc; padded.len()];
                let status = unsafe {
                    zkvm_modexp(
                        base.as_ptr(),
                        base.len(),
                        exp.as_ptr(),
                        exp.len(),
                        padded.as_ptr(),
                        padded.len(),
                        out.as_mut_ptr(),
                    )
                };
                assert_eq!(status, ZKVM_EOK);
                let want = aurora_engine_modexp::modexp(base, exp, &padded);
                let n = want.len().min(padded.len());
                let mut expected = vec![0u8; padded.len() - n];
                expected.extend_from_slice(&want[want.len() - n..]);
                assert_eq!(
                    out,
                    expected,
                    "base {} exp {} modulus {}",
                    hex::encode(base),
                    hex::encode(exp),
                    hex::encode(&padded)
                );
            }
        }
    }
}

/// `zkvm_modexp`'s output.
fn modexp_zkvm(base: &[u8], exp: &[u8], modulus: &[u8]) -> Vec<u8> {
    let mut out = vec![0xcc; modulus.len()];
    let status = unsafe {
        zkvm_modexp(
            base.as_ptr(),
            base.len(),
            exp.as_ptr(),
            exp.len(),
            modulus.as_ptr(),
            modulus.len(),
            out.as_mut_ptr(),
        )
    };
    assert_eq!(status, ZKVM_EOK);
    out
}

/// revm's software modexp, right-aligned in the modulus's length.
fn modexp_software(base: &[u8], exp: &[u8], modulus: &[u8]) -> Vec<u8> {
    let want = aurora_engine_modexp::modexp(base, exp, modulus);
    let n = want.len().min(modulus.len());
    let mut out = vec![0u8; modulus.len() - n];
    out.extend_from_slice(&want[want.len() - n..]);
    out
}

/// The path for moduli wider than 256 bits against revm's software modexp: moduli from 33 bytes to
/// 1024, odd, even and powers of two, with the top limb full or nearly empty and behind zero
/// bytes; bases shorter and longer than the modulus; exponents for every window width.
#[test]
fn modexp_wide_matches_software() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut bytes = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect()
    };
    let mut moduli: Vec<Vec<u8>> = vec![];
    for (len, top) in [
        (33, 0x01),
        (40, 0x80),
        (41, 0x01),
        (64, 0xff),
        (279, 0x7f),
        (1024, 0xc3),
    ] {
        let mut m = bytes(len);
        m[0] = top;
        let last = m.len() - 1;
        m[last] |= 1;
        moduli.push(m.clone());
        // Even: a factor of 2^9.
        m[last] = 0;
        m[last - 1] &= 0xfe;
        moduli.push(m);
    }
    // 2^320, and the benchmark's moduli: 0x00ff..ff limbs, and all ones.
    moduli.push([vec![1], vec![0; 40]].concat());
    moduli.push(
        [[0u8].as_slice(), &[0xff; 31]]
            .concat()
            .repeat(8)
            .into_iter()
            .chain([0xff; 23])
            .collect(),
    );
    moduli.push(vec![0xff; 48]);

    let exps: Vec<Vec<u8>> = vec![
        vec![],
        vec![0, 0],
        vec![1],
        vec![2],
        vec![3],
        vec![0, 0, 3],
        vec![1, 0, 1],
        bytes(4),
        bytes(12),
        vec![0xff; 32],
        bytes(90),
    ];
    for m in &moduli {
        let bases = [
            vec![],
            vec![0],
            vec![7],
            bytes(m.len() - 1),
            m.clone(),
            bytes(m.len()),
            bytes(2 * m.len() + 5),
            vec![0xff; m.len() + 1],
        ];
        // The long exponents only against the narrower moduli, to keep the test quick.
        let exps = if m.len() > 64 { &exps[..8] } else { &exps[..] };
        for base in &bases {
            for exp in exps {
                for pad in [0usize, 3] {
                    let padded = [vec![0; pad], m.clone()].concat();
                    assert_eq!(
                        modexp_zkvm(base, exp, &padded),
                        modexp_software(base, exp, &padded),
                        "base {} exp {} modulus {}",
                        hex::encode(base),
                        hex::encode(exp),
                        hex::encode(&padded)
                    );
                }
            }
        }
    }
}

/// Long division's rare steps, which random operands reach about once in 2^63 digits: a quotient
/// digit estimated one too high after the test against the divisor's second limb, which adds the
/// divisor back; and a dividend whose top limb equals the divisor's, where the estimate is capped.
/// `base^1 mod m` is the base's remainder.
#[test]
fn modexp_wide_division_corners() {
    // `a * q - 1`, big-endian, for a little-endian `a`.
    let times_minus_one = |a: &[u64], q: u64| -> Vec<u8> {
        let mut limbs = vec![0u64; a.len() + 1];
        let mut carry = 0u128;
        for (i, &x) in a.iter().enumerate() {
            let t = x as u128 * q as u128 + carry;
            limbs[i] = t as u64;
            carry = t >> 64;
        }
        limbs[a.len()] = carry as u64;
        let mut i = 0;
        while limbs[i] == 0 {
            limbs[i] = u64::MAX;
            i += 1;
        }
        limbs[i] -= 1;
        limbs.iter().rev().flat_map(|l| l.to_be_bytes()).collect()
    };
    let be = |a: &[u64]| -> Vec<u8> { a.iter().rev().flat_map(|l| l.to_be_bytes()).collect() };
    // Normalized divisors whose low limbs are large, so a multiple less one keeps its top limbs.
    let divisors: [&[u64]; 3] = [
        &[u64::MAX, u64::MAX, 0, 0, 1 << 63],
        &[u64::MAX, 0x1234_5678, u64::MAX, 0, 0x8000_0000_0000_0001],
        &[u64::MAX; 5],
    ];
    for v in divisors {
        let modulus = be(v);
        let mut v_minus_one = modulus.clone();
        *v_minus_one.last_mut().unwrap() -= 1;
        for q in [2, 3, 0x8000_0000_0000_0000, u64::MAX - 1, u64::MAX] {
            let base = times_minus_one(v, q);
            assert_eq!(modexp_zkvm(&base, &[1], &modulus), v_minus_one, "q {q:#x}");
        }
        // `v * 2^64 - 1`: its top limb is the divisor's.
        let shifted: Vec<u64> = [0].into_iter().chain(v.iter().copied()).collect();
        let base = times_minus_one(&shifted, 1);
        assert_eq!(modexp_zkvm(&base, &[1], &modulus), v_minus_one);
        assert_eq!(modexp_software(&base, &[1], &modulus), v_minus_one);
    }
}

#[test]
fn blake2f() {
    // EIP-152's test vector 5: BLAKE2b-512("abc") after 12 rounds.
    let mut state: [u8; 64] = unhex_array("48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b");
    let m: [u8; 128] = unhex_array(&format!("616263{}", "00".repeat(125)));
    let t: [u8; 16] = unhex_array(&format!("03{}", "00".repeat(15)));
    assert_eq!(unsafe { zkvm_blake2f(12, &mut state, &m, &t, 1) }, ZKVM_EOK);
    assert_eq!(hex::encode(state), "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
    let before = state;
    assert_eq!(
        unsafe { zkvm_blake2f(12, &mut state, &m, &t, 2) },
        ZKVM_EFAIL
    );
    assert_eq!(state, before);
}

/// An output may share its address with an input.
#[test]
fn in_place() {
    // sha256 over its own output buffer.
    let mut buf = *b"abc_____________________________";
    let p = buf.as_mut_ptr();
    assert_eq!(unsafe { zkvm_sha256(p, 3, p as *mut [u8; 32]) }, ZKVM_EOK);
    assert_eq!(buf, hash(zkvm_sha256, b"abc"));
    // G + G into G's own bytes.
    let mut g = unhex_array::<64>(&format!("{:064x}{:064x}", 1, 2));
    let mut two_g = [0u8; 64];
    let two = unhex_array::<32>(&format!("{:064x}", 2));
    assert_eq!(unsafe { zkvm_bn254_g1_mul(&g, &two, &mut two_g) }, ZKVM_EOK);
    let p: *mut [u8; 64] = &mut g;
    assert_eq!(unsafe { zkvm_bn254_g1_add(p, p, p) }, ZKVM_EOK);
    assert_eq!(g, two_g);
    // 3^2 mod 7 over the base.
    let mut base = [0u8, 3];
    let (e, m) = ([2u8], [0u8, 7]);
    let b = base.as_mut_ptr();
    assert_eq!(
        unsafe { zkvm_modexp(b, 2, e.as_ptr(), 1, m.as_ptr(), 2, b) },
        ZKVM_EOK
    );
    assert_eq!(base, [0, 2]);
}

/// The sum of two encoded G1 points, `None` for [`ZKVM_EFAIL`].
fn bls12_g1_add(a: &[u8; 96], b: &[u8; 96]) -> Option<[u8; 96]> {
    let mut sum = [0xcc; 96];
    let status = unsafe { zkvm_bls12_g1_add(a, b, &mut sum) };
    assert!(status == ZKVM_EOK || status == ZKVM_EFAIL);
    (status == ZKVM_EOK).then_some(sum)
}

/// The sum of two encoded G2 points, `None` for [`ZKVM_EFAIL`].
fn bls12_g2_add(a: &[u8; 192], b: &[u8; 192]) -> Option<[u8; 192]> {
    let mut sum = [0xcc; 192];
    let status = unsafe { zkvm_bls12_g2_add(a, b, &mut sum) };
    assert!(status == ZKVM_EOK || status == ZKVM_EFAIL);
    (status == ZKVM_EOK).then_some(sum)
}

/// The base field's modulus.
const BLS12_P: &str = "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab";

/// geth's `matter_g1_add_0` and `matter_g2_add_0`.
#[test]
fn bls12_add_known_answers() {
    let a = unhex_array(
        "12196c5a43d69224d8713389285f26b98f86ee910ab3dd668e413738282003cc5b7357af9a7af54bb713d62255e80f5606ba8102bfbeea4416b710c73e8cce3032c31c6269c44906f8ac4f7874ce99fb17559992486528963884ce429a992fee",
    );
    let b = unhex_array(
        "0001101098f5c39893765766af4512a0c74e1bb89bc7e6fdf14e3e7337d257cc0f94658179d83320b99f31ff94cd2bac03e1a9f9f44ca2cdab4f43a1a3ee3470fdf90b2fc228eb3b709fcd72f014838ac82a6d797aeefed9a0804b22ed1ce8f7",
    );
    let sum = unhex_array(
        "1466e1373ae4a7e7ba885c5f0c3ccfa48cdb50661646ac6b779952f466ac9fc92730dcaed9be831cd1f8c4fefffd52090c1fb750d2285d4ca0378e1e8cdbf6044151867c34a711b73ae818aee6dbe9e886f53d7928cc6ed9c851e0422f609b11",
    );
    assert_eq!(bls12_g1_add(&a, &b), Some(sum));
    // The sum may be written over the first point.
    let mut in_place = a;
    let p: *mut [u8; 96] = &mut in_place;
    assert_eq!(unsafe { zkvm_bls12_g1_add(p, &b, p) }, ZKVM_EOK);
    assert_eq!(in_place, sum);

    let a = unhex_array(
        "039b10ccd664da6f273ea134bb55ee48f09ba585a7e2bb95b5aec610631ac49810d5d616f67ba0147e6d1be476ea220e00fbcdff4e48e07d1f73ec42fe7eb026f5c30407cfd2f22bbbfe5b2a09e8a7bb4884178cb6afd1c95f80e646929d300401ed3b0e71acb0adbf44643374edbf4405af87cfc0507db7e8978889c6c3afbe9754d1182e98ac3060d64994d31ef5761681a2bf65b83be5a2ca50430949b6e2a099977482e9405b593f34d2ed877a3f0d1bddc37d0cec4d59d7df74b2b8f2df",
    );
    let b = unhex_array(
        "17c9fcf0504e62d3553b2f089b64574150aa5117bd3d2e89a8c1ed59bb7f70fb83215975ef31976e757abf60a75a1d9f08f5a53d704298fe0cfc955e020442874fe87d5c729c7126abbdcbed355eef6c8f07277bee6d49d56c4ebaf3348486241302dcc50c6ce4c28086f8e1b43f9f65543cf598be440123816765ab6bc93f62bceda80045fbcad8598d4f32d03ee8fa0bbb4eb37628d60b035a3e0c45c0ea8c4abef5a6ddc5625e0560097ef9caab208221062e81cd77ef72162923a1906a40",
    );
    let sum = unhex_array(
        "0a9b880c2c13da05bdeda62ea8f61e5fc2bf0b7aa5cc31eaf512bef7c5073d9e9927084b512e818dbf05eab697ba06610b963b527aa3ec36813b108f2294115f732c878ac28551b5490615b436406773b5bb6a3f002be0e54db0bcebe40cb2e20bd6e9060b42e36b57d88bc95b8b993da2d9d5acd95b73bad0509c2324212bcf7a94a46901932c0750535d00008a34f70a374afd32bc3bb20c22a8864ce0dafe298bda17260b9d1d598a80830400c3fd4e8a8f677630eae5d4aa0a76a434e0ba",
    );
    assert_eq!(bls12_g2_add(&a, &b), Some(sum));
    let mut in_place = a;
    let p: *mut [u8; 192] = &mut in_place;
    assert_eq!(unsafe { zkvm_bls12_g2_add(p, &b, p) }, ZKVM_EOK);
    assert_eq!(in_place, sum);
}

/// `k G + l G` is `(k + l) G`, for the pairs an addition tells apart: two different points, a
/// point and itself, two opposite points, and the point at infinity on either side or both. The
/// multiples come from the multiexponentiation.
#[test]
fn bls12_add_agrees_with_the_multiples_of_the_generator() {
    let scalar = |k: u64| unhex_array::<32>(&format!("{k:064x}"));
    // r - 2, for -2 G
    let minus_two = unhex_array("73eda753299d7d483339d80809a1d80553bda402fffe5bfefffffffeffffffff");
    let g1 = |scalar: [u8; 32]| {
        let point = unhex_array(
            "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1",
        );
        let mut multiple = [0xcc; 96];
        let pair = Bls12G1MsmPair { point, scalar };
        assert_eq!(
            unsafe { zkvm_bls12_g1_msm(&pair, 1, &mut multiple) },
            ZKVM_EOK
        );
        multiple
    };
    let g2 = |scalar: [u8; 32]| {
        let point = unhex_array(
            "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb813e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b828010606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be",
        );
        let mut multiple = [0xcc; 192];
        let pair = Bls12G2MsmPair { point, scalar };
        assert_eq!(
            unsafe { zkvm_bls12_g2_msm(&pair, 1, &mut multiple) },
            ZKVM_EOK
        );
        multiple
    };
    assert_eq!(g1(scalar(0)), [0; 96]);
    assert_eq!(g2(scalar(0)), [0; 192]);
    for (k, l, sum) in [
        (scalar(2), scalar(3), scalar(5)),
        (scalar(2), scalar(2), scalar(4)),
        (scalar(2), minus_two, scalar(0)),
        (scalar(2), scalar(0), scalar(2)),
        (scalar(0), scalar(2), scalar(2)),
        (scalar(0), scalar(0), scalar(0)),
    ] {
        assert_eq!(bls12_g1_add(&g1(k), &g1(l)), Some(g1(sum)));
        assert_eq!(bls12_g2_add(&g2(k), &g2(l)), Some(g2(sum)));
    }
}

/// Addition takes the points of the curve outside the subgroup, which the multiexponentiation
/// and the pairing refuse.
#[test]
fn bls12_add_takes_points_outside_the_subgroup() {
    use ::bls12_381::{fp::Fp, fp2::Fp2};

    // G1: (0, 2) has order 3, so its double is its opposite, (0, p - 2).
    let t = unhex_array::<96>(&format!("{:096x}{:096x}", 0, 2));
    let minus_t = unhex_array::<96>(&format!("{:096x}{}a9", 0, &BLS12_P[..94]));
    assert!(super::bls12_381::decode_g1(&t, true).is_none());
    assert_eq!(bls12_g1_add(&t, &t), Some(minus_t));
    assert_eq!(bls12_g1_add(&t, &minus_t), Some([0; 96]));
    assert_eq!(bls12_g1_add(&minus_t, &minus_t), Some(t));
    assert_eq!(bls12_g1_add(&t, &[0; 96]), Some(t));

    // G2: the point of the first small x with a y, and its double by the tangent rule.
    let small = |c0: u8, c1: u8| {
        let fp = |value: u8| Fp::from_bytes(&unhex_array(&format!("{value:096x}"))).unwrap();
        Fp2 {
            c0: fp(c0),
            c1: fp(c1),
        }
    };
    let encode = |x: Fp2, y: Fp2| -> [u8; 192] {
        [x.c0, x.c1, y.c0, y.c1]
            .map(|f| f.to_bytes())
            .concat()
            .try_into()
            .unwrap()
    };
    let (x, y) = (1..)
        .find_map(|i| {
            let x = small(i, 0);
            // y^2 = x^3 + 4 (1 + u)
            let y = Option::<Fp2>::from((x.square() * x + small(4, 4)).sqrt())?;
            Some((x, y))
        })
        .unwrap();
    let r = encode(x, y);
    assert!(super::bls12_381::decode_g2(&r, true).is_none());
    let slope = (x.square() + x.square() + x.square()) * (y + y).invert().unwrap();
    let double_x = slope.square() - x - x;
    let double_y = slope * (x - double_x) - y;
    assert_eq!(bls12_g2_add(&r, &r), Some(encode(double_x, double_y)));
    assert_eq!(bls12_g2_add(&r, &encode(x, -y)), Some([0; 192]));
    assert_eq!(bls12_g2_add(&r, &[0; 192]), Some(r));
}

/// Addition fails on coordinates that are no point of the curve, or not below the modulus.
#[test]
fn bls12_add_fails_on_what_is_not_a_point() {
    let zero = format!("{:096x}", 0);
    let (one, two) = (format!("{:096x}", 1), format!("{:096x}", 2));
    // (0, 2) is a point; (1, 0) is off the curve, and (p, 2) is (0, 2) with x not reduced.
    let point = unhex_array::<96>(&format!("{zero}{two}"));
    for bad in [format!("{one}{zero}"), format!("{BLS12_P}{two}")] {
        let bad = unhex_array::<96>(&bad);
        assert_eq!(bls12_g1_add(&point, &bad), None);
        assert_eq!(bls12_g1_add(&bad, &point), None);
    }
    // The same in G2, with (1, 0) and with x.c0 = p in the point at infinity's encoding.
    for bad in [
        format!("{one}{zero}{zero}{zero}"),
        format!("{BLS12_P}{zero}{zero}{zero}"),
    ] {
        let bad = unhex_array::<192>(&bad);
        assert_eq!(bls12_g2_add(&[0; 192], &bad), None);
        assert_eq!(bls12_g2_add(&bad, &[0; 192]), None);
    }
}

/// An off-curve point fails before the subgroup check, which would run on it otherwise.
#[test]
fn bls12_off_curve_point_with_y_zero_fails() {
    let mut point = [0u8; 96];
    point[47] = 1; // (1, 0)
    let pair = Bls12G1MsmPair {
        point,
        scalar: [1; 32],
    };
    let mut out = [0u8; 96];
    assert_eq!(unsafe { zkvm_bls12_g1_msm(&pair, 1, &mut out) }, ZKVM_EFAIL);
}

/// The constant standing in for the crate's map at 0 is a point of G2.
#[test]
fn map_fp2_to_g2_zero_is_in_g2() {
    let p = super::bls12_381::MAP_FP2_TO_G2_ZERO;
    assert!(super::bls12_381::decode_g2(&p, true).is_some());
    let mut out = [0xcc; 192];
    assert_eq!(
        unsafe { zkvm_bls12_map_fp2_to_g2(&[0; 96], &mut out) },
        ZKVM_EOK
    );
    assert_eq!(out, p);
}

#[test]
fn bn254() {
    let g = unhex_array::<64>(&format!("{:064x}{:064x}", 1, 2));
    let mut out = [0xcc; 64];
    // G + G == 2 * G, and G + (-G) is the point at infinity.
    assert_eq!(unsafe { zkvm_bn254_g1_add(&g, &g, &mut out) }, ZKVM_EOK);
    let mut two_g = [0xcc; 64];
    let two = unhex_array::<32>(&format!("{:064x}", 2));
    assert_eq!(unsafe { zkvm_bn254_g1_mul(&g, &two, &mut two_g) }, ZKVM_EOK);
    assert_eq!(out, two_g);
    let neg_g = unhex_array::<64>(&format!(
        "{:064x}30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45",
        1
    ));
    assert_eq!(unsafe { zkvm_bn254_g1_add(&g, &neg_g, &mut out) }, ZKVM_EOK);
    assert_eq!(out, [0; 64]);
    // The scalar reduces mod r: r * G is the point at infinity.
    let r = unhex_array::<32>("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001");
    assert_eq!(unsafe { zkvm_bn254_g1_mul(&g, &r, &mut out) }, ZKVM_EOK);
    assert_eq!(out, [0; 64]);
    // (1, 3) is not on the curve.
    let bad = unhex_array::<64>(&format!("{:064x}{:064x}", 1, 3));
    assert_eq!(unsafe { zkvm_bn254_g1_add(&g, &bad, &mut out) }, ZKVM_EFAIL);
}

/// The pairing takes a G2 point of the group, and fails on a point of the curve outside it.
#[test]
fn bn254_pairing() {
    use ::substrate_bn::{AffineG2, Fq, Fq2, GroupError};

    // What the crate itself says of an encoded G2 point.
    let decoded = |g2: &[u8; 128]| {
        let fq = |i: usize| Fq::from_slice(&g2[32 * i..32 * (i + 1)]).unwrap();
        AffineG2::new(Fq2::new(fq(1), fq(0)), Fq2::new(fq(3), fq(2)))
    };
    let check = |pairs: &[Bn254PairingPair]| {
        let mut verified = false;
        let status = unsafe { zkvm_bn254_pairing(pairs.as_ptr(), pairs.len(), &mut verified) };
        (status == ZKVM_EOK).then_some(verified)
    };
    let pair = |g1: [u8; 64], g2: [u8; 128]| Bn254PairingPair { g1, g2 };

    let g1 = unhex_array::<64>(&format!("{:064x}{:064x}", 1, 2));
    let neg_g1 = unhex_array::<64>(&format!(
        "{:064x}30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45",
        1
    ));
    // The generator of G2, as x.c1, x.c0, y.c1, y.c0.
    let g2 = unhex_array::<128>(concat!(
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
    ));

    // e(G, H) e(-G, H) = 1, and e(G, H)^2 is not 1. A pair with the point at infinity is 1.
    assert_eq!(check(&[pair(g1, g2), pair(neg_g1, g2)]), Some(true));
    assert_eq!(check(&[pair(g1, g2), pair(g1, g2)]), Some(false));
    assert_eq!(check(&[pair(g1, [0; 128])]), Some(true));
    assert_eq!(check(&[pair([0; 64], g2)]), Some(true));

    // Points of the twist's curve over Fq2 outside G2, in the same layout. The cofactor's prime
    // factors are 10069, 5864401, 1875725156269 and one of 178 bits.
    for outside in [
        // of order 10069
        concat!(
            "090b3fcb150fffc9310e63214578d76e7d8993bc24a361d9f7771355e3a8d955",
            "09613f08cc06c8f94e63635feebf3216da3d92f3248d6d3a96b88bbfef162220",
            "1f7f26d86793a096a973b2a1cd1d39e61581638af8472155d61536068c116676",
            "08ec5f069239e2d850312afc3fa1f9786b7561782ae0ee95b4a3859b00361909",
        ),
        // of order 5864401
        concat!(
            "12757923fab28571a5dd0424bf229c4a28c10a3d1416a9be668e082a85080ab4",
            "2d60d6dd825c4e6ec0aa7117b70e7a902974b294a634e567b3fdbc275cceb233",
            "109f50f59281552dd5d35a79a3904bdadf670f5ab360b004471e4bd7f7f11f71",
            "2a47b79d8ad4b9e8bd9e6347f06ac57859f74b3f432ef8b02e8cb18160637b3d",
        ),
        // of order 1875725156269
        concat!(
            "2cfa3497078a7fe566c9e7b4b5a066fb6feed79f6609ce0b156e96c551875162",
            "051000ab5706cf6f6d9822428f9d92ddbee5fd178afea26883a6b235a27ae368",
            "22c08817c20855201e3ea955a2ede5fe4ed734bffa3e7e6440b0522703f9aab8",
            "2d4dfb19850ec262d0d267ebf021ac8cf86531fd278516982bb92c21e8f64560",
        ),
        // of order 197620364512881247228717050342013327560683201906968909
        concat!(
            "260aa060566a73d148b015eef7b4f418303a741edfea64c9d39c62f383dc2f32",
            "088fec8bde8671ed4c18ad9da2b35cf8291af3d663196db6623cbe6a5b330545",
            "18376ae04a3c2d7a6ef5a4742d67ad77e333c585dedc5563aab9048667fb5531",
            "07886d966ccadf421f0a72f954ccf785a090514876faf1e6ed73604d038018a7",
        ),
        // the generator moved by the point of order 10069
        concat!(
            "1cd27776bf3d041a33eecce6dea86d0348377d41cc1833a3f3df735ae6c6bef4",
            "0d194d208cd14be279d7996fed4921466934aa9903cad93fc3cb5931ebe39d65",
            "2be231ed9d8afb72dcbb141ce3b025b8f2fa460575f4e044f1a51c44a3279037",
            "16ee8e3ab649c75165da3a0fb8bc1ca0b176581b09807d63b86a363e84ddc0de",
        ),
        // of large order
        concat!(
            "1e6b3de5cb2558055547214947432a32a18af5670ca4949e5f94b5d3c4325755",
            "2c2950bfc9fc76cba6f9ebc2fe6dd7d9c5d7cc7c4b7037249299f605a8e96ef4",
            "282364d6551604e3a58d356ea97463e7dc963aaa4baf8c43c59c0620de93a2cc",
            "02f5f1c8df12fb1846771dd782dc0f551f4a420ede773a636a09b5a4b82b0492",
        ),
    ] {
        let outside = unhex_array::<128>(outside);
        // The curve has the point and the group does not: that, not the encoding, is what fails.
        assert!(matches!(decoded(&outside), Err(GroupError::NotInSubgroup)));
        assert_eq!(check(&[pair(g1, outside)]), None);
        assert_eq!(check(&[pair(g1, g2), pair(neg_g1, outside)]), None);
        // The point at infinity in G1 makes the pair 1, and the G2 point is checked still.
        assert_eq!(check(&[pair([0; 64], outside)]), None);
    }

    // Off the curve: the generator with 1 added to y.c0.
    let mut off = g2;
    off[127] += 1;
    assert!(matches!(decoded(&off), Err(GroupError::NotOnCurve)));
    assert_eq!(check(&[pair(g1, off)]), None);
    assert!(decoded(&g2).is_ok());
}

/// The full vector set, when `$PICO_ACCEL_VECTORS` names a directory of `<function>.json`.
#[test]
fn vectors() {
    let Some(dir) = std::env::var_os("PICO_ACCEL_VECTORS").map(PathBuf::from) else {
        eprintln!("PICO_ACCEL_VECTORS not set; skipping the full vector set");
        return;
    };
    let mut failures = Vec::new();
    let mut counts = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let function = path.file_stem().unwrap().to_str().unwrap().to_owned();
        let cases: Vec<Value> = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for case in &cases {
            if let Err(e) = run_case(&function, case) {
                failures.push(format!(
                    "{function} [{}]: {e}",
                    case["label"].as_str().unwrap()
                ));
            }
        }
        counts.insert(function, cases.len());
    }
    eprintln!("{counts:?}");
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn run_case(function: &str, case: &Value) -> Result<(), String> {
    let b = |k: &str| unhex(case[k].as_str().unwrap_or_else(|| panic!("{k}")));
    let n = |k: &str| case[k].as_u64().unwrap();
    let expect = case["expect"].as_str().unwrap();
    let fixed = |k: &str| b(k);

    // (status, written output) or (status, verified).
    enum Got {
        Out(ZkvmStatus, Vec<u8>),
        Verdict(ZkvmStatus, bool),
    }
    macro_rules! out_fn {
        ($f:expr, $n:literal, $($a:expr),*) => {{
            let mut out = [0xccu8; $n];
            let s = unsafe { $f($($a,)* &mut out) };
            Got::Out(s, out.to_vec())
        }};
    }
    macro_rules! verdict_fn {
        ($f:expr, $($a:expr),*) => {{
            let mut v = false;
            let s = unsafe { $f($($a,)* &mut v) };
            Got::Verdict(s, v)
        }};
    }
    fn p<const N: usize>(v: &[u8]) -> [u8; N] {
        v.try_into().unwrap()
    }
    fn pairs<T>(v: &[u8]) -> (*const T, usize) {
        assert_eq!(v.len() % size_of::<T>(), 0);
        (v.as_ptr() as *const T, v.len() / size_of::<T>())
    }

    let got = match function {
        "zkvm_keccak256" | "zkvm_sha256" | "zkvm_ripemd160" => {
            let f = match function {
                "zkvm_keccak256" => zkvm_keccak256,
                "zkvm_sha256" => zkvm_sha256,
                _ => zkvm_ripemd160,
            };
            let d = b("data");
            out_fn!(f, 32, d.as_ptr(), d.len())
        }
        "zkvm_modexp" => {
            let (base, exp, m) = (b("base"), b("exp"), b("mod"));
            let mut out = vec![0xcc; m.len()];
            let s = unsafe {
                zkvm_modexp(
                    base.as_ptr(),
                    base.len(),
                    exp.as_ptr(),
                    exp.len(),
                    m.as_ptr(),
                    m.len(),
                    out.as_mut_ptr(),
                )
            };
            Got::Out(s, out)
        }
        "zkvm_blake2f" => {
            let mut hh: [u8; 64] = p(&b("h"));
            let s = unsafe {
                zkvm_blake2f(
                    n("rounds") as u32,
                    &mut hh,
                    &p(&b("m")),
                    &p(&b("t")),
                    n("f") as u8,
                )
            };
            Got::Out(s, hh.to_vec())
        }
        "zkvm_secp256k1_ecrecover" => {
            out_fn!(
                zkvm_secp256k1_ecrecover,
                64,
                &p(&b("msg")),
                &p(&b("sig")),
                n("recid") as u8
            )
        }
        "zkvm_secp256k1_verify" => {
            verdict_fn!(
                zkvm_secp256k1_verify,
                &p(&b("msg")),
                &p(&b("sig")),
                &p(&b("pubkey"))
            )
        }
        "zkvm_secp256r1_verify" => {
            verdict_fn!(
                zkvm_secp256r1_verify,
                &p(&b("msg")),
                &p(&b("sig")),
                &p(&b("pubkey"))
            )
        }
        "zkvm_bn254_g1_add" => out_fn!(zkvm_bn254_g1_add, 64, &p(&fixed("p1")), &p(&fixed("p2"))),
        "zkvm_bn254_g1_mul" => out_fn!(zkvm_bn254_g1_mul, 64, &p(&b("point")), &p(&b("scalar"))),
        "zkvm_bn254_pairing" => {
            let v = b("pairs");
            let (ptr, len) = pairs::<Bn254PairingPair>(&v);
            verdict_fn!(zkvm_bn254_pairing, ptr, len)
        }
        "zkvm_kzg_point_eval" => verdict_fn!(
            zkvm_kzg_point_eval,
            &p(&b("commitment")),
            &p(&b("z")),
            &p(&b("y")),
            &p(&b("proof"))
        ),
        "zkvm_bls12_g1_add" => out_fn!(zkvm_bls12_g1_add, 96, &p(&b("p1")), &p(&b("p2"))),
        "zkvm_bls12_g2_add" => out_fn!(zkvm_bls12_g2_add, 192, &p(&b("p1")), &p(&b("p2"))),
        "zkvm_bls12_g1_msm" => {
            let v = b("pairs");
            let (ptr, len) = pairs::<Bls12G1MsmPair>(&v);
            out_fn!(zkvm_bls12_g1_msm, 96, ptr, len)
        }
        "zkvm_bls12_g2_msm" => {
            let v = b("pairs");
            let (ptr, len) = pairs::<Bls12G2MsmPair>(&v);
            out_fn!(zkvm_bls12_g2_msm, 192, ptr, len)
        }
        "zkvm_bls12_pairing" => {
            let v = b("pairs");
            let (ptr, len) = pairs::<Bls12PairingPair>(&v);
            verdict_fn!(zkvm_bls12_pairing, ptr, len)
        }
        "zkvm_bls12_map_fp_to_g1" => out_fn!(zkvm_bls12_map_fp_to_g1, 96, &p(&b("fp"))),
        "zkvm_bls12_map_fp2_to_g2" => out_fn!(zkvm_bls12_map_fp2_to_g2, 192, &p(&b("fp"))),
        f => return Err(format!("no runner for {f}")),
    };
    match (expect, got) {
        ("OK", Got::Out(ZKVM_EOK, out)) if out == b("out") => Ok(()),
        ("OK", Got::Out(s, out)) => Err(format!("status {s}, out {}", hex::encode(out))),
        ("EFAIL", Got::Out(s, _)) | ("EFAIL", Got::Verdict(s, _)) if s != ZKVM_EOK => Ok(()),
        ("TRUE", Got::Verdict(ZKVM_EOK, true)) => Ok(()),
        ("REJECT", Got::Verdict(s, v)) if s != ZKVM_EOK || !v => Ok(()),
        (e, Got::Out(s, out)) => Err(format!(
            "expected {e}: status {s}, out {}",
            hex::encode(out)
        )),
        (e, Got::Verdict(s, v)) => Err(format!("expected {e}: status {s}, verified {v}")),
    }
}

/// A BLS12-381 field element equal to the modulus is refused, as one below it is accepted. The
/// library refuses the same values: the check only keeps its multiplication by R2 out of a run
/// that has to be proved (see `below`).
#[test]
fn a_field_element_at_the_modulus_is_refused() {
    assert!(below(&[0, 1], &[0, 2]) && !below(&[0, 2], &[0, 2]) && !below(&[1, 0], &[0, 2]));

    let p = bls12_381::P;
    let mut g1 = [0u8; 96];
    assert_eq!(unsafe { zkvm_bls12_map_fp_to_g1(&p, &mut g1) }, ZKVM_EFAIL);
    let mut below_p = p;
    below_p[47] -= 1;
    assert_eq!(
        unsafe { zkvm_bls12_map_fp_to_g1(&below_p, &mut g1) },
        ZKVM_EOK
    );

    // A compressed KZG commitment whose x is p, under the compression flag.
    let mut commitment = p;
    commitment[0] |= 0x80;
    let mut verified = true;
    assert_eq!(
        unsafe { zkvm_kzg_point_eval(&commitment, &[0; 32], &[0; 32], &commitment, &mut verified) },
        ZKVM_EFAIL
    );
}
