//! The secp256k1 base field, `p = 2^256 - 2^32 - 977`, for the emulators' add and double
//! precompiles: canonical elements in four 64-bit limbs, and a variable-time inverse.
//!
//! The inverse is the safegcd algorithm of Bernstein and Yang with 62 divsteps a batch, as
//! libsecp256k1's `modinv64_var` writes it (MIT; Peter Dettman, 2020), in its signed 62-bit limb
//! form. Callers check its result by one multiplication.

/// `2^256 - p`: a value at or above `2^256` reduces by adding this.
const K: u64 = 0x1_0000_03D1;

/// An element of the field, always below `p`; limbs little-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Fe([u64; 4]);

/// `a + b` over four limbs, and the carry out.
#[inline(always)]
fn add4(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut r = [0u64; 4];
    let mut carry = false;
    for i in 0..4 {
        let (s, c1) = a[i].overflowing_add(b[i]);
        let (s, c2) = s.overflowing_add(carry as u64);
        r[i] = s;
        carry = c1 | c2;
    }
    (r, carry)
}

/// `a + small` over four limbs, and the carry out.
#[inline(always)]
fn add_small(a: &[u64; 4], small: u64) -> ([u64; 4], bool) {
    add4(a, &[small, 0, 0, 0])
}

/// `r mod p` for an `r` below `2^256 + p`, given as its low four limbs and the bit `2^256`.
#[inline(always)]
fn reduce_once(r: [u64; 4], carry: bool) -> [u64; 4] {
    // r - p = r + K - 2^256: it is the result iff r >= p, i.e. iff r + K reaches 2^256.
    let (t, c) = add_small(&r, K);
    if carry | c {
        t
    } else {
        r
    }
}

impl Fe {
    pub(super) const ONE: Fe = Fe([1, 0, 0, 0]);

    /// The element a coordinate's eight little-endian words name, if they are below `p`.
    #[inline]
    pub(super) fn from_words(words: &[u32]) -> Option<Fe> {
        let mut limbs = [0u64; 4];
        for (limb, pair) in limbs.iter_mut().zip(words.as_chunks::<2>().0) {
            *limb = u64::from(pair[0]) | (u64::from(pair[1]) << 32);
        }
        // Below p iff adding K does not reach 2^256.
        (!add_small(&limbs, K).1).then_some(Fe(limbs))
    }

    /// The eight little-endian words of the element.
    #[inline]
    pub(super) fn write_words(&self, out: &mut [u32]) {
        for (limb, pair) in self.0.iter().zip(out.as_chunks_mut::<2>().0) {
            *pair = [*limb as u32, (*limb >> 32) as u32];
        }
    }

    #[inline]
    pub(super) fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }

    #[inline]
    pub(super) fn add(&self, rhs: &Fe) -> Fe {
        let (r, carry) = add4(&self.0, &rhs.0);
        Fe(reduce_once(r, carry))
    }

    #[inline]
    pub(super) fn sub(&self, rhs: &Fe) -> Fe {
        let mut r = [0u64; 4];
        let mut borrow = false;
        for i in 0..4 {
            let (d, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d, b2) = d.overflowing_sub(borrow as u64);
            r[i] = d;
            borrow = b1 | b2;
        }
        if borrow {
            // r holds a - b + 2^256; a - b + p is that minus K, and it is above K.
            let mut borrow = false;
            let k = [K, 0, 0, 0];
            for i in 0..4 {
                let (d, b1) = r[i].overflowing_sub(k[i]);
                let (d, b2) = d.overflowing_sub(borrow as u64);
                r[i] = d;
                borrow = b1 | b2;
            }
        }
        Fe(r)
    }

    pub(super) fn mul(&self, rhs: &Fe) -> Fe {
        let (a, b) = (&self.0, &rhs.0);
        // The 512-bit product, schoolbook.
        let mut w = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let t = u128::from(a[i]) * u128::from(b[j]) + u128::from(w[i + j]) + carry;
                w[i + j] = t as u64;
                carry = t >> 64;
            }
            w[i + 4] = carry as u64;
        }
        // 2^256 = K mod p: fold the high half in, lo + hi * K, below 2^256 * (K + 1).
        let mut r = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let t = u128::from(w[i]) + u128::from(w[i + 4]) * u128::from(K) + carry;
            r[i] = t as u64;
            carry = t >> 64;
        }
        // Fold the carry (below 2^34) the same way; at most one more 2^256 comes out.
        let (r, c) = add4(&r, &{
            let t = carry * u128::from(K);
            [t as u64, (t >> 64) as u64, 0, 0]
        });
        // If it did, what is left is below 2^68, so adding K cannot carry again.
        let r = if c { add_small(&r, K).0 } else { r };
        Fe(reduce_once(r, false))
    }

    #[inline]
    pub(super) fn square(&self) -> Fe {
        self.mul(self)
    }

    /// The inverse of a non-zero element, variable-time; zero for zero.
    pub(super) fn inv_var(&self) -> Fe {
        let mut x = Signed62::from_fe(self);
        modinv64_var(&mut x);
        x.to_fe()
    }
}

const M62: u64 = u64::MAX >> 2;

/// `sum(v[i] * 2^(62 * i))`.
#[derive(Clone, Copy)]
struct Signed62([i64; 5]);

/// `p` in signed 62-bit limbs: `-K + 256 * 2^248`.
const MODULUS: Signed62 = Signed62([-(K as i64), 0, 0, 0, 256]);
/// `p^-1 mod 2^62`.
const MODULUS_INV62: u64 = 0x27C7_F6E2_2DDA_CACF;

impl Signed62 {
    fn from_fe(a: &Fe) -> Self {
        let a = &a.0;
        Signed62([
            (a[0] & M62) as i64,
            ((a[0] >> 62 | a[1] << 2) & M62) as i64,
            ((a[1] >> 60 | a[2] << 4) & M62) as i64,
            ((a[2] >> 58 | a[3] << 6) & M62) as i64,
            (a[3] >> 56) as i64,
        ])
    }

    /// From limbs in `[0, 2^62)` holding a value below `p`.
    fn to_fe(self) -> Fe {
        let v = self.0.map(|limb| limb as u64);
        Fe([
            v[0] | v[1] << 62,
            v[1] >> 2 | v[2] << 60,
            v[2] >> 4 | v[3] << 58,
            v[3] >> 6 | v[4] << 56,
        ])
    }
}

/// The transition matrix of 62 divsteps, scaled by `2^62`.
struct Trans2x2 {
    u: i64,
    v: i64,
    q: i64,
    r: i64,
}

/// 62 divsteps on the bottom limbs of `f` and `g`, variable time; returns the new `eta`.
fn divsteps_62_var(mut eta: i64, f0: u64, g0: u64) -> (i64, Trans2x2) {
    let (mut u, mut v, mut q, mut r) = (1u64, 0u64, 0u64, 1u64);
    let (mut f, mut g) = (f0, g0);
    let mut i: i32 = 62;
    loop {
        // A sentinel bit counts zeros only up to i; each of them only halves g.
        let zeros = (g | (u64::MAX << i)).trailing_zeros() as i32;
        g >>= zeros;
        u <<= zeros;
        v <<= zeros;
        eta -= zeros as i64;
        i -= zeros;
        if i == 0 {
            break;
        }
        let w = if eta < 0 {
            eta = -eta;
            (f, g) = (g, f.wrapping_neg());
            (u, q) = (q, u.wrapping_neg());
            (v, r) = (r, v.wrapping_neg());
            // Cancel up to 6 bits of g, no more than i nor eta + 1.
            let limit = (eta as i32 + 1).min(i);
            let m = (u64::MAX >> (64 - limit)) & 63;
            f.wrapping_mul(g)
                .wrapping_mul(f.wrapping_mul(f).wrapping_sub(2))
                & m
        } else {
            // Cancel up to 4 bits of g.
            let limit = (eta as i32 + 1).min(i);
            let m = (u64::MAX >> (64 - limit)) & 15;
            let w0 = f.wrapping_add((f.wrapping_add(1) & 4) << 1);
            w0.wrapping_neg().wrapping_mul(g) & m
        };
        g = g.wrapping_add(f.wrapping_mul(w));
        q = q.wrapping_add(u.wrapping_mul(w));
        r = r.wrapping_add(v.wrapping_mul(w));
    }
    (
        eta,
        Trans2x2 {
            u: u as i64,
            v: v as i64,
            q: q as i64,
            r: r as i64,
        },
    )
}

/// `(t / 2^62) * [d, e] mod p`, both kept in `(-2p, p)`.
fn update_de_62(d: &mut Signed62, e: &mut Signed62, t: &Trans2x2) {
    let (u, v, q, r) = (t.u as i128, t.v as i128, t.q as i128, t.r as i128);
    let (dv, ev) = (d.0, e.0);
    // [md, me] start as zero; plus [u, q] if d is negative; plus [v, r] if e is negative.
    let sd = dv[4] >> 63;
    let se = ev[4] >> 63;
    let mut md = (t.u & sd).wrapping_add(t.v & se);
    let mut me = (t.q & sd).wrapping_add(t.r & se);
    let mut cd = u * dv[0] as i128 + v * ev[0] as i128;
    let mut ce = q * dv[0] as i128 + r * ev[0] as i128;
    // Correct md, me so that t * [d, e] + p * [md, me] has 62 zero bottom bits.
    md = md.wrapping_sub(
        (MODULUS_INV62
            .wrapping_mul(cd as u64)
            .wrapping_add(md as u64)
            & M62) as i64,
    );
    me = me.wrapping_sub(
        (MODULUS_INV62
            .wrapping_mul(ce as u64)
            .wrapping_add(me as u64)
            & M62) as i64,
    );
    cd += MODULUS.0[0] as i128 * md as i128;
    ce += MODULUS.0[0] as i128 * me as i128;
    debug_assert_eq!(cd as u64 & M62, 0);
    debug_assert_eq!(ce as u64 & M62, 0);
    cd >>= 62;
    ce >>= 62;
    // p's limbs 1 to 3 are zero.
    for i in 1..4 {
        cd += u * dv[i] as i128 + v * ev[i] as i128;
        ce += q * dv[i] as i128 + r * ev[i] as i128;
        d.0[i - 1] = (cd as u64 & M62) as i64;
        e.0[i - 1] = (ce as u64 & M62) as i64;
        cd >>= 62;
        ce >>= 62;
    }
    cd += u * dv[4] as i128 + v * ev[4] as i128 + MODULUS.0[4] as i128 * md as i128;
    ce += q * dv[4] as i128 + r * ev[4] as i128 + MODULUS.0[4] as i128 * me as i128;
    d.0[3] = (cd as u64 & M62) as i64;
    e.0[3] = (ce as u64 & M62) as i64;
    d.0[4] = (cd >> 62) as i64;
    e.0[4] = (ce >> 62) as i64;
}

/// `(t / 2^62) * [f, g]` over their first `len` limbs.
fn update_fg_62_var(len: usize, f: &mut Signed62, g: &mut Signed62, t: &Trans2x2) {
    let (u, v, q, r) = (t.u as i128, t.v as i128, t.q as i128, t.r as i128);
    let mut cf = u * f.0[0] as i128 + v * g.0[0] as i128;
    let mut cg = q * f.0[0] as i128 + r * g.0[0] as i128;
    debug_assert_eq!(cf as u64 & M62, 0);
    debug_assert_eq!(cg as u64 & M62, 0);
    cf >>= 62;
    cg >>= 62;
    for i in 1..len {
        let (fi, gi) = (f.0[i] as i128, g.0[i] as i128);
        cf += u * fi + v * gi;
        cg += q * fi + r * gi;
        f.0[i - 1] = (cf as u64 & M62) as i64;
        g.0[i - 1] = (cg as u64 & M62) as i64;
        cf >>= 62;
        cg >>= 62;
    }
    f.0[len - 1] = cf as i64;
    g.0[len - 1] = cg as i64;
}

/// Brings `r` from `(-2p, p)` to `[0, p)`, negating it first if `sign` is negative.
fn normalize_62(r: &mut Signed62, sign: i64) {
    let m = MODULUS.0;
    let mut v = r.0;
    let cond_add = v[4] >> 63;
    for i in 0..5 {
        v[i] += m[i] & cond_add;
    }
    let cond_negate = sign >> 63;
    for limb in v.iter_mut() {
        *limb = (*limb ^ cond_negate) - cond_negate;
    }
    let propagate = |v: &mut [i64; 5]| {
        for i in 0..4 {
            v[i + 1] += v[i] >> 62;
            v[i] &= M62 as i64;
        }
    };
    propagate(&mut v);
    let cond_add = v[4] >> 63;
    for i in 0..5 {
        v[i] += m[i] & cond_add;
    }
    propagate(&mut v);
    r.0 = v;
}

/// Replaces `x`, in `[0, p)`, with its inverse mod `p` (zero stays zero), variable time.
fn modinv64_var(x: &mut Signed62) {
    let mut d = Signed62([0; 5]);
    let mut e = Signed62([1, 0, 0, 0, 0]);
    let mut f = MODULUS;
    let mut g = *x;
    let mut len = 5;
    let mut eta: i64 = -1;
    loop {
        let (next_eta, t) = divsteps_62_var(eta, f.0[0] as u64, g.0[0] as u64);
        eta = next_eta;
        update_de_62(&mut d, &mut e, &t);
        update_fg_62_var(len, &mut f, &mut g, &t);
        if g.0[0] == 0 && g.0[1..len].iter().all(|&limb| limb == 0) {
            break;
        }
        // If the top limbs of f and g are both 0 or -1, drop one limb.
        let (fn_, gn) = (f.0[len - 1], g.0[len - 1]);
        let cond = ((len as i64 - 2) >> 63) | (fn_ ^ (fn_ >> 63)) | (gn ^ (gn >> 63));
        if cond == 0 {
            f.0[len - 2] |= ((fn_ as u64) << 62) as i64;
            g.0[len - 2] |= ((gn as u64) << 62) as i64;
            len -= 1;
        }
    }
    // f is now +-1 (or p, for x = 0, with d = 0); d is +-1/x.
    normalize_62(&mut d, f.0[len - 1]);
    *x = d;
}

#[cfg(test)]
mod tests {
    use super::*;
    use num::{BigUint, One, Zero};
    use rand::{rng, RngExt};

    fn big(a: &Fe) -> BigUint {
        let mut words = [0u32; 8];
        a.write_words(&mut words);
        BigUint::from_slice(&words)
    }

    fn fe(n: &BigUint) -> Fe {
        let mut words = n.to_u32_digits();
        words.resize(8, 0);
        Fe::from_words(&words).expect("below p")
    }

    fn p() -> BigUint {
        BigUint::from_slice(&[
            0xFFFF_FC2F,
            0xFFFF_FFFE,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
        ])
    }

    /// Random elements, and the ones next to the edges where the carries and the reductions turn.
    fn samples() -> Vec<BigUint> {
        let p = p();
        let mut out: Vec<BigUint> = [0u32, 1, 2, 3, 977]
            .into_iter()
            .map(BigUint::from)
            .collect();
        for k in 1u32..4 {
            out.push(&p - k);
        }
        for shift in [32usize, 63, 64, 128, 192, 255] {
            out.push(BigUint::one() << shift);
            out.push((BigUint::one() << shift) - 1u32);
        }
        out.push((BigUint::one() << 256usize) - &p); // K
        out.push(BigUint::from(u64::MAX) * BigUint::from(u64::MAX));
        let mut rng = rng();
        for _ in 0..200 {
            let words: Vec<u32> = (0..8).map(|_| rng.random()).collect();
            out.push(BigUint::from_slice(&words) % &p);
        }
        out
    }

    #[test]
    fn from_words_takes_exactly_the_values_below_p() {
        let p = p();
        for (n, ok) in [
            (&p - 1u32, true),
            (p.clone(), false),
            (&p + 1u32, false),
            ((BigUint::one() << 256usize) - 1u32, false),
        ] {
            let mut words = n.to_u32_digits();
            words.resize(8, 0);
            assert_eq!(Fe::from_words(&words).is_some(), ok, "{n:x}");
        }
    }

    #[test]
    fn arithmetic_matches_big_integers() {
        let p = p();
        let s = samples();
        for a in &s {
            for b in s.iter().step_by(7) {
                let (x, y) = (fe(a), fe(b));
                assert_eq!(big(&x.add(&y)), (a + b) % &p, "{a:x} + {b:x}");
                assert_eq!(big(&x.sub(&y)), (a + &p - b) % &p, "{a:x} - {b:x}");
                assert_eq!(big(&x.mul(&y)), (a * b) % &p, "{a:x} * {b:x}");
            }
            assert_eq!(big(&fe(a).square()), (a * a) % &p, "{a:x}^2");
        }
    }

    #[test]
    fn inverse_matches_fermat() {
        let p = p();
        let exp = &p - 2u32;
        for a in samples() {
            let inv = fe(&a).inv_var();
            assert_eq!(big(&inv), a.modpow(&exp, &p), "1 / {a:x}");
            if !a.is_zero() {
                assert_eq!(fe(&a).mul(&inv), Fe::ONE, "{a:x} / {a:x}");
            }
        }
        let zero = Fe::from_words(&[0; 8]).unwrap();
        assert_eq!(zero.inv_var(), zero);
    }
}
