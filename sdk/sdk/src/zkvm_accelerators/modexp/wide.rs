//! `base^exp mod m` for a modulus wider than 256 bits, which no precompile takes: plain products in
//! 64-bit limbs, each reduced by long division (Knuth's algorithm D). Odd and even moduli take the
//! same path.
//!
//! Every limb product is one `mul` and one `mulhu`, and the division's quotient digits come from a
//! reciprocal of the modulus's top limb, computed once, so no step divides 128 bits in software.
//! Long exponents run a sliding window over precomputed odd powers of the base.

use alloc::{vec, vec::Vec};

/// `base^exp mod m`, in `m.len()` little-endian limbs. `m`'s top limb is not zero, and it has at
/// least two limbs.
pub(super) fn modexp(base: &[u8], exp: &[u8], m: &[u64]) -> Vec<u64> {
    let mut ctx = Ctx::new(m);
    let n = m.len();
    let mut b = vec![0; n];
    ctx.reduce_long(&limbs_be(base), &mut b);

    // The exponent's bits, most significant first; `bit(k)` is the k-th from the bottom.
    let bit = |k: usize| exp[exp.len() - 1 - k / 8] >> (k % 8) & 1 == 1;
    let bits = match exp.iter().position(|&x| x != 0) {
        Some(first) => 8 * (exp.len() - first) - exp[first].leading_zeros() as usize,
        None => {
            // `m > 1`, so 1 is reduced.
            let mut one = vec![0; n];
            one[0] = 1;
            return one;
        }
    };

    // The odd powers b, b^3, .., b^(2^w - 1).
    let w = window(bits);
    let mut odd = vec![b];
    if w > 1 {
        let mut b2 = vec![0; n];
        ctx.sqr(&odd[0], &mut b2);
        for i in 1..1 << (w - 1) {
            let mut next = vec![0; n];
            ctx.mul(&odd[i - 1], &b2, &mut next);
            odd.push(next);
        }
    }

    // Left to right: a zero bit squares; a set bit starts a window of at most `w` bits that ends
    // on a set bit, which squares once a bit and multiplies once by its odd power.
    let mut acc: Option<Vec<u64>> = None;
    let mut tmp = vec![0; n];
    let mut i = bits;
    while i > 0 {
        let top = i - 1;
        if !bit(top) {
            // Never the first bit, so `acc` is set.
            let a = acc.as_mut().expect("the top bit is set");
            ctx.sqr(a, &mut tmp);
            core::mem::swap(a, &mut tmp);
            i -= 1;
            continue;
        }
        let mut low = (top + 1).saturating_sub(w);
        while !bit(low) {
            low += 1;
        }
        let value = (low..=top)
            .rev()
            .fold(0usize, |v, k| v << 1 | bit(k) as usize);
        let power = &odd[value >> 1];
        match acc.as_mut() {
            None => acc = Some(power.clone()),
            Some(a) => {
                for _ in low..=top {
                    ctx.sqr(a, &mut tmp);
                    core::mem::swap(a, &mut tmp);
                }
                ctx.mul(a, power, &mut tmp);
                core::mem::swap(a, &mut tmp);
            }
        }
        i = low;
    }
    acc.expect("the exponent is not zero")
}

/// The window width for an exponent of `bits` bits: a window of `w` bits multiplies about once in
/// `w + 1` bits, after `2^(w - 1)` products to precompute the powers.
fn window(bits: usize) -> usize {
    match bits {
        0..=23 => 1,
        24..=79 => 3,
        80..=239 => 4,
        240..=671 => 5,
        _ => 6,
    }
}

/// The modulus, normalized for division, and scratch space for one product.
struct Ctx {
    /// The modulus shifted left until its top bit is set.
    v: Vec<u64>,
    shift: u32,
    /// `floor((2^128 - 1) / v_top) - 2^64`.
    inv: u64,
    /// A product, `2n` limbs, and a limb for it to shift into.
    un: Vec<u64>,
}

impl Ctx {
    fn new(m: &[u64]) -> Self {
        let n = m.len();
        debug_assert!(n >= 2 && m[n - 1] != 0);
        let shift = m[n - 1].leading_zeros();
        // Shifted by the top limb's leading zeros, nothing leaves the top.
        let mut v = m.to_vec();
        shl(&mut v, shift);
        Self {
            inv: reciprocal(v[n - 1]),
            v,
            shift,
            un: vec![0; 2 * n + 1],
        }
    }

    /// `out = a * b mod m`; `a` and `b` are below `m`.
    fn mul(&mut self, a: &[u64], b: &[u64], out: &mut [u64]) {
        let n = self.v.len();
        mul(a, b, &mut self.un[..2 * n]);
        self.reduce_prod(out);
    }

    /// `out = a^2 mod m`; `a` is below `m`.
    fn sqr(&mut self, a: &[u64], out: &mut [u64]) {
        let n = self.v.len();
        sqr(a, &mut self.un[..2 * n]);
        self.reduce_prod(out);
    }

    /// `out = un mod m`, for the product in `un`'s low `2n` limbs.
    fn reduce_prod(&mut self, out: &mut [u64]) {
        let n = self.v.len();
        self.un[2 * n] = 0;
        shl(&mut self.un, self.shift);
        rem(&mut self.un, &self.v, self.inv);
        shr(&self.un[..n + 1], self.shift, out);
    }

    /// `out = u mod m`, for `u` of any length.
    fn reduce_long(&self, u: &[u64], out: &mut [u64]) {
        let n = self.v.len();
        let mut un = vec![0; u.len().max(n) + 1];
        un[..u.len()].copy_from_slice(u);
        shl(&mut un, self.shift);
        rem(&mut un, &self.v, self.inv);
        shr(&un[..n + 1], self.shift, out);
    }
}

/// `out = a * b`; `out` has `a.len() + b.len()` limbs.
fn mul(a: &[u64], b: &[u64], out: &mut [u64]) {
    out.fill(0);
    for (i, &ai) in a.iter().enumerate() {
        let mut carry = 0;
        for (o, &bj) in out[i..i + b.len()].iter_mut().zip(b) {
            (*o, carry) = mac(ai, bj, *o, carry);
        }
        out[i + b.len()] = carry;
    }
}

/// `out = a^2`; `out` has `2 * a.len()` limbs. Each cross product is taken once and doubled.
fn sqr(a: &[u64], out: &mut [u64]) {
    let n = a.len();
    out.fill(0);
    for i in 0..n {
        let ai = a[i];
        let mut carry = 0;
        for (o, &aj) in out[2 * i + 1..i + n].iter_mut().zip(&a[i + 1..]) {
            (*o, carry) = mac(ai, aj, *o, carry);
        }
        out[i + n] = carry;
    }
    // Doubled, then the squares added: the sum is below 2^(128n), so no carry leaves the top.
    let mut top = 0;
    for o in out.iter_mut() {
        (*o, top) = (*o << 1 | top, *o >> 63);
    }
    let mut carry = 0;
    for (i, &ai) in a.iter().enumerate() {
        let sq = ai as u128 * ai as u128;
        let (lo, c0) = adc(out[2 * i], sq as u64, carry);
        let (hi, c1) = adc(out[2 * i + 1], (sq >> 64) as u64, c0);
        (out[2 * i], out[2 * i + 1], carry) = (lo, hi, c1);
    }
}

/// Knuth's algorithm D, remainder only: `u` becomes `u mod v` in its low `v.len()` limbs, the rest
/// zero. `v` is normalized, its top bit set; `u`'s top limb is below `v`'s, which holds for any `u`
/// shifted as `v` was with a limb to spare.
fn rem(u: &mut [u64], v: &[u64], inv: u64) {
    let n = v.len();
    let (v1, v2) = (v[n - 1], v[n - 2]);
    for j in (0..u.len() - n).rev() {
        let (u2, u1, u0) = (u[j + n], u[j + n - 1], u[j + n - 2]);
        // The quotient digit from the top two limbs of each, too large by at most 2 in the first
        // estimate and by at most 1 after the test against the second limbs.
        let (mut q, mut r, mut r_fits) = if u2 >= v1 {
            // `u2 == v1`: the estimate is capped at 2^64 - 1, and `r = u1 + v1`.
            let (r, over) = u1.overflowing_add(v1);
            (u64::MAX, r, !over)
        } else {
            let (q, r) = div2by1(u2, u1, v1, inv);
            (q, r, true)
        };
        while r_fits && q as u128 * v2 as u128 > ((r as u128) << 64 | u0 as u128) {
            q -= 1;
            let over;
            (r, over) = r.overflowing_add(v1);
            r_fits = !over;
        }
        // u[j..=j+n] -= q * v. Each limb's borrow joins the product's carry: `q * v_i + carry` is
        // at most 2^128 - 2^64, and its high limb is 2^64 - 1 only with a zero low limb, which
        // borrows nothing.
        let mut carry = 0;
        for (ui, &vi) in u[j..j + n].iter_mut().zip(v) {
            let p = q as u128 * vi as u128 + carry as u128;
            let borrow;
            (*ui, borrow) = ui.overflowing_sub(p as u64);
            carry = (p >> 64) as u64 + borrow as u64;
        }
        let (top, under) = u2.overflowing_sub(carry);
        u[j + n] = top;
        if under {
            // One too many: add `v` back, and the carry out of the top cancels the borrow.
            let mut c = 0;
            for (ui, &vi) in u[j..j + n].iter_mut().zip(v) {
                (*ui, c) = adc(*ui, vi, c);
            }
            u[j + n] = u[j + n].wrapping_add(c);
        }
    }
}

/// `floor((2^128 - 1) / d) - 2^64` for `d` with its top bit set: the reciprocal [`div2by1`] takes.
fn reciprocal(d: u64) -> u64 {
    ((((!d) as u128) << 64 | u64::MAX as u128) / d as u128) as u64
}

/// `(u1 * 2^64 + u0) / d` and the remainder, for `u1 < d`, `d` with its top bit set and `inv` its
/// [`reciprocal`]: Möller and Granlund, "Improved division by invariant integers", algorithm 4.
#[inline(always)]
fn div2by1(u1: u64, u0: u64, d: u64, inv: u64) -> (u64, u64) {
    let q = (inv as u128 * u1 as u128).wrapping_add((u1 as u128) << 64 | u0 as u128);
    let mut q1 = ((q >> 64) as u64).wrapping_add(1);
    let mut r = u0.wrapping_sub(q1.wrapping_mul(d));
    if r > q as u64 {
        q1 = q1.wrapping_sub(1);
        r = r.wrapping_add(d);
    }
    if r >= d {
        q1 += 1;
        r -= d;
    }
    (q1, r)
}

/// `a * b + c + d`, low and high limbs; it cannot overflow 128 bits.
#[inline(always)]
fn mac(a: u64, b: u64, c: u64, d: u64) -> (u64, u64) {
    let t = a as u128 * b as u128 + c as u128 + d as u128;
    (t as u64, (t >> 64) as u64)
}

#[inline(always)]
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let (s, c1) = a.overflowing_add(b);
    let (s, c2) = s.overflowing_add(carry);
    (s, (c1 | c2) as u64)
}

/// `a <<= s` in place, `s < 64`: the top limb's high bits are dropped, so it must have room.
fn shl(a: &mut [u64], s: u32) {
    if s == 0 {
        return;
    }
    for i in (1..a.len()).rev() {
        a[i] = a[i] << s | a[i - 1] >> (64 - s);
    }
    a[0] <<= s;
}

/// `out = a >> s`, `s < 64`, for `a` one limb longer than `out`: its top limb's low bits shift into
/// `out`'s top.
fn shr(a: &[u64], s: u32, out: &mut [u64]) {
    for (i, o) in out.iter_mut().enumerate() {
        *o = if s == 0 {
            a[i]
        } else {
            a[i] >> s | a[i + 1] << (64 - s)
        };
    }
}

/// Big-endian bytes as little-endian limbs, at least one.
pub(super) fn limbs_be(bytes: &[u8]) -> Vec<u64> {
    let mut limbs: Vec<u64> = bytes
        .rchunks(8)
        .map(|c| c.iter().fold(0, |w, &b| w << 8 | b as u64))
        .collect();
    if limbs.is_empty() {
        limbs.push(0);
    }
    limbs
}
