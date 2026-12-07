#!/usr/bin/env python3
"""A residue witness in place of BN254's final exponentiation (pico#169).

Run: python3 bn254_final_exp_witness.py     (under a minute; exits non-zero when a check fails)

Setting. The pairing check computes f in Fq12, the product of the Miller loops, and asks whether
f^h = 1 for h = (q^12 - 1) / r: that is the final exponentiation. Following Novakovic and Eagen,
"On Proving Pairings" (ePrint 2024/640), the question can be answered from a witness:

    f^h = 1   <=>   there are c != 0 and i in {0, 1, 2} with  f * w^i = c^lambda

where lambda = 6x + 2 + q - q^2 + q^3, the multiple of r the Miller loop already uses, and w is a
fixed 27th root of unity.

Why the right side gives the left ("the check is sound"): lambda = m r, so
(c^lambda)^h = c^(m (q^12 - 1)) = 1; and w^h = 1 because 27 divides h. So f^h = 1.

Why the left side gives the right ("an honest host always has a witness"): the elements with
f^h = 1 are a cyclic group of order h = 27 l, 3 not dividing l. lambda = 3 r m' with r m' prime to
h, so x -> x^(r m') permutes that group and the question is whether f * w^i is a cube in it, which
holds for exactly one i when w has order 27.

The script checks these facts on the integers, and runs the witness computation and the check on
elements with f^h = 1 and on elements without.
"""

import math
import random
import sys

random.seed(169)

X = 4965661367192848881
Q = 36 * X**4 + 36 * X**3 + 24 * X**2 + 6 * X + 1
R = 36 * X**4 + 36 * X**3 + 18 * X**2 + 6 * X + 1
H = (Q**12 - 1) // R
LAMBDA = 6 * X + 2 + Q - Q**2 + Q**3

FAILED = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'ok' if ok else 'FAILED'}] {name}{(': ' + detail) if detail else ''}")
    if not ok:
        FAILED.append(name)


# ---- Fq2 = Fq[u]/(u^2 + 1); Fq12 = Fq2[w]/(w^6 - xi), xi = 9 + u: six Fq2 coefficients ----

XI = (9, 1)


def f2_mul(a, b):
    return ((a[0] * b[0] - a[1] * b[1]) % Q, (a[0] * b[1] + a[1] * b[0]) % Q)


def f2_add(a, b):
    return ((a[0] + b[0]) % Q, (a[1] + b[1]) % Q)


ZERO2, ONE2 = (0, 0), (1, 0)
ONE = (ONE2,) + (ZERO2,) * 5


def mul(a, b):
    acc = [ZERO2] * 11
    for i, ai in enumerate(a):
        if ai == ZERO2:
            continue
        for j, bj in enumerate(b):
            if bj != ZERO2:
                acc[i + j] = f2_add(acc[i + j], f2_mul(ai, bj))
    for k in range(10, 5, -1):
        acc[k - 6] = f2_add(acc[k - 6], f2_mul(acc[k], XI))
    return tuple(acc[:6])


def power(a, e):
    out = ONE
    for bit in bin(e)[2:]:
        out = mul(out, out)
        if bit == "1":
            out = mul(out, a)
    return out


def f2_pow(a, e):
    out = ONE2
    while e:
        if e & 1:
            out = f2_mul(out, a)
        a = f2_mul(a, a)
        e >>= 1
    return out


GAMMA = [f2_pow(XI, i * (Q - 1) // 6) for i in range(6)]


def frobenius(a):
    """a^q: conjugate each coefficient and multiply the i-th by xi^(i (q - 1) / 6)."""
    return tuple(f2_mul((c[0], -c[1] % Q), GAMMA[i]) for i, c in enumerate(a))


def random_element():
    return tuple((random.randrange(Q), random.randrange(Q)) for _ in range(6))


def main() -> None:
    print("1. The integers")
    check("r divides lambda", LAMBDA % R == 0)
    m = LAMBDA // R
    check("3 divides lambda / r exactly once", m % 3 == 0 and m % 9 != 0)
    m_prime = m // 3
    check("h = 27 l with 3 not dividing l", H % 27 == 0 and H % 81 != 0)
    ell = H // 27
    check("r and lambda / (3 r) are prime to h", math.gcd(R, H) == 1 and math.gcd(m_prime, H) == 1)
    check("gcd(lambda, q^12 - 1) = 3 r", math.gcd(LAMBDA, Q**12 - 1) == 3 * R)
    check("q^3 - 1 divides h, so everything in Fq3 is killed by h", H % (Q**3 - 1) == 0)
    check("27 divides q^3 - 1: the 27th roots of unity are in Fq3", (Q**3 - 1) % 27 == 0)
    print(f"     lambda has {LAMBDA.bit_length()} bits, h has {H.bit_length()} bits, 6x + 2 has {(6 * X + 2).bit_length()} bits")

    print("2. The field")
    a, b = random_element(), random_element()
    check("x^(q^12 - 1) = 1", power(a, Q**12 - 1) == ONE)
    check("the Frobenius map is x^q", frobenius(a) == power(a, Q) and frobenius(mul(a, b)) == mul(frobenius(a), frobenius(b)))

    print("3. A 27th root of unity")
    g = ((0, 0), (1, 0)) + (ZERO2,) * 4  # the element w of the tower
    w27 = power(g, (Q**12 - 1) // 27)
    while power(w27, 9) == ONE:
        g = random_element()
        w27 = power(g, (Q**12 - 1) // 27)
    check("w^27 = 1 and w^9 != 1", power(w27, 27) == ONE and power(w27, 9) != ONE)
    check("w^h = 1", power(w27, H) == ONE)
    check("w is in Fq3: w^(q^3) = w", frobenius(frobenius(frobenius(w27))) == w27)
    print("     as six Fq2 coefficients of 1, w, ..., w^5:")
    for c in w27:
        print(f"       ({c[0]}, {c[1]})")

    # ---- the witness ----
    # mu_h = mu_27 x mu_l. Projections: x -> x^e27 is the part in mu_27, x -> x^el the part in mu_l.
    e27 = ell * pow(ell, -1, 27) % H
    el = 27 * pow(27, -1, ell) % H
    # In mu_l, x -> x^lambda is a bijection.
    lambda_inv_l = pow(LAMBDA, -1, ell)
    roots27 = [power(w27, j) for j in range(27)]

    def witness(f):
        """(c, i) with f * w^i = c^lambda, for f with f^h = 1."""
        f27 = power(f, e27)
        j = roots27.index(f27)  # f27 = w^j
        # c27 = w^t needs lambda t = j + i (mod 27); lambda = 3 (mod 9) up to a unit, so i = -j mod 3.
        for i in range(3):
            ts = [t for t in range(27) if (LAMBDA * t - j - i) % 27 == 0]
            if ts:
                break
        c27 = roots27[ts[0]]
        cl = power(f, el * lambda_inv_l % H)
        return mul(c27, cl), i

    def accepts(f, c, i):
        """The guest's check: c != 0 and f * w^i * c^(q^2) = c^(6x + 2) * c^q * c^(q^3)."""
        if c == (ZERO2,) * 6:
            return False
        c_q = frobenius(c)
        c_q2 = frobenius(c_q)
        c_q3 = frobenius(c_q2)
        left = mul(mul(f, roots27[i]), c_q2)
        right = mul(mul(power(c, 6 * X + 2), c_q), c_q3)
        return left == right

    print("4. Elements with f^h = 1: a witness exists, and the check takes it")
    ok, seen = True, set()
    for _ in range(12):
        f = power(random_element(), R)  # the r-th powers are exactly the f with f^h = 1
        c, i = witness(f)
        seen.add(i)
        ok &= accepts(f, c, i)
        # A witness for one i is not one for another.
        ok &= not accepts(f, c, (i + 1) % 3)
    check("12 of them", ok, f"values of i seen: {sorted(seen)}")
    check("f = 1 has the witness c = 1, i = 0", accepts(ONE, ONE, 0))

    print("5. Elements with f^h != 1: the honest computation yields nothing the check takes")
    ok = True
    for _ in range(6):
        f = random_element()
        assert power(f, H) != ONE
        # Whatever c the same formulas give, and whatever i, the check refuses.
        cl = power(f, el * lambda_inv_l % H)
        ok &= not any(accepts(f, mul(c27, cl), i) for i in range(3) for c27 in (roots27[0], roots27[1]))
    check("6 of them refused", ok)
    check("c = 0 is refused whatever f is", not accepts((ZERO2,) * 6, (ZERO2,) * 6, 0))

    print("6. What the guest computes")
    naf, k = [], 6 * X + 2
    while k:
        d = (2 - k % 4) if k & 1 else 0
        naf.append(d)
        k = (k - d) // 2
    print(f"     c^(6x + 2): {len(naf) - 1} squarings and {sum(1 for d in naf if d) - 1} multiplications in Fq12 "
          f"with signed digits (which need 1 / c), or {(6 * X + 2).bit_length() - 1} and {bin(6 * X + 2).count('1') - 1} without;")
    print("     three Frobenius maps, four more multiplications, one comparison.")

    print()
    if FAILED:
        print("FAILED:", "; ".join(FAILED))
        sys.exit(1)
    print("all checks passed")


if __name__ == "__main__":
    main()
