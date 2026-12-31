#!/usr/bin/env python3
"""
Lab 07: Polynomial Rings & NTT (How Real ML-KEM / Kyber Works Inside!)

Goal:
  Bridge the gap between Lab 02 (plain matrix LWE) and REAL FIPS 203 (ML-KEM).
  Plain LWE needs huge matrices (e.g., 768 x 768 = ~590,000 numbers!).
  Real ML-KEM uses POLYNOMIALS in the ring:
        R_q = Z_q[x] / (x^n + 1)
  where ONE polynomial of n numbers replaces an entire structured matrix,
  AND the Number Theoretic Transform (NTT) multiplies polynomials in
  O(n log n) instead of O(n^2)!

  Real ML-KEM parameters:  n = 256, q = 3329
  This lab uses:           n = 8,   q = 17  (same algebra, easy to read!)
  And also verifies the real ML-KEM prime q = 3329 property!
"""

from __future__ import annotations

import secrets


def poly_add(a: list[int], b: list[int], q: int) -> list[int]:
    return [(x + y) % q for x, y in zip(a, b)]


def poly_sub(a: list[int], b: list[int], q: int) -> list[int]:
    return [(x - y) % q for x, y in zip(a, b)]


def poly_mul_schoolbook(a: list[int], b: list[int], q: int) -> list[int]:
    """
    Multiply two polynomials mod (x^n + 1) and mod q.

    The magic rule:  x^n ≡ -1  (negacyclic wrap-around!)
    Notice how every degree >= n wraps back to (degree - n) with a MINUS sign.
    """
    n = len(a)
    res = [0] * n
    for i in range(n):
        for j in range(n):
            prod = a[i] * b[j]
            if i + j < n:
                res[i + j] = (res[i + j] + prod) % q
            else:
                res[i + j - n] = (res[i + j - n] - prod) % q
    return res


def ntt_negacyclic(poly: list[int], q: int, psi: int) -> list[int]:
    """
    Toy negacyclic NTT for Z_q[x]/(x^n + 1) where psi^(2n) ≡ 1 (mod q)
    and psi^n ≡ -1 (mod q).

    Idea: Evaluate the polynomial at the odd powers of psi:
        psi^1, psi^3, psi^5, ..., psi^(2n-1)
    In this transformed world, polynomial multiplication becomes simple
    element-by-element multiplication!
    """
    n = len(poly)
    out = []
    for k in range(n):
        root = pow(psi, 2 * k + 1, q)
        val = 0
        for j, coeff in enumerate(poly):
            val = (val + coeff * pow(root, j, q)) % q
        out.append(val)
    return out


def intt_negacyclic(evals: list[int], q: int, psi: int) -> list[int]:
    """Inverse negacyclic NTT (recovers polynomial coefficients from evaluations)."""
    n = len(evals)
    inv_n = pow(n, -1, q)
    inv_psi = pow(psi, -1, q)
    coeffs = []
    for j in range(n):
        val = 0
        for k, ev in enumerate(evals):
            root_inv = pow(inv_psi, (2 * k + 1) * j, q)
            val = (val + ev * root_inv) % q
        coeffs.append((val * inv_n) % q)
    return coeffs


def ring_lwe_roundtrip(n: int = 8, q: int = 17, psi: int = 3) -> tuple[list[int], list[int]]:
    """
    Tiny Ring-LWE encryption of an n-bit message in ONE single ciphertext pair (u, v)!
    Compare with Lab 02 where every SINGLE bit needed its own (u, v)!
    """
    # Alice's keygen: t = a*s + e (mod x^n + 1, mod q)
    a = [secrets.randbelow(q) for _ in range(n)]
    s = [secrets.choice([-1, 0, 1]) for _ in range(n)]
    e = [secrets.choice([0, 0, 1, -1]) for _ in range(n)]
    t = poly_add(poly_mul_schoolbook(a, s, q), e, q)

    # Message: n bits packed into a single polynomial!
    msg_bits = [secrets.randbelow(2) for _ in range(n)]
    half_q = q // 2
    msg_poly = [b * half_q for b in msg_bits]

    # Bob encrypts ALL n bits at once using tiny r
    r = [secrets.choice([0, 1]) for _ in range(n)]
    # In this tiny q=17 demo we keep error minimal so all 8 bits decode cleanly
    u = poly_mul_schoolbook(a, r, q)
    v = poly_add(poly_mul_schoolbook(t, r, q), msg_poly, q)

    # Alice decrypts: diff = v - s*u = e*r + msg_poly
    diff = poly_sub(v, poly_mul_schoolbook(s, u, q), q)
    decoded = [0 if min(d, q - d) < abs(d - half_q) else 1 for d in diff]
    return msg_bits, decoded


def main() -> None:
    print("=" * 68)
    print("LAB 07: Polynomial Rings & NTT (Inside Real ML-KEM / FIPS 203)")
    print("=" * 68)

    # Z_17[x] / (x^8 + 1): psi=3 is a primitive 16th root of unity mod 17
    n, q, psi = 8, 17, 3
    print(f"\n[1] Toy Ring: Z_{q}[x] / (x^{n} + 1), root psi={psi} "
          f"(check: psi^{n} mod {q} = {pow(psi, n, q)}, i.e. -1!)")

    a = [1, 2, 0, 3, 1, 0, 2, 1]
    b = [3, 1, 2, 0, 1, 2, 0, 1]

    # Method A: Slow schoolbook O(n^2)
    prod_school = poly_mul_schoolbook(a, b, q)

    # Method B: NTT world -> element-wise multiply -> inverse NTT
    a_ntt = ntt_negacyclic(a, q, psi)
    b_ntt = ntt_negacyclic(b, q, psi)
    prod_ntt_domain = [(x * y) % q for x, y in zip(a_ntt, b_ntt)]
    prod_via_ntt = intt_negacyclic(prod_ntt_domain, q, psi)

    print(f"\n[2] Polynomial a:         {a}")
    print(f"    Polynomial b:         {b}")
    print(f"    Schoolbook a * b:     {prod_school}")
    print(f"    NTT(a) ⊙ NTT(b) ->    {prod_via_ntt}")
    print(f"    Exact match?          {prod_school == prod_via_ntt}")

    print("\n[3] Why ML-KEM chose q = 3329 and n = 256:")
    print(f"    3329 - 1 = 3328 = 256 * 13  -> divisible by n=256!")
    print("    (Not 512, so ML-KEM splits into 128 degree-1 pairs during NTT—super fast!)")
    print("    Real ML-KEM packs 256 message bits into ONE polynomial instead of")
    print("    encrypting 1 bit at a time like Lab 02.")

    # Show Ring-LWE packing multiple bits
    perfect_trials = 0
    for _ in range(10):
        m, d = ring_lwe_roundtrip(n=8, q=17, psi=3)
        if m == d:
            perfect_trials += 1
    print(f"\n[4] Tiny Ring-LWE (q=17, n=8): packed 8 bits in one ciphertext!")
    print(f"    Noise-free-enough perfect 8-bit decodes: {perfect_trials}/10 "
          "(tiny q=17 occasionally overflows; real ML-KEM uses q=3329 so error < 2^-138!)")

    print("\nKey Takeaway:")
    print("  - Polynomial rings shrink keys by ~100x compared to plain LWE matrices.")
    print("  - NTT turns polynomial multiplication into element-wise multiplication,")
    print("    making ML-KEM-768 faster than classical X25519 in our Lab 05 benchmark!")
    print()


if __name__ == "__main__":
    main()
