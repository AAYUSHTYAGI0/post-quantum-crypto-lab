#!/usr/bin/env python3
"""
Lab 01: Toy RSA & How Quantum Period-Finding Breaks It (Pure Python)

Goal:
  Understand why RSA works today AND see the exact mathematical step
  (period finding) that Shor's algorithm accelerates exponentially on a
  quantum computer.

NOTE: Tiny numbers are used strictly for learning. Never use toy RSA
      for real security.
"""

from __future__ import annotations

import math


def rsa_keygen(p: int, q: int, e: int = 17) -> tuple[tuple[int, int], tuple[int, int]]:
    """Generate a toy RSA key pair from two primes p and q."""
    n = p * q
    phi = (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1:
        raise ValueError(f"e={e} must be coprime to phi(n)={phi}")
    d = pow(e, -1, phi)
    return (e, n), (d, n)


def rsa_encrypt(message_int: int, public_key: tuple[int, int]) -> int:
    e, n = public_key
    return pow(message_int, e, n)


def rsa_decrypt(ciphertext: int, private_key: tuple[int, int]) -> int:
    d, n = private_key
    return pow(ciphertext, d, n)


def find_period_classical(a: int, n: int) -> int:
    """
    Find the smallest r > 0 such that a^r mod n == 1.

    On a REAL quantum computer, Shor's algorithm performs this exact step
    using the Quantum Fourier Transform (QFT) in polynomial time instead
    of checking r = 1, 2, 3, ... one by one.
    """
    r = 1
    value = a % n
    while value != 1:
        value = (value * a) % n
        r += 1
        if r > n:
            raise RuntimeError("Period not found")
    return r


def shor_factor_simulation(n: int, a: int = 2) -> tuple[int, int, int, int]:
    """
    Simulate Shor's factoring reduction for composite n.

    Returns (p, q, base_a, period_r).
    """
    if math.gcd(a, n) != 1:
        g = math.gcd(a, n)
        return g, n // g, a, 0

    for candidate in range(a, n):
        g = math.gcd(candidate, n)
        if 1 < g < n:
            return g, n // g, candidate, 0

        r = find_period_classical(candidate, n)
        if r % 2 != 0:
            continue

        half = pow(candidate, r // 2, n)
        if half == n - 1:
            continue

        f1 = math.gcd(half - 1, n)
        f2 = math.gcd(half + 1, n)
        if 1 < f1 < n and 1 < f2 < n:
            return f1, f2, candidate, r

    raise RuntimeError(f"Could not factor n={n}")


def main() -> None:
    print("=" * 64)
    print("LAB 01: Toy RSA & Why Shor's Algorithm Breaks It")
    print("=" * 64)

    # 1. Alice builds a tiny RSA lock (p=61, q=53 -> n=3233)
    p_true, q_true = 61, 53
    pub, priv = rsa_keygen(p_true, q_true, e=17)
    e, n = pub
    d, _ = priv

    secret = 42
    ciphertext = rsa_encrypt(secret, pub)
    decrypted = rsa_decrypt(ciphertext, priv)

    print(f"\n[1] Alice's RSA Keys (secret primes p={p_true}, q={q_true}):")
    print(f"    Public key  (e, n) = {pub}")
    print(f"    Private key (d, n) = {priv}")
    print(f"\n[2] Bob sends secret integer: {secret}")
    print(f"    Encrypted ciphertext:     {ciphertext}")
    print(f"    Alice decrypts back:      {decrypted}")

    # 2. Attacker only knows public key (e=17, n=3233) and ciphertext
    print("\n[3] Quantum Attack Simulation (Shor's period-finding reduction):")
    print(f"    Attacker only sees public n = {n}")
    f1, f2, base_a, r = shor_factor_simulation(n, a=2)
    print(f"    Chose base a = {base_a}, found hidden period r = {r} where {base_a}^{r} mod {n} == 1")
    print(f"    Computed gcd({base_a}^({r}//2) ± 1, {n}) -> factors ({f1}, {f2})!")

    # 3. Rebuild Alice's private key from recovered factors
    phi_recovered = (f1 - 1) * (f2 - 1)
    d_recovered = pow(e, -1, phi_recovered)
    cracked = rsa_decrypt(ciphertext, (d_recovered, n))

    print(f"\n[4] Recovered private exponent d = {d_recovered} (matches Alice's {d}: {d_recovered == d})")
    print(f"    Cracked Bob's secret message:  {cracked}")

    print("\nKey Takeaway:")
    print("  - RSA security relies on hiding the period of a^x mod n.")
    print("  - Shor's algorithm uses quantum interference (QFT) to find that")
    print("    period exponentially faster than classical factoring.")
    print("  - Symmetric crypto (AES-256) has NO such period, so Grover's")
    print("    algorithm only cuts its strength in half (2^256 -> 2^128, still safe).")
    print()


if __name__ == "__main__":
    main()
