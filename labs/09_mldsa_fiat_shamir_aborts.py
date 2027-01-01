#!/usr/bin/env python3
"""
Lab 09: ML-DSA (FIPS 204) & Fiat-Shamir with Aborts (Pure Python)

Goal:
  Understand how lattice-based digital signatures (ML-DSA / Dilithium) work
  AND see *why* "aborting" (rejection sampling) is essential:
    - Without aborts, z = y + c*s shifts slightly in the direction of the
      secret key s, letting an attacker recover s by averaging signatures!
    - With aborts, only z inside the safe inner box [-(gamma1 - beta), +(gamma1 - beta)]
      is released, making the distribution of z statistically INDEPENDENT of s!

NOTE: Tiny toy parameters strictly for education. Use real ML-DSA (FIPS 204)
      from Lab 05 for any real-world signing.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class ToyMLDSAParams:
    k: int = 2          # rows of matrix A
    l: int = 2          # cols of matrix A (dimension of secret s)
    q: int = 257        # prime modulus
    eta: int = 2        # tiny secret entries in [-eta, +eta]
    gamma1: int = 40    # masking vector y in [-gamma1, +gamma1]
    beta: int = 4       # max possible |c_i * s_j| bound (challenge weight * eta)
    high_step: int = 16 # bucket width for toy HighBits()
    challenge_weight: int = 2  # number of nonzero (+/-1) entries in challenge


def _center_mod(x: int, q: int) -> int:
    """Map x mod q into centered range (-q/2, q/2]."""
    r = x % q
    return r - q if r > q // 2 else r


def _mat_vec_mul(mat: list[list[int]], vec: list[int], q: int) -> list[int]:
    return [sum(a * b for a, b in zip(row, vec)) % q for row in mat]


def _high_bits(vec: list[int], q: int, step: int) -> list[int]:
    """Toy version of ML-DSA's HighBits(): round away tiny low-bit noise."""
    return [round(_center_mod(x, q) / step) for x in vec]


def _low_bits(vec: list[int], q: int, step: int) -> list[int]:
    """Distance from the nearest HighBits() bucket center."""
    return [_center_mod(x, q) - round(_center_mod(x, q) / step) * step for x in vec]


def _challenge(high_w: list[int], message: bytes) -> tuple[bytes, int]:
    """
    Derive challenge hash c_tilde = SHA-256(HighBits(w) || message) and expand
    it into a tiny scalar challenge c in {-2, -1, 1, 2}.

    In real FIPS 204 (ML-DSA), the signature stores the 32-byte hash c_tilde
    and expands it via SampleInBall() into a sparse +/-1 polynomial!
    """
    c_tilde = hashlib.sha256(repr(high_w).encode() + b"|" + message).digest()
    c_val = [-2, -1, 1, 2][c_tilde[0] % 4]
    return c_tilde, c_val


def keygen(params: ToyMLDSAParams) -> tuple[tuple[list[list[int]], list[int]], tuple[list[int], list[int]]]:
    """Generate public key (A, t = A*s + e mod q) and private key (s, e)."""
    A = [[secrets.randbelow(params.q) for _ in range(params.l)] for _ in range(params.k)]
    s = [secrets.choice(range(-params.eta, params.eta + 1)) for _ in range(params.l)]
    e = [secrets.choice([-1, 0, 1]) for _ in range(params.k)]

    As = _mat_vec_mul(A, s, params.q)
    t = [(As[i] + e[i]) % params.q for i in range(params.k)]
    return (A, t), (s, e)


def sign(
    message: bytes,
    pub: tuple[list[list[int]], list[int]],
    priv: tuple[list[int], list[int]],
    params: ToyMLDSAParams,
    max_attempts: int = 500,
) -> tuple[list[int], bytes, int]:
    """
    Fiat-Shamir with Aborts signing loop.
    Returns (z, c_tilde, attempts_needed).
    """
    A, _ = pub
    s, e = priv
    bound = params.gamma1 - params.beta
    low_bound = (params.high_step // 2) - params.beta

    for attempt in range(1, max_attempts + 1):
        # 1. Sample uniform masking vector y in [-gamma1, +gamma1]
        y = [secrets.choice(range(-params.gamma1, params.gamma1 + 1)) for _ in range(params.l)]

        # 2. Commitment w = A*y (mod q), challenge hash c_tilde = H(HighBits(w), message)
        w = _mat_vec_mul(A, y, params.q)
        hw = _high_bits(w, params.q, params.high_step)
        c_tilde, c = _challenge(hw, message)

        # 3. Candidate response z = y + c*s
        z = [y[i] + c * s[i] for i in range(params.l)]

        # 4. ABORT #1 (z-norm check): prevents leaking secret s!
        if max(abs(zi) for zi in z) > bound:
            continue

        # 5. ABORT #2 (low-bits check): ensures w - c*e doesn't carry into HighBits
        #    AND prevents leaking error e!
        w_minus_ce = [(w[i] - c * e[i]) % params.q for i in range(params.k)]
        r0 = _low_bits(w_minus_ce, params.q, params.high_step)
        if max(abs(ri) for ri in r0) >= low_bound:
            continue

        # Ensure HighBits(w - c*e) == HighBits(w) (toy equivalent of ML-DSA hint check)
        if _high_bits(w_minus_ce, params.q, params.high_step) != hw:
            continue

        return z, c_tilde, attempt

    raise RuntimeError("Exceeded max_attempts without finding an accepted signature")


def verify(
    message: bytes,
    signature: tuple[list[int], bytes],
    pub: tuple[list[list[int]], list[int]],
    params: ToyMLDSAParams,
) -> bool:
    """Verify (z, c_tilde) against public key (A, t) and message."""
    z, c_tilde = signature
    A, t = pub
    bound = params.gamma1 - params.beta

    # 1. Shortness check (rejects forged huge z vectors)
    if max(abs(zi) for zi in z) > bound:
        return False

    # 2. Expand c_tilde -> c, compute A*z - c*t = A*y - c*e ≈ w
    c = [-2, -1, 1, 2][c_tilde[0] % 4]
    Az = _mat_vec_mul(A, z, params.q)
    w_approx = [(Az[i] - c * t[i]) % params.q for i in range(params.k)]
    hw_approx = _high_bits(w_approx, params.q, params.high_step)
    expected_c_tilde, _ = _challenge(hw_approx, message)
    return expected_c_tilde == c_tilde


def demonstrate_leakage_vs_abort(samples: int = 3000) -> dict[str, float]:
    """
    Compare mean(z) when c = +1 and secret coordinate s = +4:
      - WITHOUT abort: y in [-20, +20] -> z = y + 4 has mean ≈ +4.0 (LEAKS s!)
      - WITH abort:    reject |z| > 16 -> z is flat in [-16, +16] -> mean ≈ 0.0 (SAFE!)
    """
    import random
    rng = random.Random(42)
    secret_s = 4
    gamma1 = 20
    safe_bound = gamma1 - abs(secret_s)  # 16

    no_abort: list[int] = []
    with_abort: list[int] = []

    for _ in range(samples):
        y = rng.randint(-gamma1, gamma1)
        z = y + secret_s
        no_abort.append(z)
        if abs(z) <= safe_bound:
            with_abort.append(z)

    return {
        "secret_s": float(secret_s),
        "no_abort_mean": sum(no_abort) / len(no_abort),
        "no_abort_min": float(min(no_abort)),
        "no_abort_max": float(max(no_abort)),
        "with_abort_mean": sum(with_abort) / len(with_abort),
        "with_abort_min": float(min(with_abort)),
        "with_abort_max": float(max(with_abort)),
        "accept_rate": len(with_abort) / samples,
    }


def main() -> None:
    print("=" * 68)
    print("LAB 09: ML-DSA (FIPS 204) & Fiat-Shamir with Aborts")
    print("=" * 68)

    params = ToyMLDSAParams()
    pub, priv = keygen(params)
    s, e = priv
    print(f"\n[1] Generated Toy ML-DSA key pair (q={params.q}, gamma1={params.gamma1}, beta={params.beta}):")
    print(f"    Secret vector s = {s}")
    print(f"    Secret error  e = {e}")

    msg = b"Approve quantum-safe firmware v3.0"
    z, c, attempts = sign(msg, pub, priv, params)
    valid = verify(msg, (z, c), pub, params)
    tampered = verify(msg + b"!", (z, c), pub, params)

    print(f"\n[2] Signed '{msg.decode()}'")
    print(f"    Accepted on attempt #{attempts} (earlier tries aborted to hide s and e!)")
    print(f"    Signature: z = {z}, c_tilde = {c.hex()[:16]}...")
    print(f"    Verify legitimate message: {valid}")
    print(f"    Verify tampered message:   {tampered}")

    print("\n[3] Why ABORTING matters (statistical leakage experiment, s = +4, 3000 samples):")
    stats = demonstrate_leakage_vs_abort(samples=3000)
    print(
        f"    WITHOUT abort: range [{stats['no_abort_min']:+.0f}, {stats['no_abort_max']:+.0f}] "
        f"| mean = {stats['no_abort_mean']:+.2f}  <-- LEAKS secret s = +4!"
    )
    print(
        f"    WITH abort:    range [{stats['with_abort_min']:+.0f}, {stats['with_abort_max']:+.0f}] "
        f"| mean = {stats['with_abort_mean']:+.2f}  <-- FLAT & SAFE! "
        f"(accepted {stats['accept_rate']*100:.1f}%)"
    )

    print("\nKey Takeaway:")
    print("  - Rejection sampling throws away boundary signatures so the accepted")
    print("    distribution looks identical regardless of your private key s.")
    print("  - Real ML-DSA (FIPS 204) does this over degree-256 polynomial rings,")
    print("    typically finishing in ~4-7 retries (~1 ms on a modern CPU).")
    print()


if __name__ == "__main__":
    main()
