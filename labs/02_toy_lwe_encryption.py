#!/usr/bin/env python3
"""
Lab 02: Toy Learning With Errors (LWE) Encryption (Pure Python)

Goal:
  See with your own eyes how lattice-based encryption works—the same core
  idea inside NIST's FIPS 203 (ML-KEM / CRYSTALS-Kyber):
    1. Public key hides a secret vector `s` behind tiny noise `e`:
         b = A*s + e (mod q)
    2. Encrypting a bit adds `0` (for 0) or `q // 2` (for 1).
    3. When Alice decrypts with `s`, the huge `A*s*r` term CANCELS OUT,
       leaving only tiny noise around 0 or q/2!

NOTE: Uses tiny parameters strictly for learning. Real ML-KEM uses
      Module-LWE over polynomial rings (dimension 512/768/1024, q=3329).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass


@dataclass
class LWEParams:
    m: int = 12   # number of equations (rows of A)
    n: int = 6    # secret dimension (columns of A)
    q: int = 97   # prime modulus ("clock size")
    noise_bound: int = 1  # tiny noise in [-noise_bound, +noise_bound]


def _mat_vec_mul(mat: list[list[int]], vec: list[int], q: int) -> list[int]:
    return [sum(a * b for a, b in zip(row, vec)) % q for row in mat]


def _mat_t_vec_mul(mat: list[list[int]], vec: list[int], q: int) -> list[int]:
    cols = len(mat[0])
    return [sum(mat[r][c] * vec[r] for r in range(len(mat))) % q for c in range(cols)]


def _dot(a: list[int], b: list[int], q: int) -> int:
    return sum(x * y for x, y in zip(a, b)) % q


def _rand_small(length: int, bound: int) -> list[int]:
    choices = list(range(-bound, bound + 1))
    return [secrets.choice(choices) for _ in range(length)]


def lwe_keygen(params: LWEParams) -> tuple[tuple[list[list[int]], list[int]], list[int]]:
    """Generate public key (A, b = A*s + e mod q) and private key s."""
    A = [[secrets.randbelow(params.q) for _ in range(params.n)] for _ in range(params.m)]
    s = _rand_small(params.n, params.noise_bound)
    e = _rand_small(params.m, params.noise_bound)

    As = _mat_vec_mul(A, s, params.q)
    b = [(As[i] + e[i]) % params.q for i in range(params.m)]
    return (A, b), s


def lwe_encrypt_bit(
    bit: int,
    public_key: tuple[list[list[int]], list[int]],
    params: LWEParams,
) -> tuple[list[int], int]:
    """Encrypt a single bit (0 or 1) using Bob's random selector vector r."""
    if bit not in (0, 1):
        raise ValueError("bit must be 0 or 1")
    A, b = public_key
    r = [secrets.randbelow(2) for _ in range(params.m)]  # tiny binary vector {0, 1}
    half_q = params.q // 2

    u = _mat_t_vec_mul(A, r, params.q)
    v = (_dot(b, r, params.q) + bit * half_q) % params.q
    return u, v


def lwe_decrypt_bit(
    ciphertext: tuple[list[int], int],
    secret_key: list[int],
    params: LWEParams,
) -> tuple[int, int]:
    """
    Decrypt a single bit. Returns (recovered_bit, raw_diff_mod_q).
    """
    u, v = ciphertext
    diff = (v - _dot(secret_key, u, params.q)) % params.q
    dist_to_zero = min(diff, params.q - diff)
    dist_to_half = abs(diff - params.q // 2)
    bit = 0 if dist_to_zero < dist_to_half else 1
    return bit, diff


def lwe_encrypt_message(
    message: str,
    public_key: tuple[list[list[int]], list[int]],
    params: LWEParams,
) -> list[tuple[list[int], int]]:
    bits = [int(b) for byte in message.encode("utf-8") for b in f"{byte:08b}"]
    return [lwe_encrypt_bit(bit, public_key, params) for bit in bits]


def lwe_decrypt_message(
    ciphertexts: list[tuple[list[int], int]],
    secret_key: list[int],
    params: LWEParams,
) -> str:
    bits = [lwe_decrypt_bit(ct, secret_key, params)[0] for ct in ciphertexts]
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte_val = int("".join(str(b) for b in bits[i : i + 8]), 2)
        out.append(byte_val)
    return out.decode("utf-8")


def main() -> None:
    print("=" * 64)
    print("LAB 02: Toy Learning With Errors (LWE) Encryption")
    print("=" * 64)

    params = LWEParams(m=12, n=6, q=97, noise_bound=1)
    pub, sk = lwe_keygen(params)
    A, b = pub

    print(f"\n[1] Parameters: m={params.m} equations, n={params.n} secret dims, q={params.q} (half={params.q // 2})")
    print(f"    Alice's secret vector s = {sk}")
    print(f"    Public vector b (first 6 entries) = {b[:6]} ...")
    print("    (Without knowing tiny error e, solving b = A*s + e mod q is hard!)")

    print("\n[2] Watch the big terms cancel out bit by bit:")
    print(f"    {'Bit':>3} | {'Target on clock':>15} | {'v - s·u (mod 97)':>16} | {'Noise':>6} | {'Decoded':>7}")
    print("    " + "-" * 58)
    for bit in [0, 1, 0, 0, 1, 1]:
        ct = lwe_encrypt_bit(bit, pub, params)
        decoded, diff = lwe_decrypt_bit(ct, sk, params)
        target = 0 if bit == 0 else params.q // 2
        # Signed distance to target around the mod-q circle
        raw_noise = (diff - target + params.q // 2) % params.q - params.q // 2
        print(f"    {bit:>3} | {target:>15} | {diff:>16} | {raw_noise:>+6} | {decoded:>7}")

    secret_text = "PQC!"
    encrypted = lwe_encrypt_message(secret_text, pub, params)
    recovered = lwe_decrypt_message(encrypted, sk, params)

    print(f"\n[3] Encrypting full message: '{secret_text}' ({len(encrypted)} LWE-encrypted bits)")
    print(f"    Decrypted message:       '{recovered}' (exact match: {recovered == secret_text})")

    print("\nKey Takeaway:")
    print("  - Tiny random error makes linear algebra unsolvable for attackers")
    print("    (both classical and quantum!).")
    print("  - Real ML-KEM (FIPS 203) uses this same trick with polynomial rings")
    print("    (Module-LWE) so keys shrink to ~1.2 KB and run in microseconds.")
    print()


if __name__ == "__main__":
    main()
