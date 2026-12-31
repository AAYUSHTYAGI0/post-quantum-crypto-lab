#!/usr/bin/env python3
"""
Lab 08: Toy Code-Based Cryptography (Intuition Behind HQC & McEliece)

Goal:
  Explore a THIRD completely different quantum-resistant math family:
  ERROR-CORRECTING CODES! (Selected by NIST in March 2025 via HQC as the
  non-lattice backup KEM to ML-KEM.)

  How it works:
    1. Take a secret message m (4 bits here).
    2. Encode it using a structured error-correcting code (Hamming(7,4))
       into a 7-bit codeword c = m * G (mod 2).
    3. Intentionally flip a random bit (error vector e): y = c ⊕ e.
    4. Anyone who knows the secret decoder uses a SYNDROME check (H * y^T)
       to pinpoint the exact flipped bit and recover m!
    5. Without the hidden code structure, decoding a random linear code
       with errors is NP-hard (Syndrome Decoding Problem).
"""

from __future__ import annotations

import secrets

# Systematic Hamming(7,4) generator matrix G (4x7)
# Maps 4 data bits [d0, d1, d2, d3] -> [d0, d1, d2, d3, p0, p1, p2]
G = [
    [1, 0, 0, 0, 1, 1, 0],
    [0, 1, 0, 0, 1, 0, 1],
    [0, 0, 1, 0, 0, 1, 1],
    [0, 0, 0, 1, 1, 1, 1],
]

# Parity-check matrix H (3x7) such that H * G^T = 0 (mod 2)
H = [
    [1, 1, 0, 1, 1, 0, 0],
    [1, 0, 1, 1, 0, 1, 0],
    [0, 1, 1, 1, 0, 0, 1],
]


def _mat_vec_mod2(mat: list[list[int]], vec: list[int]) -> list[int]:
    return [sum(a * b for a, b in zip(row, vec)) % 2 for row in mat]


def _vec_mat_mod2(vec: list[int], mat: list[list[int]]) -> list[int]:
    cols = len(mat[0])
    return [sum(vec[r] * mat[r][c] for r in range(len(vec))) % 2 for c in range(cols)]


def hamming_encode(msg_bits: list[int]) -> list[int]:
    if len(msg_bits) != 4:
        raise ValueError("Hamming(7,4) expects exactly 4 bits")
    return _vec_mat_mod2(msg_bits, G)


def hamming_syndrome(received: list[int]) -> list[int]:
    """Compute H * y^T (mod 2). Zero vector means NO single-bit error!"""
    return _mat_vec_mod2(H, received)


def hamming_decode(received: list[int]) -> tuple[list[int], int | None, list[int]]:
    """
    Use the parity-check syndrome to find and flip back a single error bit.
    Returns (decoded_4_bits, flipped_index_or_None, syndrome).
    """
    syn = hamming_syndrome(received)
    corrected = received[:]
    flipped_idx: int | None = None

    if syn != [0, 0, 0]:
        # Which column of H matches the syndrome?
        for col in range(7):
            column_vec = [H[row][col] for row in range(3)]
            if column_vec == syn:
                corrected[col] ^= 1
                flipped_idx = col
                break

    return corrected[:4], flipped_idx, syn


def encrypt_toy_mceliece(
    msg_bits: list[int],
    flip_index: int | None = None,
) -> tuple[list[int], list[int], int]:
    """
    Conceptual McEliece-style encryption:
      1. Encode with generator matrix
      2. Add a random 1-bit error (weight = 1)
    In real McEliece/HQC, public keys hide the structure via scrambling
    (or quasi-cyclic masking in HQC) and inject dozens/hundreds of errors!
    """
    codeword = hamming_encode(msg_bits)
    idx = secrets.randbelow(7) if flip_index is None else flip_index
    error = [1 if i == idx else 0 for i in range(7)]
    ciphertext = [(c ^ e) for c, e in zip(codeword, error)]
    return codeword, ciphertext, idx


def main() -> None:
    print("=" * 68)
    print("LAB 08: Code-Based Cryptography (Intuition Behind HQC & McEliece)")
    print("=" * 68)

    # Verify the fundamental identity H * G^T = 0 (mod 2)
    zero_check = all(hamming_syndrome(row) == [0, 0, 0] for row in G)
    print(f"\n[1] Parity check identity H * G^T == 0 (mod 2): {zero_check}")

    msg = [1, 0, 1, 1]
    codeword, ciphertext, true_err_idx = encrypt_toy_mceliece(msg)
    decoded, found_idx, syn = hamming_decode(ciphertext)

    print(f"\n[2] Alice sends 4-bit secret:         {msg}")
    print(f"    Encoded 7-bit codeword (m * G):   {codeword}")
    print(f"    Flipped bit #{true_err_idx} (intentional noise): {ciphertext}")

    print(f"\n[3] Bob computes syndrome (H * y^T):  {syn}")
    print(f"    Matches column #{found_idx} of H -> flips bit #{found_idx} back!")
    print(f"    Recovered 4-bit secret:           {decoded} (match: {decoded == msg})")

    print("\n[4] Comparison of NIST's Key Establishment (KEM) Families:")
    print(f"    {'Family':<14} | {'Algorithm':<12} | {'Math Problem':<24} | {'Size Note'}")
    print("    " + "-" * 72)
    print(f"    {'Lattice':<14} | {'ML-KEM-768':<12} | {'Module-LWE':<24} | {'~1.2 KB pk / ~1.1 KB ct'}")
    print(f"    {'Code-based':<14} | {'HQC (backup)':<12} | {'Quasi-cyclic decoding':<24} | {'Larger (~6x vs ML-KEM)'}")
    print(f"    {'Code-based':<14} | {'McEliece*':<12} | {'Binary Goppa decoding':<24} | {'Huge pk (~260+ KB), tiny ct'}")
    print("    (*Being standardized by ISO; NIST picked HQC in Mar 2025 as backup KEM.)")

    print("\nKey Takeaway:")
    print("  - Even if a surprise breakthrough weakened ALL lattice crypto someday,")
    print("    code-based crypto (HQC) rests on completely independent math.")
    print()


if __name__ == "__main__":
    main()
