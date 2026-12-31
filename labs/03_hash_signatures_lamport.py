#!/usr/bin/env python3
"""
Lab 03: Lamport One-Time Hash Signatures & The Key-Reuse Trap (Pure Python)

Goal:
  Understand hash-based signatures (the foundation of XMSS, LMS, and
  NIST's FIPS 205 SLH-DSA / SPHINCS+) using ONLY SHA-256!

  You will also witness why a Lamport key MUST ONLY BE USED ONCE:
  signing two messages leaks secrets that let an attacker forge a
  brand-new message they never saw signed.
"""

from __future__ import annotations

import hashlib
import secrets


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _message_bits(message: bytes, num_bits: int = 256) -> list[int]:
    digest = _sha256(message)
    bits = [int(b) for byte in digest for b in f"{byte:08b}"]
    return bits[:num_bits]


def lamport_keygen(num_bits: int = 256) -> tuple[list[tuple[bytes, bytes]], list[tuple[bytes, bytes]]]:
    """
    Create a Lamport key pair for signing a `num_bits`-bit message digest.
    Returns (private_key, public_key), each a list of (slot0, slot1) tuples.
    """
    sk = [(secrets.token_bytes(32), secrets.token_bytes(32)) for _ in range(num_bits)]
    pk = [(_sha256(s0), _sha256(s1)) for s0, s1 in sk]
    return sk, pk


def lamport_sign(message: bytes, sk: list[tuple[bytes, bytes]]) -> list[bytes]:
    """Reveal one secret per message bit."""
    bits = _message_bits(message, len(sk))
    return [sk[i][bit] for i, bit in enumerate(bits)]


def lamport_verify(message: bytes, signature: list[bytes], pk: list[tuple[bytes, bytes]]) -> bool:
    """Hash each revealed secret and compare with the public key slot."""
    if len(signature) != len(pk):
        return False
    bits = _message_bits(message, len(pk))
    return all(_sha256(signature[i]) == pk[i][bit] for i, bit in enumerate(bits))


def demonstrate_key_reuse_attack(num_bits: int = 16) -> tuple[bool, int, int]:
    """
    Educational demo using a shortened digest (16 bits) so we can quickly
    find a forged third message whose bits are covered by two signed messages.
    Returns (forgery_succeeded, leaked_full_pairs, attempts).
    """
    sk, pk = lamport_keygen(num_bits)
    m1 = b"Pay Bob $10"
    m2 = b"Pay Carol $5"

    sig1 = lamport_sign(m1, sk)
    sig2 = lamport_sign(m2, sk)
    b1 = _message_bits(m1, num_bits)
    b2 = _message_bits(m2, num_bits)

    # Attacker collects leaked secrets from both signatures
    stolen: list[dict[int, bytes]] = [{} for _ in range(num_bits)]
    for i in range(num_bits):
        stolen[i][b1[i]] = sig1[i]
        stolen[i][b2[i]] = sig2[i]

    leaked_full_pairs = sum(1 for slot in stolen if len(slot) == 2)

    # Search for a completely new evil message whose bits are all in `stolen`
    for attempt in range(1, 50_000):
        candidate = f"Pay Eve $1000000 #{attempt}".encode("utf-8")
        cb = _message_bits(candidate, num_bits)
        if all(cb[i] in stolen[i] for i in range(num_bits)):
            forged_sig = [stolen[i][cb[i]] for i in range(num_bits)]
            ok = lamport_verify(candidate, forged_sig, pk)
            return ok, leaked_full_pairs, attempt

    return False, leaked_full_pairs, 50_000


def main() -> None:
    print("=" * 64)
    print("LAB 03: Lamport One-Time Hash Signatures (Pure SHA-256)")
    print("=" * 64)

    sk, pk = lamport_keygen(num_bits=256)
    msg = b"Firmware v2.0 - Quantum Safe Release"
    sig = lamport_sign(msg, sk)

    print(f"\n[1] Generated full 256-bit Lamport key pair:")
    print(f"    Public key size: {sum(len(a) + len(b) for a, b in pk):,} bytes (16 KB)")
    print(f"    Signature size:  {sum(len(s) for s in sig):,} bytes (8 KB)")
    print(f"\n[2] Verifying legitimate message:  {lamport_verify(msg, sig, pk)}")
    print(f"    Verifying tampered message:    {lamport_verify(msg + b'!', sig, pk)}")

    print("\n[3] Why you MUST NEVER reuse a one-time signature key:")
    ok, leaked, attempts = demonstrate_key_reuse_attack(num_bits=16)
    print(f"    Alice signed 2 messages with the same key (16-bit demo).")
    print(f"    Attacker captured BOTH secrets for {leaked}/16 bit positions!")
    print(f"    Found forgeable 'Pay Eve $1,000,000' message in {attempts:,} tries.")
    print(f"    Does the forged signature pass verification? -> {ok}")

    print("\nKey Takeaway:")
    print("  - Hash-based signatures rely ONLY on one-way hash functions (no lattices!).")
    print("  - Reusing a one-time key leaks pieces of the private key.")
    print("  - Next: Lab 04 fixes this with a Merkle Tree so one public key")
    print("    can safely sign many messages!")
    print()


if __name__ == "__main__":
    main()
