#!/usr/bin/env python3
"""
Lab 06: Hybrid Post-Quantum Key Exchange (X25519 + ML-KEM-768 + AES-256-GCM)

Goal:
  Build the exact pattern used in modern quantum-safe TLS 1.3 and messaging:
    - Run BOTH classical X25519 AND post-quantum ML-KEM-768
    - Combine BOTH shared secrets using HKDF-SHA256
    - Encrypt the actual message with quantum-resilient AES-256-GCM

  Why? An attacker must break BOTH X25519 AND ML-KEM-768 to read your data!

Requires: cryptography>=50.0.2
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


@dataclass
class HybridPublicBundle:
    x25519_pub: bytes
    mlkem768_pub: bytes


@dataclass
class HybridEnvelope:
    bob_x25519_pub: bytes
    mlkem768_ciphertext: bytes
    nonce: bytes
    ciphertext: bytes


def _derive_hybrid_key(classical_ss: bytes, pqc_ss: bytes, context: bytes = b"hybrid-x25519-mlkem768-v1") -> bytes:
    """Combine classical and PQC shared secrets via HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit key for AES-256-GCM
        salt=None,
        info=context,
    )
    return hkdf.derive(classical_ss + pqc_ss)


def alice_generate_bundle() -> tuple[x25519.X25519PrivateKey, mlkem.MLKEM768PrivateKey, HybridPublicBundle]:
    x_sk = x25519.X25519PrivateKey.generate()
    m_sk = mlkem.MLKEM768PrivateKey.generate()
    bundle = HybridPublicBundle(
        x25519_pub=x_sk.public_key().public_bytes_raw(),
        mlkem768_pub=m_sk.public_key().public_bytes_raw(),
    )
    return x_sk, m_sk, bundle


def bob_encrypt(plaintext: bytes, alice_bundle: HybridPublicBundle, aad: bytes = b"pqc-lab") -> tuple[HybridEnvelope, bytes]:
    # 1. Classical X25519 ephemeral key agreement
    bob_x_sk = x25519.X25519PrivateKey.generate()
    alice_x_pk = x25519.X25519PublicKey.from_public_bytes(alice_bundle.x25519_pub)
    classical_ss = bob_x_sk.exchange(alice_x_pk)

    # 2. Post-Quantum ML-KEM-768 encapsulation
    alice_m_pk = mlkem.MLKEM768PublicKey.from_public_bytes(alice_bundle.mlkem768_pub)
    pqc_ss, kem_ct = alice_m_pk.encapsulate()

    # 3. Combine both secrets into one 256-bit AES key
    session_key = _derive_hybrid_key(classical_ss, pqc_ss)

    # 4. Encrypt payload with AES-256-GCM (quantum-resilient symmetric AEAD)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(session_key).encrypt(nonce, plaintext, aad)

    env = HybridEnvelope(
        bob_x25519_pub=bob_x_sk.public_key().public_bytes_raw(),
        mlkem768_ciphertext=kem_ct,
        nonce=nonce,
        ciphertext=ciphertext,
    )
    return env, session_key


def alice_decrypt(
    env: HybridEnvelope,
    alice_x_sk: x25519.X25519PrivateKey,
    alice_m_sk: mlkem.MLKEM768PrivateKey,
    aad: bytes = b"pqc-lab",
) -> tuple[bytes, bytes]:
    # 1. Recover classical X25519 secret
    bob_x_pk = x25519.X25519PublicKey.from_public_bytes(env.bob_x25519_pub)
    classical_ss = alice_x_sk.exchange(bob_x_pk)

    # 2. Recover post-quantum ML-KEM-768 secret
    pqc_ss = alice_m_sk.decapsulate(env.mlkem768_ciphertext)

    # 3. Derive identical 256-bit AES key
    session_key = _derive_hybrid_key(classical_ss, pqc_ss)

    # 4. Decrypt and verify integrity tag
    plaintext = AESGCM(session_key).decrypt(env.nonce, env.ciphertext, aad)
    return plaintext, session_key


def main() -> None:
    print("=" * 68)
    print("LAB 06: Hybrid Key Exchange (X25519 + ML-KEM-768 + AES-256-GCM)")
    print("=" * 68)

    alice_x_sk, alice_m_sk, bundle = alice_generate_bundle()
    print("\n[1] Alice publishes her Hybrid Public Key Bundle:")
    print(f"    X25519 public key:     {len(bundle.x25519_pub):>4} bytes  (classical)")
    print(f"    ML-KEM-768 public key: {len(bundle.mlkem768_pub):>4} bytes  (post-quantum)")
    print(f"    Total bundle size:     {len(bundle.x25519_pub) + len(bundle.mlkem768_pub):>4} bytes")

    message = b"Meet at dawn - protected against both classical AND quantum attackers!"
    env, bob_key = bob_encrypt(message, bundle)
    print("\n[2] Bob performs hybrid encryption:")
    print(f"    X25519 ephemeral pub:  {len(env.bob_x25519_pub):>4} bytes")
    print(f"    ML-KEM-768 ciphertext: {len(env.mlkem768_ciphertext):>4} bytes")
    print(f"    AES-256-GCM payload:   {len(env.ciphertext):>4} bytes (+ 12 B nonce)")
    print(f"    Bob's derived key:     {bob_key.hex()[:32]}...")

    recovered, alice_key = alice_decrypt(env, alice_x_sk, alice_m_sk)
    print("\n[3] Alice decapsulates & decrypts:")
    print(f"    Alice's derived key:   {alice_key.hex()[:32]}... (matches Bob: {alice_key == bob_key})")
    print(f"    Recovered plaintext:   '{recovered.decode()}'")

    print("\nKey Takeaway:")
    print("  - Even if a future quantum computer breaks X25519, ML-KEM-768 keeps")
    print("    the HKDF-derived AES-256 key completely secret.")
    print("  - Even if a surprise math flaw broke ML-KEM-768, X25519 still protects it.")
    print()


if __name__ == "__main__":
    main()
