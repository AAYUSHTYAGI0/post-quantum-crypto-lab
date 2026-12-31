#!/usr/bin/env python3
"""
Lab 05: Real NIST Post-Quantum Algorithms (FIPS 203 & FIPS 204)

Goal:
  Run REAL, production-grade NIST Post-Quantum Cryptography side-by-side
  against classical algorithms (X25519, RSA-2048, ECDSA P-256) and compare:
    - Public key sizes
    - Ciphertext / signature sizes
    - Speed (microseconds/milliseconds)

Requires: cryptography>=50.0.2
"""

from __future__ import annotations

import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem, rsa, x25519


def _ms_since(start: float) -> float:
    return (time.perf_counter() - start) * 1000.0


def benchmark_key_exchange(rounds: int = 50) -> list[dict]:
    rows: list[dict] = []

    # 1. Classical X25519
    t0 = time.perf_counter()
    for _ in range(rounds):
        alice_sk = x25519.X25519PrivateKey.generate()
        alice_pk = alice_sk.public_key()
        bob_sk = x25519.X25519PrivateKey.generate()
        bob_pk = bob_sk.public_key()
        ss_bob = bob_sk.exchange(alice_pk)
        ss_alice = alice_sk.exchange(bob_pk)
        assert ss_bob == ss_alice
    rows.append({
        "name": "X25519 (Classical)",
        "pub_bytes": len(alice_pk.public_bytes_raw()),
        "wire_bytes": len(bob_pk.public_bytes_raw()),
        "ss_bytes": len(ss_bob),
        "avg_ms": _ms_since(t0) / rounds,
        "quantum_safe": "NO",
    })

    # 2. Post-Quantum ML-KEM-768 (FIPS 203)
    for label, cls in [
        ("ML-KEM-768 (FIPS 203)", mlkem.MLKEM768PrivateKey),
        ("ML-KEM-1024 (FIPS 203)", mlkem.MLKEM1024PrivateKey),
    ]:
        t0 = time.perf_counter()
        for _ in range(rounds):
            alice_sk = cls.generate()
            alice_pk = alice_sk.public_key()
            ss_bob, ct = alice_pk.encapsulate()
            ss_alice = alice_sk.decapsulate(ct)
            assert ss_bob == ss_alice
        rows.append({
            "name": label,
            "pub_bytes": len(alice_pk.public_bytes_raw()),
            "wire_bytes": len(ct),
            "ss_bytes": len(ss_bob),
            "avg_ms": _ms_since(t0) / rounds,
            "quantum_safe": "YES",
        })

    return rows


def benchmark_signatures(rounds: int = 20) -> list[dict]:
    message = b"Verify this software release is authentic and quantum-safe!"
    rows: list[dict] = []

    # 1. Classical ECDSA P-256
    t0 = time.perf_counter()
    for _ in range(rounds):
        sk = ec.generate_private_key(ec.SECP256R1())
        pk = sk.public_key()
        sig = sk.sign(message, ec.ECDSA(hashes.SHA256()))
        pk.verify(sig, message, ec.ECDSA(hashes.SHA256()))
    pk_der = pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    rows.append({
        "name": "ECDSA P-256 (Classical)",
        "pub_bytes": len(pk_der),
        "sig_bytes": len(sig),
        "avg_ms": _ms_since(t0) / rounds,
        "quantum_safe": "NO",
    })

    # 2. Classical RSA-2048 (PSS)
    rsa_rounds = max(3, rounds // 4)
    from cryptography.hazmat.primitives.asymmetric import padding

    t0 = time.perf_counter()
    for _ in range(rsa_rounds):
        sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pk = sk.public_key()
        sig = sk.sign(
            message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        pk.verify(
            sig,
            message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
    pk_der = pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    rows.append({
        "name": "RSA-2048 PSS (Classical)",
        "pub_bytes": len(pk_der),
        "sig_bytes": len(sig),
        "avg_ms": _ms_since(t0) / rsa_rounds,
        "quantum_safe": "NO",
    })

    # 3. Post-Quantum ML-DSA (FIPS 204)
    for label, cls in [
        ("ML-DSA-44 (FIPS 204)", mldsa.MLDSA44PrivateKey),
        ("ML-DSA-65 (FIPS 204)", mldsa.MLDSA65PrivateKey),
        ("ML-DSA-87 (FIPS 204)", mldsa.MLDSA87PrivateKey),
    ]:
        t0 = time.perf_counter()
        for _ in range(rounds):
            sk = cls.generate()
            pk = sk.public_key()
            sig = sk.sign(message)
            pk.verify(sig, message)
        rows.append({
            "name": label,
            "pub_bytes": len(pk.public_bytes_raw()),
            "sig_bytes": len(sig),
            "avg_ms": _ms_since(t0) / rounds,
            "quantum_safe": "YES",
        })

    return rows


def main() -> None:
    print("=" * 76)
    print("LAB 05: Real NIST Post-Quantum Algorithms (FIPS 203 & FIPS 204) Benchmark")
    print("=" * 76)

    print("\n[1] Key Establishment Comparison (KeyGen + Agree/Encap + Decap):")
    print(f"    {'Algorithm':<26} | {'PubKey':>7} | {'CT/Peer':>8} | {'Secret':>6} | {'Time/op':>8} | {'Quantum?'}")
    print("    " + "-" * 72)
    for r in benchmark_key_exchange():
        print(
            f"    {r['name']:<26} | {r['pub_bytes']:>5} B | {r['wire_bytes']:>6} B "
            f"| {r['ss_bytes']:>4} B | {r['avg_ms']:>6.2f} ms | {r['quantum_safe']}"
        )

    print("\n[2] Digital Signature Comparison (KeyGen + Sign + Verify):")
    print(f"    {'Algorithm':<26} | {'PubKey':>7} | {'SigSize':>8} | {'Time/op':>8} | {'Quantum?'}")
    print("    " + "-" * 65)
    for r in benchmark_signatures():
        print(
            f"    {r['name']:<26} | {r['pub_bytes']:>5} B | {r['sig_bytes']:>6} B "
            f"| {r['avg_ms']:>6.2f} ms | {r['quantum_safe']}"
        )

    print("\nKey Takeaway:")
    print("  - ML-KEM & ML-DSA are actually VERY FAST (often faster than RSA-2048!).")
    print("  - The real migration trade-off is SIZE: PQC keys/signatures are kilobytes")
    print("    instead of 32-64 bytes, so protocols and buffers must be sized for them.")
    print()


if __name__ == "__main__":
    main()
