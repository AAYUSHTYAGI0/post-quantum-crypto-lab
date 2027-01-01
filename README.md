# Post-Quantum Cryptography (PQC) Learning Lab

![CI](https://github.com/AAYUSHTYAGI0/post-quantum-crypto-lab/actions/workflows/ci.yml/badge.svg)

A beginner-friendly, **deep yet intuitive** hands-on lab to learn Post-Quantum Cryptography from first principles all the way to running **real NIST-standardized algorithms** (`ML-KEM` / FIPS 203 and `ML-DSA` / FIPS 204).

> **Zero prior cryptography background required.** Each concept is explained with plain-English analogies first, then backed by readable, runnable Python code.

---

## Why This Repo Exists

Today's internet security—HTTPS, SSH, VPNs, digital certificates, software updates, and blockchains—depends on math problems (factoring big numbers and discrete logarithms) that a sufficiently powerful quantum computer running **Shor's algorithm** could solve dramatically faster than any classical computer.

Even though cryptanalytically relevant quantum computers do not exist today, two things make PQC urgent right now:
1. **Harvest Now, Decrypt Later (HNDL):** Attackers can record encrypted traffic today and decrypt it years later when quantum hardware matures.
2. **Accelerated Migration Deadlines:** NIST finalized **FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), and FIPS 205 (`SLH-DSA`)** in August 2024, finalized **NIST IR 8547** in October 2026, and in December 2026 five U.S. agencies (ODNI, ONCD, NSA, CISA, NIST) urged accelerated replacement of legacy public-key algorithms—with NIST superseding earlier dates to deprecate `P-256`/`Ed25519` immediately (disallowed for new use after 2027) and phase out remaining quantum-vulnerable public-key algorithms after 2032.

---

## Learning Roadmap

Read the short guides in `docs/` in order, and run each matching lab right after!

| Step | Concept | Guide | Runnable Lab | Dependencies |
| :---: | :--- | :--- | :--- | :--- |
| 1 | Classical vs. Quantum Threats (`Shor` vs. `Grover`, HNDL) | [01_classical_vs_quantum.md](docs/01_classical_vs_quantum.md) | `labs/01_rsa_and_quantum_threat.py` | Pure Python |
| 2 | Lattice Math & Learning With Errors (how `ML-KEM` works) | [02_lattices_and_lwe.md](docs/02_lattices_and_lwe.md) | `labs/02_toy_lwe_encryption.py` | Pure Python |
| 3 | One-Time Hash Signatures (`Lamport`) & Key Reuse Danger | [03_hash_and_code_based.md](docs/03_hash_and_code_based.md) | `labs/03_hash_signatures_lamport.py` | Pure Python |
| 4 | Merkle Tree Signatures (the bridge to `XMSS` & `SLH-DSA`) | [03_hash_and_code_based.md](docs/03_hash_and_code_based.md) | `labs/04_merkle_tree_signatures.py` | Pure Python |
| 5 | Real NIST Standards (`ML-KEM` & `ML-DSA`) vs. RSA/ECC | [04_migration_and_2026_guide.md](docs/04_migration_and_2026_guide.md) | `labs/05_real_nist_mlkem_mldsa.py` | `cryptography>=50.0.2` |
| 6 | Hybrid Key Exchange (`X25519 + ML-KEM-768` + `AES-256-GCM`) | [04_migration_and_2026_guide.md](docs/04_migration_and_2026_guide.md) | `labs/06_hybrid_key_exchange.py` | `cryptography>=50.0.2` |
| 7 | Polynomial Rings & NTT (inside real `ML-KEM`, `q = 3329`) | [05_polynomial_rings_and_ntt.md](docs/05_polynomial_rings_and_ntt.md) | `labs/07_polynomial_rings_ntt.py` | Pure Python |
| 8 | Code-Based Cryptography (intuition behind `HQC` & `McEliece`) | [03_hash_and_code_based.md](docs/03_hash_and_code_based.md) | `labs/08_code_based_hqc_intuition.py` | Pure Python |
| 9 | `ML-DSA` (FIPS 204) & Fiat-Shamir with Aborts | [06_mldsa_fiat_shamir_aborts.md](docs/06_mldsa_fiat_shamir_aborts.md) | `labs/09_mldsa_fiat_shamir_aborts.py` | Pure Python |
| 10 | Mini Quantum-Safe mTLS Chat (`X25519 + ML-KEM-768 + ML-DSA-65`) | [07_pqc_mtls_protocol.md](docs/07_pqc_mtls_protocol.md) | `labs/10_pqc_tls_chat.py --mode demo` | `cryptography>=50.0.2` |
| 11 | Cryptographic Inventory Scanning (Crypto-Agility) | [04_migration_and_2026_guide.md](docs/04_migration_and_2026_guide.md) | `tools/crypto_inventory_scanner.py` | Pure Python |
| Interactive | Visual Explorer (Shor's cycle, Lattice basis, LWE clock, Merkle, Hybrid) | Open in any browser | `visuals/pqc_interactive_lab.html` | None |

---

## Quick Start

### 1. Run Pure-Python Conceptual Labs (No Installs Needed)

```bash
python3 labs/01_rsa_and_quantum_threat.py
python3 labs/02_toy_lwe_encryption.py
python3 labs/03_hash_signatures_lamport.py
python3 labs/04_merkle_tree_signatures.py
python3 labs/07_polynomial_rings_ntt.py
python3 labs/08_code_based_hqc_intuition.py
python3 labs/09_mldsa_fiat_shamir_aborts.py
```

### 2. Run Real NIST PQC Labs (FIPS 203 & FIPS 204)

```bash
pip install -r requirements.txt
python3 labs/05_real_nist_mlkem_mldsa.py
python3 labs/06_hybrid_key_exchange.py
python3 labs/10_pqc_tls_chat.py --mode demo
```

### 3. Scan a Project for Quantum-Vulnerable Crypto

```bash
python3 tools/crypto_inventory_scanner.py .
```

### 4. Run the Automated Test Suite

```bash
python3 -m unittest discover -s tests -v
```

---

## Repository Structure

```text
post-quantum-crypto-lab/
├── .github/workflows/ci.yml
├── README.md
├── requirements.txt
├── docs/
│   ├── 01_classical_vs_quantum.md
│   ├── 02_lattices_and_lwe.md
│   ├── 03_hash_and_code_based.md
│   ├── 04_migration_and_2026_guide.md
│   ├── 05_polynomial_rings_and_ntt.md
│   ├── 06_mldsa_fiat_shamir_aborts.md
│   └── 07_pqc_mtls_protocol.md
├── labs/
│   ├── 01_rsa_and_quantum_threat.py
│   ├── 02_toy_lwe_encryption.py
│   ├── 03_hash_signatures_lamport.py
│   ├── 04_merkle_tree_signatures.py
│   ├── 05_real_nist_mlkem_mldsa.py
│   ├── 06_hybrid_key_exchange.py
│   ├── 07_polynomial_rings_ntt.py
│   ├── 08_code_based_hqc_intuition.py
│   ├── 09_mldsa_fiat_shamir_aborts.py
│   └── 10_pqc_tls_chat.py
├── visuals/
│   └── pqc_interactive_lab.html
├── tools/
│   └── crypto_inventory_scanner.py
└── tests/
    └── test_labs.py
```

---

## Important Safety Note

- **Labs 01–04 and 07–09** use intentionally tiny numbers strictly for **learning and visualization**. Never use toy cryptography to protect real data.
- **Labs 05, 06, and 10** use audited, production-grade implementations from Python's `cryptography` library (`ML-KEM`, `ML-DSA`, `X25519`, `HKDF`, `AES-256-GCM`).
