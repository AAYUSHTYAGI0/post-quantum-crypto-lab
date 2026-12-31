# 04 — Hybrid PQC, Real-World Migration & Late-2026 Standards Guide

## 1. NIST PQC Portfolio Overview (As of December 2026)

| Algorithm | Standard | Role | Family | Status |
| :--- | :--- | :--- | :--- | :--- |
| **ML-KEM** (`Kyber`) | **FIPS 203** | Key establishment | Lattice | **Final** (Aug 2024) |
| **ML-DSA** (`Dilithium`) | **FIPS 204** | Digital signatures | Lattice | **Final** (Aug 2024) |
| **SLH-DSA** (`SPHINCS+`) | **FIPS 205** | Digital signatures (backup) | Stateless hash | **Final** (Aug 2024) |
| **LMS / XMSS** | **SP 800-208** | Firmware/code signing | Stateful hash | **Final** |
| **FN-DSA** (`FALCON`) | **FIPS 206** | Compact digital signatures | Lattice | In development |
| **HQC** | TBD | Backup key establishment | Code-based | Selected Mar 2025 (in dev) |

---

## 2. Updated Transition Timelines (Late 2026)

- **October 27, 2026:** NIST finalized **NIST IR 8547** (*Transition to Post-Quantum Cryptography Standards*), setting initial deprecation after 2030 and disallowance after 2035.
- **December 2 & December 30, 2026:** Five U.S. agencies (ODNI, ONCD, NSA, CISA, NIST) issued joint statements urging accelerated migration following AI-assisted cryptanalysis disclosures (no public break of production encryption has been demonstrated). They prioritized:
  1. `DSA`
  2. Deprecated Diffie-Hellman groups (e.g., IKE groups 22, 23, 24)
  3. Elliptic curve pairing-based cryptography
  4. Prime-field elliptic curves smaller than `P-384`/`P-521` (e.g., **`P-256`**, **`Ed25519`**)
- **December 30, 2026 NIST Timeline Update:** Reporting indicates NIST updated its transition timelines to supersede IR 8547:
  - `P-256`, `Ed25519`: deprecated now; disallowed for new signatures/key agreement after **2027** (legacy verification allowed).
  - `RSA-2048+`, `P-384`, `P-521`: deprecated after **2028**.
  - All quantum-vulnerable public-key algorithms: planned disallowance after **2032**.

---

## 3. Why "Hybrid" Cryptography Is the Gold Standard Today

PQC algorithms are newer and have less real-world mileage than classical algorithms like `X25519`. So right now, browsers, CDNs, and messaging apps run **both together**:

```text
shared_secret_classical  = X25519(my_priv, peer_pub)
shared_secret_pqc        = ML-KEM-768.encapsulate(peer_mlkem_pub)

final_session_key = HKDF-SHA256(
    shared_secret_classical || shared_secret_pqc
)
```

- If a quantum computer breaks **`X25519`**, **`ML-KEM-768`** still keeps the session secret safe.
- If a surprise math flaw ever broke **`ML-KEM-768`**, **`X25519`** still keeps the session secret safe!
- An attacker must break **both** independently.

---

## 4. The 3 Steps Every Engineering Team Takes

1. **Cryptographic Inventory (Discovery):** Scan codebases, dependencies, TLS configs, SSH keys, and certificates to find where RSA, ECC, DH, and legacy hashes live.
2. **Prioritize Key Exchange First:** Deploy hybrid `X25519 + ML-KEM-768` to neutralize "harvest now, decrypt later" attacks immediately.
3. **Build Crypto-Agility:** Avoid hardcoding algorithm names, buffer sizes, or fixed signature lengths—PQC keys and signatures are noticeably bigger than ECC keys!

---

## Try the Labs & Scanner Next

```bash
python3 labs/05_real_nist_mlkem_mldsa.py
python3 labs/06_hybrid_key_exchange.py
python3 tools/crypto_inventory_scanner.py .
```
