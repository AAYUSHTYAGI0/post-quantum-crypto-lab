# 01 — Classical vs. Quantum Threats (Explained Simply)

## 1. The Two Kinds of Modern Cryptography

Every secure website, messaging app, or bank transfer uses **two** cryptographic jobs together:

| Type | Analogy | Examples | What It's Used For | Quantum Risk |
| :--- | :--- | :--- | :--- | :--- |
| **Symmetric** | A single physical house key shared by both friends | `AES-256`, `ChaCha20` | Encrypting the actual bulk data (messages, files, video) | **Low** (just double the key size) |
| **Asymmetric (Public-Key)** | An open padlock anyone can snap shut (public key), plus one secret key only the owner holds (private key) | `RSA`, `Diffie-Hellman`, `ECDH`, `ECDSA`, `Ed25519` | Agreeing on the secret key over the open internet & proving identity (digital signatures) | **Critical** (broken by Shor's algorithm) |

Think of visiting a website over HTTPS:
1. **Asymmetric crypto** handles the handshake: *"Prove you really are `bank.com`, and let's secretly agree on a temporary session key."*
2. **Symmetric crypto** encrypts your actual traffic using that temporary session key because it is blazingly fast.

---

## 2. Why Quantum Computers Break Public-Key Crypto

A classical computer flips bits (`0` or `1`) and tries paths one after another (or in limited parallel). A quantum computer manipulates **qubits** using interference—it doesn't just "try all answers at once"; rather, quantum algorithms are cleverly designed so **wrong answers cancel out** and **right answers reinforce each other**.

Only **hidden-structure problems** get an exponential speedup. Unfortunately, RSA, Diffie-Hellman, and ECC all hide a **repeating cycle (period)**!

### Shor's Algorithm (1994) — Breaks RSA, DH, ECC
- **How RSA locks a door:** Multiply two huge primes `p × q = n`. Multiplying takes microseconds; factoring `n` back into `p` and `q` takes classical supercomputers billions of years.
- **How Shor opens it:** Factoring can be rewritten as finding the *repeating period* `r` of `f(x) = a^x mod n`. A quantum computer uses the **Quantum Fourier Transform (QFT)** to find `r` quickly, which immediately reveals the factors `p` and `q`—and the private key!
- **Same story for ECC / Diffie-Hellman:** They rely on the discrete logarithm problem, which also has a hidden periodic structure that Shor's algorithm breaks.

### Grover's Algorithm (1996) — Only Weakens Symmetric Crypto
- For unstructured search (like guessing an AES key or finding a hash preimage), quantum computers only get a **square-root speedup**:
  - Searching `2^128` keys drops to roughly `2^64` quantum operations (weakened).
  - Searching `2^256` keys drops to roughly `2^128` quantum operations (**still astronomically infeasible!**).
- **Fix:** Use `AES-256` and `SHA-256`/`SHA-384` (or `SHA-3`).

---

## 3. Why Act *Before* Large Quantum Computers Exist?

### "Harvest Now, Decrypt Later" (HNDL)
Imagine an attacker recording encrypted network traffic today—medical records, financial deals, source code, state secrets. It looks like random noise right now. Ten years later, when a cryptanalytically relevant quantum computer exists, they feed the saved ciphertext through it, recover the handshake key, and read everything.

That's why **key establishment (`ML-KEM`)** usually migrates **first**:
- Once a key exchange is recorded, it can be decrypted retroactively.
- A **digital signature** (like a certificate signed when you visit a site) must be forged *in real time* to impersonate a server—except for long-lived roots, firmware, and archival signatures.

---

## Try the Lab Next

Run:
```bash
python3 labs/01_rsa_and_quantum_threat.py
```
You'll generate a toy RSA key pair, encrypt a secret message, and watch **period-finding** (the exact mathematical step Shor's algorithm accelerates) recover the private key without ever guessing `p` and `q` by brute force!
