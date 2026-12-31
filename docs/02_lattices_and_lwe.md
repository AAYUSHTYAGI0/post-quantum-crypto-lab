# 02 — Lattices & Learning With Errors (The Math Behind ML-KEM & ML-DSA)

## 1. What Is a Lattice?

Imagine an infinite, perfectly regular grid of dots extending in space:
- In **2D**, it looks like graph paper—every dot is made by adding integer multiples of two arrow vectors (`b1`, `b2`).
- In **500+ dimensions**, the grid is impossible to visualize, and finding the **closest grid point** to a slightly shifted point becomes extraordinarily hard—even for quantum computers!

### Good Basis vs. Bad Basis (The Core Trick)
- A **good basis** uses short, nearly perpendicular arrows—finding the nearest dot is trivial (just round coordinates).
- A **bad basis** uses long, skinny, nearly parallel arrows that reach the exact same dots—finding the nearest dot feels like navigating a tangled maze in 1,000 dimensions.

---

## 2. Learning With Errors (LWE): Adding Tiny "Noise"

Suppose someone gives you a list of simple linear equations modulo a prime `q`:

```text
3·s1 + 14·s2 + 7·s3 ≡ 12 (mod 17)
9·s1 +  2·s2 + 5·s3 ≡  4 (mod 17)
...
```

- **Without noise:** Any laptop solves this in milliseconds using basic high-school algebra (Gaussian elimination)!
- **With tiny secret noise `e`** added to each equation:

```text
b = A·s + e (mod q)
```

Suddenly, Gaussian elimination **explodes**—the tiny errors multiply and scramble the solution! Recovering the secret vector `s` from `(A, b)` is the **Learning With Errors (LWE)** problem.

No efficient classical *or* quantum algorithm is known to solve high-dimensional LWE (or its faster structured cousin **Module-LWE**, which powers NIST's standards).

---

## 3. How Bob Encrypts a Bit for Alice (Toy LWE Walkthrough)

Alice wants to receive a 1-bit secret `m ∈ {0, 1}`:

1. **Key Generation (Alice):**
   - Pick a public random matrix `A` (mod `q`).
   - Pick a tiny secret vector `s` and tiny error vector `e`.
   - Compute `b = A·s + e (mod q)`.
   - **Public key:** `(A, b)` &nbsp; | &nbsp; **Private key:** `s`

2. **Encryption (Bob):**
   - Pick a tiny random binary selector vector `r`.
   - Encode bit `m`: add `0` if `m = 0`, or add `⌊q / 2⌋` (halfway around the clock!) if `m = 1`.
   - Compute:
     - `u = Aᵀ·r (mod q)`
     - `v = bᵀ·r + m·⌊q / 2⌋ (mod q)`
   - Send ciphertext `(u, v)`.

3. **Decryption (Alice):**
   - Compute `diff = (v - sᵀ·u) mod q`.
   - Substitute `b = A·s + e` and `u = Aᵀ·r`:
     ```text
     v - sᵀ·u = (A·s + e)ᵀ·r + m·⌊q/2⌋ - sᵀ·(Aᵀ·r)
              =  eᵀ·r + m·⌊q/2⌋   (the big A·s·r terms CANCEL OUT!)
     ```
   - Since `e` and `r` are tiny, `eᵀ·r` is tiny noise!
     - If `diff` is **close to `0` (or `q`)** → `m = 0`
     - If `diff` is **close to `q / 2`** → `m = 1`

> **Aha moment:** The big secret cancels completely, leaving only tiny noise around either `0` or halfway around the clock (`q/2`)!

---

## 4. From Toy LWE to Real NIST Standards

| Algorithm | Standard | What It Upgrades From Toy LWE |
| :--- | :--- | :--- |
| **ML-KEM** (`CRYSTALS-Kyber`) | **FIPS 203** | Uses **Module-LWE** over polynomial rings (compact & super fast), plus the Fujisaki-Okamoto transform to turn public-key encryption into a rock-solid **Key Encapsulation Mechanism (KEM)**. |
| **ML-DSA** (`CRYSTALS-Dilithium`) | **FIPS 204** | Uses **Module-LWE + Module-SIS** with "Fiat-Shamir with Aborts" to build fast, secure digital signatures. |
| **FN-DSA** (`FALCON`) | **FIPS 206** *(in dev)* | Uses NTRU lattices for the smallest PQC signatures, though signing math is trickier to implement safely. |

### Key Encapsulation Mechanism (KEM) vs. Classic Encryption
Instead of encrypting your message directly with ML-KEM:
1. Bob calls `encapsulate(alice_public_key)` → gets `(shared_secret, ciphertext)`.
2. Bob sends `ciphertext` to Alice.
3. Alice calls `decapsulate(alice_private_key, ciphertext)` → gets the **exact same `shared_secret`**.
4. Both use `shared_secret` with `AES-256-GCM` to encrypt their actual conversation!

---

## Try the Lab Next

Run:
```bash
python3 labs/02_toy_lwe_encryption.py
```
Watch the big `A·s·r` term cancel out in real time, and see how `diff` lands right near `0` or `q/2`!
