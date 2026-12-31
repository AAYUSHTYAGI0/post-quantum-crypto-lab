# 05 — Polynomial Rings & NTT (Inside Real ML-KEM)

In [02_lattices_and_lwe.md](02_lattices_and_lwe.md), you learned plain **Learning With Errors (LWE)** using matrices:
```text
b = A·s + e (mod q)
```
Plain LWE works, but it has one big problem: **key sizes are huge!** If `n = 768`, a single matrix `A` holds nearly **600,000 integers**.

Real NIST **`ML-KEM` (FIPS 203)** and **`ML-DSA` (FIPS 204)** solve this with **two mathematical superpowers**:

---

## 1. Polynomial Rings: $\mathbb{Z}_q[x] / (x^n + 1)$

Instead of encrypting **1 bit** with a vector of random numbers, pack **256 coefficients** into a single polynomial:

$$f(x) = f_0 + f_1 x + f_2 x^2 + \dots + f_{n-1} x^{n-1} \pmod q$$

Whenever multiplying two polynomials creates a term like $x^n$ or $x^{n+1}$, wrap it back around using the rule:

$$x^n \equiv -1$$

That single negative wrap-around (`negacyclic convolution`) acts like multiplying by an entire structured $n \times n$ matrix—except you only store **$n$ numbers** instead of $n^2$!

- **Real `ML-KEM` uses:** $n = 256$, $q = 3329$ (and stacks $k \in \{2, 3, 4\}$ polynomials in **Module-LWE** for `ML-KEM-512/768/1024`).
- **One ciphertext packs 256 bits at once** instead of 1 bit at a time!

---

## 2. The Number Theoretic Transform (NTT)

Multiplying two degree-256 polynomials the schoolbook way takes $256^2 = 65{,}536$ multiplications.

The **NTT** is the modular-arithmetic cousin of the Fast Fourier Transform (FFT):
1. Transform polynomial `a` → evaluate at special roots of unity → `NTT(a)`.
2. Transform polynomial `b` → `NTT(b)`.
3. Multiply **element by element**: `c[i] = NTT(a)[i] * NTT(b)[i] (mod q)` — just $O(n)$!
4. Run inverse NTT → recover `a * b` in $O(n \log n)$ total!

> **Fun fact about `q = 3329`:** `3329 - 1 = 3328 = 256 × 13`. Because it is divisible by `256` (and *not* `512`), `ML-KEM`'s NTT splits into 128 tiny degree-1 polynomial pairs—making `ML-KEM-768` **even faster than classical `X25519`** on modern CPUs!

---

## Try the Lab Next

```bash
python3 labs/07_polynomial_rings_ntt.py
python3 labs/08_code_based_hqc_intuition.py
```
- **Lab 07** multiplies two polynomials both ways (schoolbook vs. NTT) and confirms they produce the exact same result, then packs 8 bits into a single Ring-LWE ciphertext!
- **Lab 08** walks through Hamming(7,4) syndrome decoding—the core error-correcting intuition behind **HQC** (selected by NIST in March 2025 as the non-lattice backup to `ML-KEM`).
