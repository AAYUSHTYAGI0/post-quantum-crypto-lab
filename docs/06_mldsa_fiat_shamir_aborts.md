# 06 — Deep Dive: `ML-DSA` (FIPS 204) & Fiat-Shamir with Aborts

In [02_lattices_and_lwe.md](02_lattices_and_lwe.md), you saw how `ML-KEM` hides secrets with tiny lattice noise. Now how do you build a **digital signature** out of lattices—without leaking your private key?

---

## 1. The Idea: Prove You Know `s` Without Showing `s`

In **FIPS 204 (`ML-DSA`, formerly `CRYSTALS-Dilithium`)**:
- **Public key:** `(A, t)` where `t = A·s + e (mod q)` (with tiny secret vectors `s` and `e`).
- **Private key:** `(s, e)`.

To sign a message `m`:
1. Pick a random **masking vector** `y` (much bigger than `s`, drawn uniformly from `[-γ₁, +γ₁]`).
2. Compute a commitment: `w = A·y (mod q)`.
3. Hash the high bits of `w` together with the message to get a tiny **challenge** `c` (only a few entries are `±1`, the rest are `0`):
   ```text
   c = H(HighBits(w), m)
   ```
4. Compute the candidate response:
   ```text
   z = y + c·s
   ```
5. **Check the "norm" (size) of `z`:**
   - **If any entry of `z` is too big** (`‖z‖∞ ≥ γ₁ - β`): **ABORT! Throw `z` away and go back to step 1 with a fresh `y`!**
   - Otherwise, publish the signature `(z, c)` (plus tiny rounding hints in real `ML-DSA`).

---

## 2. Why Does Verification Work?

The verifier only has `(A, t)`, the message `m`, and the signature `(z, c)`. They do **two checks**:
1. **Shortness check:** Is `‖z‖∞ < γ₁ - β`? (If not, reject—an attacker could otherwise fake `z` easily without knowing `s`!)
2. **Algebraic check:** Compute `A·z - c·t`:
   ```text
   A·z - c·t = A·(y + c·s) - c·(A·s + e)
             = A·y - c·e
             = w   - c·e      (the big A·s terms CANCEL OUT!)
   ```
   Because `c` and `e` are tiny, **`c·e` is tiny noise!** So the **high bits** of `A·z - c·t` still match `HighBits(w)`. Recomputing `H(HighBits(A·z - c·t), m)` reproduces the exact challenge `c`!

---

## 3. Why "With Aborts"? (The Rejection Sampling Trick!)

This is the genius part of **Lyubashevsky's Fiat-Shamir with Aborts**:

Suppose you did **NOT** abort when `z = y + c·s` went outside `[- (γ₁ - β), +(γ₁ - β)]`.
- Think of a single coordinate where `c·s = +5` and `y` is uniform in `[-100, +100]`.
- Then `z = y + 5` lives in **`[-95, +105]`**—shifted slightly right!
- After collecting ~1,000 signatures, an attacker simply **averages the signatures** (or inspects the min/max edges) and recovers your exact private key `s`!

### How Aborting Stops the Leak Completely
When you **only keep `z`** that falls inside the safe inner box `[-(γ₁ - β), +(γ₁ - β)]`:
- No matter what `c·s` is (as long as `|c·s| ≤ β`), **every** point `z` inside the inner box can come from a valid `y = z - c·s` inside `[-γ₁, +γ₁]`.
- Because `y` was chosen **uniformly at random**, **every `z` inside the inner box has the EXACT same probability!**
- The distribution of accepted signatures `z` becomes **mathematically independent of the secret key `s`**!

```text
Without abort (y in [-100, 100], c·s = +5):
   [---- shifted distribution: [-95 .. +105] ----]  <-- leaks "+5" over many signatures!

With abort (only accept z inside [-90, +90]):
        [======== flat uniform box ========]         <-- identical for ANY secret s!
```

Real **FIPS 204 (`ML-DSA`)** applies one more rejection check (on the low bits of `w - c·e`) so that not even `c·e` leaks anything about the error vector `e`—and typically finds an accepted signature in about **4 to 7 loop iterations**! That's why signing is slightly slower than verifying, yet still finishes in ~1 millisecond (as you saw in [Lab 05](../labs/05_real_nist_mlkem_mldsa.py)).

---

## Try Lab 09 Next

```bash
python3 labs/09_mldsa_fiat_shamir_aborts.py
```
Watch the live signing loop reject/accept attempts, verify the signature with `HighBits(A·z - c·t)`, and then run a real **statistical attack comparison** showing `z` leaking `s` *without* aborts vs. staying flat and zero-centered *with* aborts!
