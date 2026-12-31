# 03 — Hash-Based & Code-Based PQC (Backup Mathematical Families)

Why doesn't the world rely *only* on lattice cryptography (`ML-KEM` and `ML-DSA`)?

**Don't put all your eggs in one mathematical basket!** If a surprising breakthrough ever weakened lattices, we want completely independent backup algorithms built on totally different math.

---

## 1. Hash-Based Signatures (Security Only Needs a Hash Function!)

A cryptographic hash like `SHA-256` is a one-way blender:
- Easy to compute `y = SHA-256(x)`.
- Practically impossible (even with a quantum computer, given a big enough output!) to reverse `y` back to `x`.

### Step A: Lamport One-Time Signature (1979)
To sign a **single** message of `n` bits (say, a 256-bit `SHA-256` digest):
- **Private key:** Pick `256` pairs of random secret numbers: `(sk[i][0], sk[i][1])` for each bit `i`.
- **Public key:** Hash every one of them: `(H(sk[i][0]), H(sk[i][1]))`.
- **Sign:** Hash the message into 256 bits. For each bit `i`, reveal **`sk[i][bit]`**.
- **Verify:** Anyone hashes each revealed secret and checks that it matches the public key slot for that message bit!

**Why is it "One-Time"?**
If you sign **two different messages** with the same Lamport key, an attacker sees *both* secrets for every bit position where the two messages differ—and can mix-and-match them to forge signatures on brand-new messages!

### Step B: Merkle Trees (Sign Many Messages Under One Public Key)
Generate, say, `8` (or `2^20`) separate one-time key pairs, hash each public key into a **leaf**, and hash pairs together upward like a tournament bracket until you have **one single root hash**:

```text
                [Root Hash = Public Key]
               /                        \
          [H(0..3)]                  [H(4..7)]
          /       \                  /       \
       [H01]     [H23]            [H45]     [H67]
       /   \     /   \            /   \     /   \
      PK0  PK1  PK2  PK3         PK4  PK5  PK6  PK7
```

To sign message #3:
- Sign with one-time key `PK3`.
- Include the tiny **authentication path** (just the 3 sibling hashes: `PK2`, `H01`, `H(4..7)`).
- Anyone can climb the tree back up to the single known **Root Hash**!

### Real-World Hash-Based Standards
| Standard | Stateful vs. Stateless | Key Insight |
| :--- | :--- | :--- |
| **LMS / XMSS** (`SP 800-208`) | **Stateful** (must track which leaf index was used!) | Great for firmware/bootloaders where a counter is safe. Reusing a leaf index is catastrophic. |
| **SLH-DSA / SPHINCS+** (**FIPS 205**) | **Stateless** (uses a gigantic hyper-tree of random paths) | Zero state to mess up! Slower and larger signatures (~8–50 KB), but ultra-conservative security assumptions. |

---

## 2. Code-Based Cryptography (HQC & Classic McEliece)

Instead of lattices or hashes, code-based crypto comes from **error-correcting codes** (originally invented for sending data reliably across noisy radio channels and spacecraft!).
- Encoding a message with intentional errors is easy.
- Decoding a message from a seemingly random linear code *without* knowing the hidden structure is thought to be quantum-hard.
- **HQC (Hamming Quasi-Cyclic):** Selected by NIST in **March 2025** as the structurally independent backup KEM to `ML-KEM` (expected to be standardized after draft review in 2027). It has larger ciphertexts than `ML-KEM`, which is the trade-off for mathematical diversity.

---

## Try the Labs Next

```bash
python3 labs/03_hash_signatures_lamport.py
python3 labs/04_merkle_tree_signatures.py
```
In Lab 03 you'll watch **a real key-reuse forgery** happen right in your terminal. In Lab 04 you'll build a Merkle tree and verify compact sibling-hash proofs!
