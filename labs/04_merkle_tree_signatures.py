#!/usr/bin/env python3
"""
Lab 04: Merkle Tree Hash Signatures (Pure Python)

Goal:
  Solve Lamport's "one message per key" limitation!
  By placing N one-time Lamport public keys at the leaves of a Merkle tree,
  you get ONE tiny 32-byte root hash as your master public key, and you can
  sign N different messages safely (using each leaf key exactly once).

  This is the exact blueprint behind:
    - Stateful hash-based signatures: LMS & XMSS (NIST SP 800-208)
    - Stateless hash-based signatures: SLH-DSA / SPHINCS+ (NIST FIPS 205)
"""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path


def _load_lamport_module():
    path = Path(__file__).with_name("03_hash_signatures_lamport.py")
    spec = importlib.util.spec_from_file_location("lamport_lab", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lamport = _load_lamport_module()


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _hash_pair(left: bytes, right: bytes) -> bytes:
    return _h(b"\x01" + left + right)


def _hash_pk(pk: list[tuple[bytes, bytes]]) -> bytes:
    flat = b"".join(a + b for a, b in pk)
    return _h(b"\x00" + flat)


class MerkleSignatureScheme:
    """Simple stateful Merkle tree signature scheme built from Lamport OTS."""

    def __init__(self, num_leaves: int = 8) -> None:
        if num_leaves < 2 or (num_leaves & (num_leaves - 1)) != 0:
            raise ValueError("num_leaves must be a power of 2 (>= 2)")
        self.num_leaves = num_leaves
        self.next_index = 0
        self.keypairs = [lamport.lamport_keygen(256) for _ in range(num_leaves)]
        self.tree = self._build_tree([_hash_pk(pk) for _, pk in self.keypairs])
        self.root = self.tree[-1][0]

    @staticmethod
    def _build_tree(leaves: list[bytes]) -> list[list[bytes]]:
        levels = [leaves]
        current = leaves
        while len(current) > 1:
            next_level = [
                _hash_pair(current[i], current[i + 1])
                for i in range(0, len(current), 2)
            ]
            levels.append(next_level)
            current = next_level
        return levels

    def _auth_path(self, index: int) -> list[tuple[str, bytes]]:
        """Return sibling hashes needed to climb from leaf `index` to root."""
        path: list[tuple[str, bytes]] = []
        idx = index
        for level in self.tree[:-1]:
            if idx % 2 == 0:
                path.append(("R", level[idx + 1]))
            else:
                path.append(("L", level[idx - 1]))
            idx //= 2
        return path

    def sign(self, message: bytes) -> dict:
        if self.next_index >= self.num_leaves:
            raise RuntimeError("All one-time leaves exhausted! Generate a new tree.")
        idx = self.next_index
        self.next_index += 1  # CRITICAL: never reuse a leaf index!

        sk, pk = self.keypairs[idx]
        ots_sig = lamport.lamport_sign(message, sk)
        return {
            "leaf_index": idx,
            "ots_sig": ots_sig,
            "ots_pk": pk,
            "auth_path": self._auth_path(idx),
        }

    @staticmethod
    def verify(message: bytes, signature: dict, root: bytes) -> bool:
        # 1. Verify the one-time Lamport signature against its leaf public key
        if not lamport.lamport_verify(message, signature["ots_sig"], signature["ots_pk"]):
            return False

        # 2. Climb the Merkle authentication path back to the master root hash
        node = _hash_pk(signature["ots_pk"])
        for side, sibling in signature["auth_path"]:
            node = _hash_pair(sibling, node) if side == "L" else _hash_pair(node, sibling)
        return node == root


def main() -> None:
    print("=" * 64)
    print("LAB 04: Merkle Tree Hash Signatures (Path to XMSS & SLH-DSA)")
    print("=" * 64)

    scheme = MerkleSignatureScheme(num_leaves=8)
    print(f"\n[1] Built Merkle tree with {scheme.num_leaves} Lamport one-time keys.")
    print(f"    Single master public key (Root Hash): {scheme.root.hex()[:32]}... (just 32 bytes!)")

    messages = [
        b"Release v1.0.0",
        b"Release v1.1.0",
        b"Release v1.2.0",
    ]
    print("\n[2] Signing 3 messages under the SAME 32-byte public key:")
    for msg in messages:
        sig = scheme.sign(msg)
        valid = MerkleSignatureScheme.verify(msg, sig, scheme.root)
        tampered = MerkleSignatureScheme.verify(msg + b" [hacked]", sig, scheme.root)
        path_len = len(sig["auth_path"])
        print(f"    Leaf #{sig['leaf_index']} | '{msg.decode()}' | auth_path={path_len} hashes "
              f"| valid={valid} | tampered={tampered}")

    print("\nKey Takeaway:")
    print("  - For 8 keys, the proof only needs log2(8) = 3 sibling hashes.")
    print("  - Even for 1,048,576 keys, the proof only needs 20 hashes!")
    print("  - SLH-DSA (FIPS 205) stacks Merkle trees into a huge stateless")
    print("    hyper-tree so you never even have to track `next_index`.")
    print()


if __name__ == "__main__":
    main()
