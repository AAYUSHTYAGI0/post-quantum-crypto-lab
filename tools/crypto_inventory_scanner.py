#!/usr/bin/env python3
"""
Cryptographic Inventory Scanner (Pure Python)

The #1 first step in any real Post-Quantum Cryptography migration is
discovering WHERE quantum-vulnerable or legacy cryptography appears
across your codebase.

Usage:
    python3 tools/crypto_inventory_scanner.py [path_to_scan]
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}
SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java",
    ".c", ".cpp", ".h", ".pem", ".crt", ".conf", ".yaml", ".yml",
    ".json", ".toml", ".sh",
}


@dataclass(frozen=True)
class CryptoRule:
    name: str
    pattern: re.Pattern[str]
    severity: str
    guidance: str


RULES: list[CryptoRule] = [
    CryptoRule(
        name="Small Elliptic Curves (P-256 / Ed25519 / secp256k1)",
        pattern=re.compile(r"\b(SECP256R1|SECP256K1|prime256v1|P-256|Ed25519|ed25519)\b"),
        severity="HIGH",
        guidance="Prioritize migration: NIST Dec 2026 guidance deprecates P-256/Ed25519 immediately (disallowed for new use after 2027). Move to ML-DSA / hybrid schemes.",
    ),
    CryptoRule(
        name="RSA Public-Key Cryptography",
        pattern=re.compile(r"\b(RSA|rsa\.generate_private_key|ssh-rsa|RSA-2048|RSA-4096)\b"),
        severity="MEDIUM",
        guidance="Quantum-vulnerable (Shor's algorithm). Plan migration to ML-KEM (key exchange) or ML-DSA/SLH-DSA (signatures).",
    ),
    CryptoRule(
        name="Diffie-Hellman / Classic ECDH (X25519/ECDH)",
        pattern=re.compile(r"\b(DHParameter|dh\.generate|ECDH|X25519|secp384r1|P-384)\b"),
        severity="MEDIUM",
        guidance="Vulnerable to 'harvest now, decrypt later'. Pair with ML-KEM-768/1024 in hybrid mode.",
    ),
    CryptoRule(
        name="Legacy DSA / Weak Hashes (SHA-1 / MD5)",
        pattern=re.compile(r"\b(DSA_generate|ssh-dss|SHA-?1|sha1|MD5|md5)\b"),
        severity="CRITICAL",
        guidance="Already weak classically AND quantum-vulnerable. Replace immediately with SHA-256/SHA-3 and ML-DSA/SLH-DSA.",
    ),
]


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    snippet: str
    guidance: str


def scan_path(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    files = [target] if target.is_file() else sorted(target.rglob("*"))

    for path in files:
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in SCAN_EXTENSIONS:
            continue
        # Don't flag the scanner's own regex definitions!
        if path.resolve() == Path(__file__).resolve():
            continue

        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule in RULES:
                if rule.pattern.search(line):
                    findings.append(
                        Finding(
                            file=str(path),
                            line=lineno,
                            rule=rule.name,
                            severity=rule.severity,
                            snippet=line.strip()[:90],
                            guidance=rule.guidance,
                        )
                    )
    return findings


def main() -> None:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    if not target.exists():
        print(f"Error: path does not exist: {target}", file=sys.stderr)
        sys.exit(1)

    print("=" * 72)
    print(f"PQC Cryptographic Inventory Scanner -> {target.resolve()}")
    print("=" * 72)

    findings = scan_path(target)
    if not findings:
        print("\nNo matching legacy/quantum-vulnerable crypto patterns found.")
        return

    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    print(f"\nFound {len(findings)} references ({', '.join(f'{k}: {v}' for k, v in sorted(counts.items()))}):\n")
    for f in findings[:40]:
        print(f"  [{f.severity:<8}] {f.file}:{f.line} — {f.rule}")
        print(f"             {f.snippet}")
    if len(findings) > 40:
        print(f"\n  ... and {len(findings) - 40} more findings.")

    print("\nNote: A real inventory combines static code scanning with TLS/certificate")
    print("      discovery and SBOM/dependency checks to distinguish active usage")
    print("      from docs or benchmarks.")
    print()


if __name__ == "__main__":
    main()
