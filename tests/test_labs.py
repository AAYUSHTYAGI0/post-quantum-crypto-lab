import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_module(rel_path: str, name: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    import sys
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestPQCLabs(unittest.TestCase):
    def test_lab01_rsa_and_shor_simulation(self):
        mod = load_module("labs/01_rsa_and_quantum_threat.py", "lab01")
        pub, priv = mod.rsa_keygen(61, 53, e=17)
        ct = mod.rsa_encrypt(123, pub)
        self.assertEqual(mod.rsa_decrypt(ct, priv), 123)

        f1, f2, _, _ = mod.shor_factor_simulation(pub[1], a=2)
        self.assertEqual({f1, f2}, {61, 53})

    def test_lab02_toy_lwe_roundtrip(self):
        mod = load_module("labs/02_toy_lwe_encryption.py", "lab02")
        params = mod.LWEParams(m=12, n=6, q=97, noise_bound=1)
        # Try a few keys in case random tiny error hits a rare wrap-around
        success = False
        for _ in range(5):
            pub, sk = mod.lwe_keygen(params)
            cts = mod.lwe_encrypt_message("HI", pub, params)
            if mod.lwe_decrypt_message(cts, sk, params) == "HI":
                success = True
                break
        self.assertTrue(success)

    def test_lab03_lamport_and_reuse_attack(self):
        mod = load_module("labs/03_hash_signatures_lamport.py", "lab03")
        sk, pk = mod.lamport_keygen(256)
        msg = b"test message"
        sig = mod.lamport_sign(msg, sk)
        self.assertTrue(mod.lamport_verify(msg, sig, pk))
        self.assertFalse(mod.lamport_verify(b"tampered", sig, pk))

        forged, leaked, _ = mod.demonstrate_key_reuse_attack(num_bits=16)
        self.assertTrue(forged)
        self.assertGreater(leaked, 0)

    def test_lab04_merkle_tree_signatures(self):
        mod = load_module("labs/04_merkle_tree_signatures.py", "lab04")
        scheme = mod.MerkleSignatureScheme(num_leaves=4)
        for i in range(4):
            msg = f"msg-{i}".encode()
            sig = scheme.sign(msg)
            self.assertTrue(scheme.verify(msg, sig, scheme.root))
            self.assertFalse(scheme.verify(b"bad", sig, scheme.root))
        with self.assertRaises(RuntimeError):
            scheme.sign(b"overflow")

    def test_lab05_real_nist_benchmarks(self):
        mod = load_module("labs/05_real_nist_mlkem_mldsa.py", "lab05")
        kem_rows = mod.benchmark_key_exchange(rounds=2)
        self.assertEqual(len(kem_rows), 3)
        self.assertEqual(kem_rows[1]["pub_bytes"], 1184)  # ML-KEM-768
        self.assertEqual(kem_rows[1]["wire_bytes"], 1088)

        sig_rows = mod.benchmark_signatures(rounds=2)
        self.assertEqual(len(sig_rows), 5)
        self.assertEqual(sig_rows[3]["pub_bytes"], 1952)  # ML-DSA-65

    def test_lab06_hybrid_key_exchange(self):
        mod = load_module("labs/06_hybrid_key_exchange.py", "lab06")
        x_sk, m_sk, bundle = mod.alice_generate_bundle()
        payload = b"quantum-safe secret payload"
        env, bob_key = mod.bob_encrypt(payload, bundle)
        recovered, alice_key = mod.alice_decrypt(env, x_sk, m_sk)
        self.assertEqual(bob_key, alice_key)
        self.assertEqual(recovered, payload)

    def test_lab07_polynomial_rings_ntt(self):
        mod = load_module("labs/07_polynomial_rings_ntt.py", "lab07")
        n, q, psi = 8, 17, 3
        a = [1, 2, 0, 3, 1, 0, 2, 1]
        b = [3, 1, 2, 0, 1, 2, 0, 1]
        school = mod.poly_mul_schoolbook(a, b, q)
        ntt_a = mod.ntt_negacyclic(a, q, psi)
        ntt_b = mod.ntt_negacyclic(b, q, psi)
        via_ntt = mod.intt_negacyclic([(x * y) % q for x, y in zip(ntt_a, ntt_b)], q, psi)
        self.assertEqual(school, via_ntt)

    def test_lab08_code_based_hamming(self):
        mod = load_module("labs/08_code_based_hqc_intuition.py", "lab08")
        for row in mod.G:
            self.assertEqual(mod.hamming_syndrome(row), [0, 0, 0])
        msg = [1, 0, 1, 1]
        for flip_idx in range(7):
            _, ct, _ = mod.encrypt_toy_mceliece(msg, flip_index=flip_idx)
            decoded, found_idx, _ = mod.hamming_decode(ct)
            self.assertEqual(decoded, msg)
            self.assertEqual(found_idx, flip_idx)

    def test_lab09_mldsa_fiat_shamir_aborts(self):
        mod = load_module("labs/09_mldsa_fiat_shamir_aborts.py", "lab09")
        params = mod.ToyMLDSAParams()
        pub, priv = mod.keygen(params)
        msg = b"unit-test-mldsa-message"
        z, c, attempts = mod.sign(msg, pub, priv, params)
        self.assertGreaterEqual(attempts, 1)
        self.assertTrue(mod.verify(msg, (z, c), pub, params))
        self.assertFalse(mod.verify(b"tampered", (z, c), pub, params))

        stats = mod.demonstrate_leakage_vs_abort(samples=2000)
        self.assertGreater(abs(stats["no_abort_mean"]), 2.5)
        self.assertLess(abs(stats["with_abort_mean"]), 1.2)

    def test_lab10_pqc_mtls_chat(self):
        mod = load_module("labs/10_pqc_tls_chat.py", "lab10")
        result = mod.run_demo()
        self.assertTrue(result["transcript_match"])
        self.assertTrue(result["rogue_rejected"])
        self.assertIn("ML-DSA-65", result["server_received"])
        self.assertIn("ACK from chat.pqc.local", result["client_received"])

    def test_inventory_scanner(self):
        mod = load_module("tools/crypto_inventory_scanner.py", "scanner")
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "app.py"
            sample.write_text("key = ec.generate_private_key(ec.SECP256R1())\n", encoding="utf-8")
            findings = mod.scan_path(sample)
            self.assertTrue(any(f.severity == "HIGH" for f in findings))


if __name__ == "__main__":
    unittest.main()
