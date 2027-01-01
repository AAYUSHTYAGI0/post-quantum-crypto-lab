#!/usr/bin/env python3
"""
Lab 10: Mini Quantum-Safe mTLS Chat over Local TCP Sockets

Security properties (real NIST FIPS 203 & FIPS 204 via cryptography>=50.0.2):
  1. Mutual Authentication: Both Server and Client present certificates signed
     by a trusted ML-DSA-65 Root CA and sign the handshake transcript hash.
  2. Forward Secrecy + Quantum Safety: Fresh ephemeral X25519 + ML-KEM-768 hybrid
     key exchange on every connection (compromising long-term identity keys later
     cannot decrypt past sessions).
  3. Authenticated Transport: Separate client->server and server->client
     AES-256-GCM keys derived via HKDF-SHA256 with per-message sequence counters
     as AAD and nonces (prevents tampering, replay, and reordering).

Usage:
  python3 labs/10_pqc_tls_chat.py --mode demo
  python3 labs/10_pqc_tls_chat.py --mode server --port 9443
  python3 labs/10_pqc_tls_chat.py --mode client --host 127.0.0.1 --port 9443
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets
import socket
import struct
import threading
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _canonical_json(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


# ---------------------------------------------------------------------------
# Framing helpers (4-byte big-endian length prefix over TCP)
# ---------------------------------------------------------------------------
def send_frame(sock: socket.socket, payload: dict) -> None:
    raw = _canonical_json(payload)
    sock.sendall(struct.pack(">I", len(raw)) + raw)


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Connection closed unexpectedly")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_frame(sock: socket.socket) -> dict:
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > 2_000_000:
        raise ValueError(f"Frame too large: {length} bytes")
    return json.loads(_recv_exact(sock, length).decode("utf-8"))


# ---------------------------------------------------------------------------
# Post-Quantum ML-DSA-65 Certificate Authority (simplified JSON certs)
# ---------------------------------------------------------------------------
@dataclass
class PQCCertificate:
    subject: str
    role: str
    public_key: bytes
    ca_signature: bytes

    def to_dict(self) -> dict:
        return {
            "subject": self.subject,
            "role": self.role,
            "public_key": _b64e(self.public_key),
            "ca_signature": _b64e(self.ca_signature),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PQCCertificate":
        return cls(
            subject=data["subject"],
            role=data["role"],
            public_key=_b64d(data["public_key"]),
            ca_signature=_b64d(data["ca_signature"]),
        )

    def body_bytes(self) -> bytes:
        return _canonical_json({
            "subject": self.subject,
            "role": self.role,
            "public_key": _b64e(self.public_key),
        })


class PQCRootCA:
    """Minimal ML-DSA-65 Root CA for issuing and verifying peer certificates."""

    def __init__(self, name: str = "PQC-Lab-Root-CA") -> None:
        self.name = name
        self._sk = mldsa.MLDSA65PrivateKey.generate()
        self.public_key = self._sk.public_key()

    def issue(self, subject: str, role: str) -> tuple[mldsa.MLDSA65PrivateKey, PQCCertificate]:
        sk = mldsa.MLDSA65PrivateKey.generate()
        pk_bytes = sk.public_key().public_bytes_raw()
        body = _canonical_json({
            "subject": subject,
            "role": role,
            "public_key": _b64e(pk_bytes),
        })
        sig = self._sk.sign(body)
        return sk, PQCCertificate(subject=subject, role=role, public_key=pk_bytes, ca_signature=sig)

    @staticmethod
    def verify_cert(
        cert: PQCCertificate,
        ca_public_key: mldsa.MLDSA65PublicKey,
        expected_role: str,
    ) -> mldsa.MLDSA65PublicKey:
        if cert.role != expected_role:
            raise ValueError(f"Certificate role mismatch: got {cert.role!r}, expected {expected_role!r}")
        ca_public_key.verify(cert.ca_signature, cert.body_bytes())
        return mldsa.MLDSA65PublicKey.from_public_bytes(cert.public_key)


# ---------------------------------------------------------------------------
# Hybrid Key Derivation & Encrypted Record Channel
# ---------------------------------------------------------------------------
def _derive_channel_keys(
    classical_ss: bytes,
    pqc_ss: bytes,
    transcript_hash: bytes,
) -> tuple[bytes, bytes]:
    """Derive distinct 256-bit keys for client->server and server->client traffic."""
    ikm = classical_ss + pqc_ss
    c2s = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=transcript_hash,
        info=b"pqc-mtls-c2s-v1",
    ).derive(ikm)
    s2c = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=transcript_hash,
        info=b"pqc-mtls-s2c-v1",
    ).derive(ikm)
    return c2s, s2c


class SecureChannel:
    """Bidirectional AES-256-GCM record channel with sequence-number replay protection."""

    def __init__(self, sock: socket.socket, send_key: bytes, recv_key: bytes, peer_subject: str) -> None:
        self.sock = sock
        self._send_aead = AESGCM(send_key)
        self._recv_aead = AESGCM(recv_key)
        self._send_seq = 0
        self._recv_seq = 0
        self.peer_subject = peer_subject

    @staticmethod
    def _nonce(seq: int) -> bytes:
        return b"\x00\x00\x00\x00" + struct.pack(">Q", seq)

    def send_message(self, plaintext: bytes) -> None:
        seq = self._send_seq
        self._send_seq += 1
        aad = struct.pack(">Q", seq)
        ct = self._send_aead.encrypt(self._nonce(seq), plaintext, aad)
        send_frame(self.sock, {"type": "app_data", "seq": seq, "ct": _b64e(ct)})

    def recv_message(self) -> bytes:
        frame = recv_frame(self.sock)
        if frame.get("type") != "app_data":
            raise ValueError(f"Expected app_data frame, got {frame.get('type')!r}")
        seq = frame["seq"]
        if seq != self._recv_seq:
            raise ValueError(f"Sequence mismatch (replay/reorder detected): got {seq}, expected {self._recv_seq}")
        self._recv_seq += 1
        aad = struct.pack(">Q", seq)
        return self._recv_aead.decrypt(self._nonce(seq), _b64d(frame["ct"]), aad)


# ---------------------------------------------------------------------------
# Handshake (Client & Server)
# ---------------------------------------------------------------------------
def client_handshake(
    sock: socket.socket,
    client_sk: mldsa.MLDSA65PrivateKey,
    client_cert: PQCCertificate,
    trusted_ca_pk: mldsa.MLDSA65PublicKey,
) -> tuple[SecureChannel, bytes]:
    # Ephemeral keys for forward secrecy
    c_x_sk = x25519.X25519PrivateKey.generate()
    c_kem_sk = mlkem.MLKEM768PrivateKey.generate()
    client_hello = {
        "type": "client_hello",
        "client_nonce": _b64e(secrets.token_bytes(32)),
        "x25519_pub": _b64e(c_x_sk.public_key().public_bytes_raw()),
        "mlkem768_pub": _b64e(c_kem_sk.public_key().public_bytes_raw()),
        "client_cert": client_cert.to_dict(),
    }
    send_frame(sock, client_hello)

    server_hello = recv_frame(sock)
    if server_hello.get("type") == "alert":
        raise PermissionError(f"Server rejected handshake: {server_hello.get('reason')}")
    if server_hello.get("type") != "server_hello":
        raise ValueError("Expected server_hello")

    # 1. Verify server certificate against trusted ML-DSA-65 Root CA
    server_cert = PQCCertificate.from_dict(server_hello["server_cert"])
    server_id_pk = PQCRootCA.verify_cert(server_cert, trusted_ca_pk, expected_role="server")

    # 2. Recompute handshake transcript hash and verify server signature
    server_hello_unsigned = {k: v for k, v in server_hello.items() if k != "server_sig"}
    transcript_hash = hashlib.sha256(
        _canonical_json(client_hello) + _canonical_json(server_hello_unsigned)
    ).digest()
    server_id_pk.verify(_b64d(server_hello["server_sig"]), b"server-auth|" + transcript_hash)

    # 3. Complete hybrid key exchange (X25519 + ML-KEM-768)
    s_x_pk = x25519.X25519PublicKey.from_public_bytes(_b64d(server_hello["x25519_pub"]))
    classical_ss = c_x_sk.exchange(s_x_pk)
    pqc_ss = c_kem_sk.decapsulate(_b64d(server_hello["mlkem768_ct"]))

    # 4. Prove client identity by signing the exact same transcript hash
    client_sig = client_sk.sign(b"client-auth|" + transcript_hash)
    send_frame(sock, {"type": "client_auth", "client_sig": _b64e(client_sig)})

    c2s, s2c = _derive_channel_keys(classical_ss, pqc_ss, transcript_hash)
    return SecureChannel(sock, send_key=c2s, recv_key=s2c, peer_subject=server_cert.subject), transcript_hash


def server_handshake(
    sock: socket.socket,
    server_sk: mldsa.MLDSA65PrivateKey,
    server_cert: PQCCertificate,
    trusted_ca_pk: mldsa.MLDSA65PublicKey,
) -> tuple[SecureChannel, bytes]:
    client_hello = recv_frame(sock)
    if client_hello.get("type") != "client_hello":
        raise ValueError("Expected client_hello")

    # 1. Verify client certificate (mutual authentication!)
    try:
        client_cert = PQCCertificate.from_dict(client_hello["client_cert"])
        client_id_pk = PQCRootCA.verify_cert(client_cert, trusted_ca_pk, expected_role="client")
    except (InvalidSignature, ValueError, KeyError) as exc:
        send_frame(sock, {"type": "alert", "reason": f"invalid client cert: {exc}"})
        raise PermissionError(f"Rejected untrusted client certificate: {exc}") from exc

    # 2. Generate ephemeral X25519 key & encapsulate to client's ML-KEM-768 key
    s_x_sk = x25519.X25519PrivateKey.generate()
    c_x_pk = x25519.X25519PublicKey.from_public_bytes(_b64d(client_hello["x25519_pub"]))
    classical_ss = s_x_sk.exchange(c_x_pk)

    c_kem_pk = mlkem.MLKEM768PublicKey.from_public_bytes(_b64d(client_hello["mlkem768_pub"]))
    pqc_ss, kem_ct = c_kem_pk.encapsulate()

    server_hello_unsigned = {
        "type": "server_hello",
        "server_nonce": _b64e(secrets.token_bytes(32)),
        "x25519_pub": _b64e(s_x_sk.public_key().public_bytes_raw()),
        "mlkem768_ct": _b64e(kem_ct),
        "server_cert": server_cert.to_dict(),
    }
    transcript_hash = hashlib.sha256(
        _canonical_json(client_hello) + _canonical_json(server_hello_unsigned)
    ).digest()
    server_sig = server_sk.sign(b"server-auth|" + transcript_hash)
    send_frame(sock, {**server_hello_unsigned, "server_sig": _b64e(server_sig)})

    # 3. Verify client's live proof-of-possession signature over transcript_hash
    client_auth = recv_frame(sock)
    if client_auth.get("type") != "client_auth":
        raise ValueError("Expected client_auth")
    client_id_pk.verify(_b64d(client_auth["client_sig"]), b"client-auth|" + transcript_hash)

    c2s, s2c = _derive_channel_keys(classical_ss, pqc_ss, transcript_hash)
    return SecureChannel(sock, send_key=s2c, recv_key=c2s, peer_subject=client_cert.subject), transcript_hash


# ---------------------------------------------------------------------------
# Demo & Interactive Modes
# ---------------------------------------------------------------------------
def run_demo() -> dict[str, object]:
    print("=" * 72)
    print("LAB 10: Mini Quantum-Safe mTLS Chat (X25519 + ML-KEM-768 + ML-DSA-65)")
    print("=" * 72)

    ca = PQCRootCA()
    server_sk, server_cert = ca.issue("chat.pqc.local", role="server")
    client_sk, client_cert = ca.issue("alice@pqc.local", role="client")

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    port = listener.getsockname()[1]

    server_transcript: list[bytes] = []
    server_received: list[str] = []
    server_errors: list[str] = []

    def server_worker() -> None:
        # Handle legitimate client
        conn, _ = listener.accept()
        with conn:
            ch, th = server_handshake(conn, server_sk, server_cert, ca.public_key)
            server_transcript.append(th)
            msg = ch.recv_message().decode("utf-8")
            server_received.append(msg)
            ch.send_message(f"ACK from {server_cert.subject}: '{msg}'".encode("utf-8"))

        # Handle untrusted rogue client (expect rejection!)
        conn2, _ = listener.accept()
        with conn2:
            try:
                server_handshake(conn2, server_sk, server_cert, ca.public_key)
            except PermissionError as exc:
                server_errors.append(str(exc))

    thread = threading.Thread(target=server_worker, daemon=True)
    thread.start()

    # 1. Legitimate client connects
    with socket.create_connection(("127.0.0.1", port), timeout=5) as c_sock:
        ch, client_th = client_handshake(c_sock, client_sk, client_cert, ca.public_key)
        greeting = "Hello server — secured with X25519 + ML-KEM-768 + ML-DSA-65!"
        ch.send_message(greeting.encode("utf-8"))
        reply = ch.recv_message().decode("utf-8")

    # 2. Rogue client with cert from an untrusted CA attempts handshake
    rogue_ca = PQCRootCA("Rogue-CA")
    rogue_sk, rogue_cert = rogue_ca.issue("eve@attacker.local", role="client")
    rogue_rejected = False
    with socket.create_connection(("127.0.0.1", port), timeout=5) as r_sock:
        try:
            client_handshake(r_sock, rogue_sk, rogue_cert, ca.public_key)
        except PermissionError:
            rogue_rejected = True

    thread.join(timeout=5)
    listener.close()

    print(f"\n[1] Mutual auth OK: server='{server_cert.subject}' <-> client='{client_cert.subject}'")
    print(f"    Transcript hash match: {client_th == server_transcript[0]} ({client_th.hex()[:24]}...)")
    print(f"\n[2] Encrypted chat over 127.0.0.1:{port}:")
    print(f"    Client -> Server: {server_received[0]}")
    print(f"    Server -> Client: {reply}")
    print(f"\n[3] Security Test (Rogue ML-DSA-65 CA cert):")
    print(f"    Server rejected untrusted client? {rogue_rejected} ({bool(server_errors)})")
    print()

    return {
        "transcript_match": client_th == server_transcript[0],
        "server_received": server_received[0],
        "client_received": reply,
        "rogue_rejected": rogue_rejected,
    }


def _load_or_create_demo_pki(certs_dir: Path) -> tuple[mldsa.MLDSA65PublicKey, mldsa.MLDSA65PrivateKey, PQCCertificate, mldsa.MLDSA65PrivateKey, PQCCertificate]:
    """Load or generate a shared ML-DSA-65 Root CA + server/client certs for two-terminal chat."""
    ca_pub_path = certs_dir / "ca_pub.bin"
    srv_path = certs_dir / "server.json"
    cli_path = certs_dir / "client.json"

    if not (ca_pub_path.exists() and srv_path.exists() and cli_path.exists()):
        certs_dir.mkdir(parents=True, exist_ok=True)
        ca = PQCRootCA()
        s_sk, s_cert = ca.issue("chat.pqc.local", role="server")
        c_sk, c_cert = ca.issue("alice@pqc.local", role="client")
        ca_pub_path.write_bytes(ca.public_key.public_bytes_raw())
        srv_path.write_text(json.dumps({
            "private_key": _b64e(s_sk.private_bytes_raw()),
            "cert": s_cert.to_dict(),
        }), encoding="utf-8")
        cli_path.write_text(json.dumps({
            "private_key": _b64e(c_sk.private_bytes_raw()),
            "cert": c_cert.to_dict(),
        }), encoding="utf-8")

    ca_pub = mldsa.MLDSA65PublicKey.from_public_bytes(ca_pub_path.read_bytes())
    srv_data = json.loads(srv_path.read_text(encoding="utf-8"))
    cli_data = json.loads(cli_path.read_text(encoding="utf-8"))
    s_sk = mldsa.MLDSA65PrivateKey.from_private_bytes(_b64d(srv_data["private_key"]))
    c_sk = mldsa.MLDSA65PrivateKey.from_private_bytes(_b64d(cli_data["private_key"]))
    return ca_pub, s_sk, PQCCertificate.from_dict(srv_data["cert"]), c_sk, PQCCertificate.from_dict(cli_data["cert"])


def run_interactive_server(port: int, certs_dir: Path) -> None:
    ca_pub, server_sk, server_cert, _, _ = _load_or_create_demo_pki(certs_dir)
    print(f"Server listening on 127.0.0.1:{port} (using PKI in {certs_dir})")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port))
        srv.listen(1)
        conn, addr = srv.accept()
        with conn:
            ch, _ = server_handshake(conn, server_sk, server_cert, ca_pub)
            print(f"Connected to {ch.peer_subject} from {addr}")
            while True:
                data = ch.recv_message()
                print(f"[{ch.peer_subject}] {data.decode('utf-8')}")
                ch.send_message(b"echo: " + data)


def run_interactive_client(host: str, port: int, certs_dir: Path) -> None:
    ca_pub, _, _, client_sk, client_cert = _load_or_create_demo_pki(certs_dir)
    print(f"Connecting to {host}:{port} (using PKI in {certs_dir}) ...")
    with socket.create_connection((host, port), timeout=10) as sock:
        ch, _ = client_handshake(sock, client_sk, client_cert, ca_pub)
        print(f"Secure mTLS session established with {ch.peer_subject}")
        while True:
            text = input("> ")
            if not text:
                break
            ch.send_message(text.encode("utf-8"))
            print(f"< {ch.recv_message().decode('utf-8')}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Mini Quantum-Safe mTLS Chat")
    parser.add_argument("--mode", choices=["demo", "server", "client"], default="demo")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--certs-dir", default=".pqc_demo_certs")
    args = parser.parse_args()

    if args.mode == "demo":
        run_demo()
    elif args.mode == "server":
        run_interactive_server(args.port, Path(args.certs_dir))
    else:
        run_interactive_client(args.host, args.port, Path(args.certs_dir))


if __name__ == "__main__":
    main()
