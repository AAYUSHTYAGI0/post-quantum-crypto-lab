# 07 — Mini Quantum-Safe mTLS Chat Protocol

[Lab 10](../labs/10_pqc_tls_chat.py) implements a real, runnable **TLS-style mutual-authentication chat** over local TCP sockets (`127.0.0.1`) combining **three NIST-standardized security properties**:

1. **Mutual Authentication (`ML-DSA-65`, FIPS 204):** Both the server *and* the client present JSON certificates signed by a Post-Quantum Root CA. Neither side trusts the other without a valid `ML-DSA-65` signature over the certificate *and* a live signature over the handshake transcript.
2. **Quantum-Resistant Forward Secrecy (`X25519 + ML-KEM-768`, FIPS 203):** Both sides generate fresh **ephemeral** keys per connection. Even if long-term `ML-DSA-65` identity keys are stolen later, past recorded conversations cannot be decrypted!
3. **Key Confirmation & Replay Protection (`HKDF-SHA256` + `AES-256-GCM`):**
   - Handshake transcript is hashed with `SHA-256` and bound into both `ML-DSA-65` signatures and `HKDF-SHA256` key derivation (preventing downgrade/MITM attacks).
   - Separate keys are derived for `client → server` and `server → client` traffic.
   - Each encrypted frame uses a unique counter-based nonce and binds the sequence number as Additional Authenticated Data (AAD), blocking tampering and replay/reordering.

---

## Handshake Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (ML-DSA-65 cert)
    participant S as Server (ML-DSA-65 cert)

    Note over C,S: Both trust the ML-DSA-65 Root CA
    C->>S: ClientHello (client_nonce, ephemeral X25519 pub, ephemeral ML-KEM-768 pub, client_cert)
    Note over S: 1. Verify client_cert using Root CA (ML-DSA-65)<br/>2. Generate ephemeral X25519 key<br/>3. Encapsulate to client's ML-KEM-768 pub -> (pqc_ss, kem_ct)
    S->>C: ServerHello (server_nonce, server X25519 pub, kem_ct, server_cert, server_sig)
    Note over S: server_sig = ML-DSA-65.sign(transcript_hash)
    Note over C: 1. Verify server_cert using Root CA<br/>2. Verify server_sig over transcript_hash<br/>3. Compute classical_ss = X25519(c_sk, s_pk)<br/>4. Decapsulate kem_ct -> pqc_ss<br/>5. Derive directional AES-256-GCM keys via HKDF-SHA256
    C->>S: ClientAuth (client_sig = ML-DSA-65.sign(transcript_hash))
    Note over S: Verify client_sig over transcript_hash<br/>Derive identical AES-256-GCM keys
    Note over C,S: Encrypted Bidirectional Chat (AES-256-GCM + seq counter)
```

---

## Running Lab 10

### Automated Local Demo (Server + Client + Security Rejection Test)
```bash
python3 labs/10_pqc_tls_chat.py --mode demo
```

### Interactive Two-Terminal Chat
Terminal 1 (Server):
```bash
python3 labs/10_pqc_tls_chat.py --mode server --port 9443
```
Terminal 2 (Client):
```bash
python3 labs/10_pqc_tls_chat.py --mode client --host 127.0.0.1 --port 9443
```

> **Note:** Real-world TLS 1.3 adds standardized X.509 certificate parsing, revocation checks, key updates, and audited constant-time framing. This lab strips away X.509/ASN.1 boilerplate so you can read the entire quantum-safe handshake end to end in ~250 lines of Python!
