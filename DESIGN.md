# DESIGN.md – Secure 4 GB File Transfer

## High-level comparison

| Property | Approach A – Mutual-TLS | Approach B – Encrypted Envelope |
|---|---|---|
| Security layer | Transport (TLS record layer) | Application (custom framing over plain TCP) |
| Key exchange | ECDHE (negotiated by TLS) | Ephemeral X25519 + HKDF-SHA256 |
| Cipher | AES-256-GCM or ChaCha20-Poly1305 (TLS negotiation) | ChaCha20-Poly1305 (fixed) |
| Authenticity | Mutual X.509 certificates | Ed25519 signed manifest |
| Forward secrecy | Yes (ECDHE ephemeral key) | Yes (ephemeral X25519 per session) |
| Resumability | Byte-offset resume via header handshake | Chunk-index resume via session sidecar |

---

## Approach A – Mutual-TLS Streaming

### Architecture (ASCII)

```
Sender                                    Receiver
------                                    --------
make_certs.py → certs/{ca,client,server}.*

[TLS Handshake]
  ClientHello  ─────────────────────────►
               ◄────────  ServerHello
               ◄────────  Certificate (server.crt signed by ca.crt)
               ◄────────  CertificateRequest
  Certificate  ─────────────────────────►  (client.crt signed by ca.crt)
  ClientKeyExchange / Finished ─────────►
               ◄─────────────────────────  Finished
  [Mutual auth complete, TLS record layer active]

[Application Protocol – inside TLS tunnel]
  HEADER (total_size | chunk_size | sha256_plaintext)
         ─────────────────────────────────────────────►
               ◄─────────────────────────────────────  resume_offset (8B)
  CHUNKS (streaming, 1 MiB each)
         ─────────────────────────────────────────────►
               ◄─────────────────────────────────────  "OK\r\n" ACK
```

### Key management

A self-signed CA (`ca.key` / `ca.crt`) is generated locally by `make_certs.py`.  
The CA signs two leaf certificates:

- `server.crt` / `server.key` — held by the receiver
- `client.crt` / `client.key` — held by the sender

Both parties load `ca.crt` as the only trusted root. In production these would be replaced by certs issued from a real PKI; for the demo the CA private key can be discarded after cert generation.

RSA-2048 keys with SHA-256 signatures. Certs expire in 1 day to limit blast radius of test material.

### Chunking and framing

Chunk size: **1 MiB** (1,048,576 bytes). Chosen to keep memory bounded (two 1 MiB buffers in flight at most) while staying large enough that per-chunk overhead is negligible.

```
Application header (once, inside TLS):
  total_size  (8B, big-endian uint64)
  chunk_size  (8B, big-endian uint64)
  sha256      (32B, raw digest of full plaintext)

Resume handshake:
  receiver → sender: resume_offset (8B, big-endian uint64)

Data stream:
  [raw bytes, chunk_size at a time, TLS handles framing and AEAD]
```

TLS itself provides per-record AEAD (AES-GCM or ChaCha20-Poly1305 depending on cipher negotiation). The end-of-transfer SHA-256 of the plaintext provides an additional, end-to-end integrity anchor that survives even if TLS were somehow stripped.

### Exact algorithms

| Parameter | Value |
|---|---|
| TLS minimum version | TLS 1.2 (TLS 1.3 preferred by Python's ssl module) |
| Cipher suite constraint | `ECDHE+AESGCM:ECDHE+CHACHA20` (both are AEAD) |
| Key exchange | ECDHE (curve negotiated by TLS; P-256 or X25519 in practice) |
| Leaf key type | RSA-2048 |
| Cert signature hash | SHA-256 |
| Integrity anchor | SHA-256 of full plaintext, sent in header, re-verified on receipt |
| Chunk size | 1 MiB |

### Threat model – Approach A

| Threat | CIAA | Mechanism |
|---|---|---|
| **Passive eavesdropper** records the TCP stream | Confidentiality | Every byte is inside the TLS record layer, encrypted with an AEAD cipher (AES-GCM or ChaCha20-Poly1305). The session key is derived from an ECDHE exchange; the raw key never appears on the wire. |
| **Active MITM** modifies bytes mid-flight | Integrity | TLS record-layer AEAD tags detect any in-flight modification and cause an immediate handshake failure or decryption error. Additionally, the receiver re-computes SHA-256 over all received plaintext and compares it against the hash sent in the header; any mismatch aborts and quarantines the partial file. |
| **Attacker spoofs sender or receiver** | Authenticity | Mutual TLS: the sender must present `client.crt` and prove possession of `client.key`; the receiver presents `server.crt` and proves possession of `server.key`. Both are verified against the shared `ca.crt`. A wrong or missing cert causes a TLS handshake failure before any application bytes are exchanged. |
| **Replay of an earlier valid transfer** | Integrity / Authenticity | TLS session tickets are session-scoped. A replayed TLS session cannot be reused because the ECDHE key-exchange produces a fresh master secret each time. The plaintext SHA-256 in the header ties integrity verification to this specific transfer's content. |
| **Connection drops at 80 % transferred** | Availability | The receiver writes to `<out>.partial` and never renames it to the final path until SHA-256 is verified. On reconnect, the receiver reports its partial file size as `resume_offset`; the sender seeks to that offset and continues. The partial file is never exposed as the final output. If verification fails after resumption, the partial is quarantined, not silently kept. |
| **Untrusted intermediary / broker** | N/A for Approach A | Approach A is a direct sender-to-receiver channel; no broker is involved. |

---

## Approach B – Application-Layer Encrypted Envelope

### Architecture (ASCII)

```
Out-of-band (once, before transfer):
  generate_keys.py → keys/{sender_sign.priv, sender_sign.pub,
                           receiver_kex.priv, receiver_kex.pub}
  Distribute: sender_sign.pub → receiver
              receiver_kex.pub → sender

Sender                                        Receiver
------                                        --------
eph_priv, eph_pub = X25519.generate()
shared = X25519(eph_priv, receiver_kex.pub)
session_key = HKDF-SHA256(shared, salt, "sftb-v1")

SESSION HEADER (plain TCP)
  magic(4) version(1) session_id(16) hkdf_salt(32)
  eph_pub(32) total_size(8) chunk_size(4) chunk_count(8)
                         ─────────────────────────────────►
                                                           shared = X25519(receiver_kex.priv, eph_pub)
                                                           session_key = HKDF-SHA256(shared, salt, "sftb-v1")
                         ◄─────────────────────────────────  resume_chunk_idx (8B)

For each chunk i = resume_chunk_idx … chunk_count-1:
  nonce = random(12B)
  ad    = "chunk:" || session_id || i.to_bytes(8)
  ct    = ChaCha20-Poly1305.encrypt(session_key, nonce, plaintext, ad)
  CHUNK FRAME: nonce(12) | ciphertext_len(4) | ciphertext(N)
                         ─────────────────────────────────►  decrypt + verify AEAD tag
                                                              write plaintext to .partial
                                                              checkpoint .sftb_resume every 16 chunks

MANIFEST FRAME (after all chunks):
  manifest = JSON{version, session_id, file_size, chunk_size,
                  chunk_count, plaintext_sha256, timestamp_utc}
  signature = Ed25519.sign(sender_sign.priv, manifest)
  FRAME: manifest_len(4) | manifest(N) | signature(64)
                         ─────────────────────────────────►  verify Ed25519 signature
                                                              verify session_id, file_size, SHA-256
                                                              rename .partial → final output
```

### Key management

Four long-lived keys, generated once by `generate_keys.py`:

| File | Algorithm | Purpose | Lives on |
|---|---|---|---|
| `sender_sign.priv` | Ed25519 | Sign the transfer manifest | Sender only |
| `sender_sign.pub` | Ed25519 | Verify manifest signatures | Receiver |
| `receiver_kex.priv` | X25519 | ECDH decryption of session key | Receiver only |
| `receiver_kex.pub` | X25519 | ECDH encryption of session key | Sender |

The session key is **never stored long-term**. It is derived ephemerally at runtime using:

```
session_key = HKDF-SHA256(
    ikm  = X25519(eph_priv_sender, receiver_kex.pub),
    salt = hkdf_salt,          # 32 random bytes, sent in header
    info = b"sftb-v1",
    len  = 32                  # 256 bits for ChaCha20-Poly1305
)
```

The ephemeral `eph_priv` is discarded after the exchange. Compromise of `receiver_kex.priv` at a later date cannot recover any past session key (forward secrecy).

For resumption, the sender saves the session key and session ID to a `<file>.sftb_session` sidecar so it can send the same `eph_pub` and `session_key` on reconnect without regenerating the ephemeral key pair. This sidecar is deleted on successful completion.

### Chunking and framing

Chunk size: **1 MiB** (1,048,576 bytes plaintext). Each chunk becomes an independent AEAD ciphertext with a unique nonce and associated data, so:

- Chunk re-ordering is detected (AD includes chunk index).
- Chunk insertion from another session is detected (AD includes session ID).
- Any byte flip in the ciphertext causes an AEAD tag failure on that chunk.

```
CHUNK FRAME layout:
  nonce          12B   random per-chunk (urandom, negligible collision risk)
  ciphertext_len  4B   big-endian uint32
  ciphertext     NB    plaintext + 16-byte Poly1305 tag

Per-chunk associated data (not encrypted, but authenticated):
  b"chunk:" + session_id (16B) + chunk_index.to_bytes(8, "big")
```

Manifest:

```json
{
  "version": 1,
  "session_id": "<hex>",
  "file_size": 4294967296,
  "chunk_size": 1048576,
  "chunk_count": 4096,
  "plaintext_sha256": "<hex>",
  "timestamp_utc": "2026-05-15T04:00:00Z"
}
```

The manifest is signed with Ed25519 (64-byte deterministic signature). The receiver verifies the signature before accepting any of the manifest's claims.

### Exact algorithms

| Parameter | Value |
|---|---|
| Transport | Plain TCP (application layer provides all security) |
| Session key derivation | HKDF-SHA256, 32-byte output, info=`b"sftb-v1"` |
| Key exchange | Ephemeral X25519 |
| AEAD cipher | ChaCha20-Poly1305 (256-bit key, 96-bit nonce, 128-bit tag) |
| Signing algorithm | Ed25519 (256-bit key, 512-bit signature) |
| Integrity anchor | SHA-256 of full plaintext, embedded in signed manifest |
| Chunk size | 1 MiB |
| Resume checkpoint | Every 16 chunks (~16 MiB) |

### Threat model – Approach B

| Threat | CIAA | Mechanism |
|---|---|---|
| **Passive eavesdropper** records the TCP stream | Confidentiality | All chunk data is ChaCha20-Poly1305 AEAD ciphertext. The session key is derived from an ephemeral X25519 exchange; only `eph_pub` appears on the wire (in the session header), which alone cannot recover the shared secret. The session header (which contains `eph_pub` and `hkdf_salt`) is authenticated by the manifest signature at the end of the transfer. |
| **Active MITM** modifies bytes mid-flight | Integrity | Each chunk frame includes a 12-byte nonce and a 16-byte ChaCha20-Poly1305 AEAD tag. Any modification to the ciphertext causes decryption to throw `InvalidTag`, which aborts the transfer and quarantines the partial file immediately. The manifest additionally carries a SHA-256 of all plaintext, verified after all chunks arrive. |
| **Attacker spoofs sender or receiver** | Authenticity | The receiver has `sender_sign.pub` (Ed25519 public key) pre-distributed out-of-band. After all chunks are received, the receiver verifies the Ed25519 signature over the manifest. A fake sender cannot forge a valid signature without `sender_sign.priv`. The session key is derived from `receiver_kex.priv`, which only the legitimate receiver holds; a fake receiver cannot decrypt chunk data. |
| **Replay of an earlier valid transfer** | Integrity / Authenticity | The manifest contains `session_id` (16 random bytes, fresh per session) and `timestamp_utc`. The receiver cross-checks that the manifest's `session_id` matches the one in the session header it received. A replayed older session would have a different `session_id` and a different ephemeral `eph_pub`, yielding a different session key under which the old ciphertexts would fail AEAD verification. |
| **Connection drops at 80 % transferred** | Availability | The receiver writes decrypted plaintext to `<out>.partial` and persists a `<out>.sftb_resume` JSON sidecar (checkpointed every 16 chunks). On reconnect: if the incoming `session_id` matches the saved one, the receiver sends the last checkpointed chunk index to the sender, which seeks and continues. If `session_id` differs (fresh sender session), the partial is discarded and a full transfer begins. The final file is written only after Ed25519 + SHA-256 verification. |
| **Untrusted intermediary / broker** | Confidentiality / Integrity | Approach B encrypts at the application layer before sending over TCP. If a broker/proxy sits in the middle it sees only ciphertext. It cannot decrypt chunks without the session key (which requires `receiver_kex.priv`). It cannot forge or modify the manifest without `sender_sign.priv`. Broker compromise reveals nothing about plaintext and cannot produce a valid transfer that the receiver will accept. |

---

## Architectural difference between the two approaches

Approach A delegates all cryptographic work to the TLS stack. The application layer only adds a plaintext SHA-256 header for end-to-end integrity (since TLS terminates at the process boundary) and a byte-offset resume handshake. This is the "standard" way to secure a direct TCP channel and is the right choice when both endpoints can hold X.509 certificates.

Approach B builds a complete security envelope at the application layer and carries it over plain TCP. This design is appropriate when TLS termination at an intermediary is unacceptable, when the transport is untrusted or uncontrollable (e.g., an object-storage tier), or when end-to-end encryption must survive proxy hops. The cost is complexity: the application must manage nonces, key derivation, and signature verification that TLS would otherwise handle.

Both approaches achieve equivalent CIAA properties; they differ in where the security boundary sits.
