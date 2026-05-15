# CMPE-272 Final – Secure 4 GB File Transfer

Two architecturally distinct implementations of CIAA-compliant file transfer over TCP.

| | Approach A | Approach B |
|---|---|---|
| **Dir** | `approach-a-tls-mtls/` | `approach-b-encrypted-envelope/` |
| **Security layer** | Transport (TLS 1.2+) | Application (AEAD envelope over plain TCP) |
| **Key exchange** | X.509 mutual-TLS (ECDHE) | Ephemeral X25519 + HKDF-SHA256 |
| **Cipher** | `ECDHE+AESGCM` or `ECDHE+CHACHA20` (negotiated by TLS) | ChaCha20-Poly1305 (fixed) |
| **Authenticity** | Mutual X.509 certificate validation | Ed25519 signed manifest |
| **Port** | 9443 | 9444 |

---

## Prerequisites

Python 3.9+ is required. Install the single dependency:

```bash
pip install -r requirements.txt
```

`requirements.txt` contains:

```
cryptography>=41.0
```

---

## Generate the 4 GB test file

```bash
# Linux / macOS
dd if=/dev/urandom of=test_4gb.bin bs=1M count=4096

# Cross-platform Python (zero bytes – faster to generate)
python -c "open('test_4gb.bin','wb').write(b'\x00'*4*1024*1024*1024)"
```

Generate the file **once** at the repo root; both approaches reference it via `--file ../test_4gb.bin` from their sub-directories.

---

## Approach A – Mutual-TLS Streaming

### One-time setup (generate certs)

```bash
cd approach-a-tls-mtls
pip install cryptography   # already done if you ran the top-level pip install
python make_certs.py
```

Output in `certs/`: `ca.{crt,key}`, `server.{crt,key}`, `client.{crt,key}`.  
Certs are valid for **1 day** (demo only). Re-run `make_certs.py` if they expire.

### Run

Open two terminals from the repo root:

**Terminal 1 – receiver (start first):**

```bash
cd approach-a-tls-mtls
python receiver.py
```

Expected output:

```
============================================================
  Approach A – Mutual-TLS Receiver
============================================================
[LISTEN] 127.0.0.1:9443  (TLS 1.2+, mutual auth)
[CERT]   server=server.crt  ca=ca.crt
```

**Terminal 2 – sender:**

```bash
cd approach-a-tls-mtls
python sender.py --file ../test_4gb.bin
```

Expected output:

```
============================================================
  Approach A – Mutual-TLS Sender
============================================================
[CONNECT] Connecting to 127.0.0.1:9443 …
[AUTH]   Server cert CN=receiver.local  TLS=TLSv1.3  cipher=TLS_AES_256_GCM_SHA384
[HASH]  Computing SHA-256 of ../test_4gb.bin …
[HASH]  <hex>  (12.3s)
[INFO]  Starting transfer from the beginning
[SEND]  4.000 / 4.000 GiB  (100.0%)  820.4 MB/s
[OK]   Transfer complete.  820.40 MB/s  (elapsed 5.0s)
[OK]   SHA-256 sent: <hex>
[OK]   Receiver acknowledged and verified.
```

### Verify integrity

```bash
python ../common/hash_file.py ../test_4gb.bin received_a.bin
```

Output should end with `[MATCH]  Hashes are identical – transfer integrity confirmed.`

### Optional flags

```
sender.py   --file <path>  --host <ip>  --port <int>
receiver.py                --host <ip>  --port <int>  --out <path>
```

---

## Approach B – Application-Layer Encrypted Envelope

### One-time setup (generate keys)

```bash
cd approach-b-encrypted-envelope
python generate_keys.py
```

Output in `keys/`:

| File | Held by | Purpose |
|---|---|---|
| `sender_sign.priv` | Sender only | Ed25519 private signing key |
| `sender_sign.pub` | Receiver | Ed25519 public key (verify manifests) |
| `receiver_kex.priv` | Receiver only | X25519 private key (ECDH) |
| `receiver_kex.pub` | Sender | X25519 public key (encrypt session key) |

Both pairs are pre-generated and committed for grading convenience; regenerate with `python generate_keys.py` for a fresh deployment.

### Run

**Terminal 1 – receiver:**

```bash
cd approach-b-encrypted-envelope
python receiver.py
```

**Terminal 2 – sender:**

```bash
cd approach-b-encrypted-envelope
python sender.py --file ../test_4gb.bin
```

Expected sender output:

```
============================================================
  Approach B – Encrypted-Envelope Sender
============================================================
[CONNECT] 127.0.0.1:9444
[INFO]  Pre-computing plaintext SHA-256 …
[INFO]  Session saved → test_4gb.bin.sftb_session
[INFO]  Session ID:   <hex>
[INFO]  File:         ../test_4gb.bin  (4.000 GiB)
[INFO]  Chunks:       4096  x  1024 KiB
[INFO]  Starting transfer from chunk 0
[SEND]  4.000 / 4.000 GiB  (100.0%)  780.1 MB/s  chunk 4096/4096
[OK]   Manifest signed and sent.
[OK]   Plaintext SHA-256: <hex>
[OK]   Throughput:        780.10 MB/s  (elapsed 5.2s)
[INFO]  Session file deleted (transfer complete)
```

### Verify integrity

```bash
python ../common/hash_file.py ../test_4gb.bin received_b.bin
```

### Optional flags

```
sender.py   --file <path>  --host <ip>  --port <int>
receiver.py                --host <ip>  --port <int>  --out <path>
```

---

## Hash utility (both approaches)

```bash
# Hash one file
python common/hash_file.py test_4gb.bin

# Compare two files automatically
python common/hash_file.py test_4gb.bin approach-a-tls-mtls/received_a.bin
```

Exit 0 on match, 1 on mismatch or file-not-found.

---

## Testing failure paths

### Wrong key / cert (Approach A)

Edit `approach-a-tls-mtls/certs/client.key` (flip one byte) and re-run the sender. The TLS handshake fails at the client-certificate step and the receiver never processes any file bytes.

### Wrong signing key (Approach B)

Run `python generate_keys.py` in a second directory, copy the new `sender_sign.pub` to the receiver's `keys/` but leave the original `sender_sign.priv` with the sender. The receiver will reject the Ed25519 signature with `[ERROR] Ed25519 signature INVALID`.

### Byte tampering in flight

Approach B: intercept a chunk frame and flip any byte. The ChaCha20-Poly1305 AEAD tag check fails immediately → `[ERROR] AEAD authentication FAILED on chunk N` → partial file quarantined.

### Connection drop at 80 %

Kill the sender process mid-transfer. For Approach A, the `.partial` file remains on disk; the receiver exits cleanly (no final file written). Restart both programs: the receiver reports the existing partial size and tells the sender to resume from that byte offset. For Approach B, the `.partial` and `.sftb_resume` sidecars are kept; on reconnect the receiver matches the `session_id` and resumes from the last checkpointed chunk.

---

## Repository layout

```
CMPE-272-final/
├── README.md
├── DESIGN.md
├── AI_NOTES.md
├── requirements.txt
├── common/
│   └── hash_file.py            # Stream-SHA-256 verification utility
├── approach-a-tls-mtls/
│   ├── make_certs.py           # CA + leaf cert generator
│   ├── sender.py
│   ├── receiver.py
│   └── certs/                  # ca, server, client cert + key pairs
└── approach-b-encrypted-envelope/
    ├── generate_keys.py        # Ed25519 + X25519 key generator
    ├── sender.py
    ├── receiver.py
    └── keys/                   # sender_sign.{priv,pub}, receiver_kex.{priv,pub}
```
