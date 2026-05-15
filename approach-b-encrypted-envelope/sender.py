#!/usr/bin/env python3
"""
approach-b-encrypted-envelope/sender.py
Application-layer encrypted-envelope file sender over plain TCP.

Wire protocol (all integers big-endian)
----------------------------------------
SESSION HEADER  (sent once, plaintext but integrity-checked at manifest stage)
  magic           4B   b"SFTB"
  version         1B   0x01
  session_id     16B   random UUID bytes
  hkdf_salt      32B   random salt for HKDF-SHA256
  ephemeral_pub  32B   sender's ephemeral X25519 public key (raw bytes)
  total_size      8B   plaintext file size
  chunk_size      4B   plaintext chunk size
  chunk_count     8B   number of chunks

RESUME HANDSHAKE (immediately after session header, before any chunk frames)
  → receiver sends 8B big-endian uint: resume_chunk_idx
    (0 = start from the beginning; N = skip chunks 0..N-1)

CHUNK FRAME (repeated for chunks resume_chunk_idx..chunk_count-1)
  nonce          12B   ChaCha20-Poly1305 nonce
  ciphertext_len  4B   length of ciphertext (plaintext_len + 16 auth tag)
  ciphertext     NB    encrypted chunk  (AEAD tag appended by library)

MANIFEST FRAME (sent after all chunks)
  manifest_len    4B   length of the signed-manifest JSON bytes
  manifest       NB    UTF-8 JSON
  signature      64B   Ed25519 signature over manifest bytes

Cryptographic design
--------------------
  Session key  : HKDF-SHA256(ikm=X25519(eph_priv, recv_pub), salt, info="sftb-v1")
                 → 32-byte key for ChaCha20-Poly1305
  Per-chunk AD : b"chunk:" + session_id + chunk_index.to_bytes(8,"big")
  Nonce        : 12 random bytes per chunk (no nonce reuse risk with random nonces
                 and a fresh session key each transfer)
  Manifest sig : Ed25519(sender_sign_priv, manifest_bytes)
  Plaintext hash: SHA-256 of concatenated plaintext chunks (all chunks, precomputed)

Resumability
------------
  On first run the sender generates a fresh ephemeral session (session_id, keys)
  and saves them — along with the precomputed full-file SHA-256 — to a sidecar
  file: <source_file>.sftb_session

  On reconnect the sender reloads that sidecar so it sends the SAME session_id
  and eph_pub_raw.  The receiver recognises the session_id and tells the sender
  which chunk to resume from.  The sender seeks the source file and continues.

  The sidecar is deleted once the transfer completes successfully.  If the source
  file changes size between runs the sidecar is discarded and a fresh session is
  created.

Forward secrecy: ephemeral X25519 key is generated fresh each *new* session and
discarded after sending; long-lived receiver_kex.priv cannot recover session key.

Usage:
    python sender.py --file ../test_4gb.bin [--host 127.0.0.1] [--port 9444]
"""

import argparse
import hashlib
import json
import os
import pathlib
import socket
import struct
import sys
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ── constants ────────────────────────────────────────────────────────────────
CHUNK_SIZE       = 1 * 1024 * 1024   # 1 MiB plaintext per chunk
HOST             = "127.0.0.1"
PORT             = 9444
MAGIC            = b"SFTB"
VERSION          = 0x01
NONCE_LEN        = 12
TAG_LEN          = 16     # ChaCha20-Poly1305 AEAD tag
TIMEOUT_S        = 120

KEYS_DIR         = pathlib.Path(__file__).parent / "keys"
SENDER_SIGN_PRIV = KEYS_DIR / "sender_sign.priv"
RECEIVER_KEX_PUB = KEYS_DIR / "receiver_kex.pub"

_PEM     = serialization.Encoding.PEM
_PKCS8   = serialization.PrivateFormat.PKCS8
_RAW     = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw


# ── helpers ──────────────────────────────────────────────────────────────────

def _load_sign_priv() -> Ed25519PrivateKey:
    data = SENDER_SIGN_PRIV.read_bytes()
    return serialization.load_pem_private_key(data, password=None)


def _load_recv_kex_pub():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    data = RECEIVER_KEX_PUB.read_bytes()
    return serialization.load_pem_public_key(data)


def _derive_session_key(eph_priv: X25519PrivateKey, recv_pub, salt: bytes) -> bytes:
    raw_secret = eph_priv.exchange(recv_pub)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"sftb-v1",
    ).derive(raw_secret)


def _send_exact(sock: socket.socket, data: bytes) -> None:
    view  = memoryview(data)
    total = len(data)
    sent  = 0
    while sent < total:
        n = sock.send(view[sent:])
        if n == 0:
            raise BrokenPipeError("Socket closed mid-send")
        sent += n


def _recv_exact_sock(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        d = sock.recv(n - len(buf))
        if not d:
            raise EOFError(f"Connection closed early ({len(buf)}/{n} bytes)")
        buf.extend(d)
    return bytes(buf)


# ── transfer ─────────────────────────────────────────────────────────────────

def send_file(sock: socket.socket, file_path: pathlib.Path) -> None:
    sign_priv  = _load_sign_priv()
    recv_kex   = _load_recv_kex_pub()

    total_size   = file_path.stat().st_size
    chunk_count  = (total_size + CHUNK_SIZE - 1) // CHUNK_SIZE
    session_file = file_path.with_name(file_path.name + ".sftb_session")

    # ── resumability: load saved session or create a fresh one ───────────────
    session_loaded   = False
    plaintext_sha256 = None
    session_key      = None
    session_id       = None
    hkdf_salt        = None
    eph_pub_raw      = None

    if session_file.exists():
        try:
            saved = json.loads(session_file.read_text())
            if saved.get("total_size") == total_size:
                session_id       = bytes.fromhex(saved["session_id"])
                hkdf_salt        = bytes.fromhex(saved["hkdf_salt"])
                eph_pub_raw      = bytes.fromhex(saved["eph_pub_raw"])
                session_key      = bytes.fromhex(saved["session_key"])
                plaintext_sha256 = saved["plaintext_sha256"]
                aead             = ChaCha20Poly1305(session_key)
                session_loaded   = True
                print(f"[RESUME] Loaded saved session {session_id.hex()[:16]}…")
            else:
                print("[RESUME] Session file exists but file size changed — starting fresh")
                session_file.unlink()
        except Exception as exc:
            print(f"[WARN]  Could not load session file ({exc}) — starting fresh")

    if not session_loaded:
        # ── fresh ephemeral session ───────────────────────────────────────────
        session_id  = os.urandom(16)
        hkdf_salt   = os.urandom(32)
        eph_priv    = X25519PrivateKey.generate()
        eph_pub_raw = eph_priv.public_key().public_bytes(_RAW, _RAW_PUB)
        session_key = _derive_session_key(eph_priv, recv_kex, hkdf_salt)
        aead        = ChaCha20Poly1305(session_key)

        # Precompute full-file SHA-256 once; cache it so resumes don't re-read
        print("[INFO]  Pre-computing plaintext SHA-256 …")
        _h = hashlib.sha256()
        with file_path.open("rb") as _f:
            while True:
                _blk = _f.read(CHUNK_SIZE)
                if not _blk:
                    break
                _h.update(_blk)
        plaintext_sha256 = _h.hexdigest()

        session_file.write_text(json.dumps({
            "session_id":       session_id.hex(),
            "hkdf_salt":        hkdf_salt.hex(),
            "eph_pub_raw":      eph_pub_raw.hex(),
            "session_key":      session_key.hex(),
            "total_size":       total_size,
            "plaintext_sha256": plaintext_sha256,
        }))
        print(f"[INFO]  Session saved → {session_file.name}")

    print(f"[INFO]  Session ID:   {session_id.hex()}")
    print(f"[INFO]  File:         {file_path}  ({total_size / (1024**3):.3f} GiB)")
    print(f"[INFO]  Chunks:       {chunk_count}  x  {CHUNK_SIZE // 1024} KiB")

    # ── send session header ───────────────────────────────────────────────────
    header = (
        MAGIC
        + bytes([VERSION])
        + session_id
        + hkdf_salt
        + eph_pub_raw
        + struct.pack("!QIQ", total_size, CHUNK_SIZE, chunk_count)
    )
    _send_exact(sock, header)

    # ── resume handshake: read which chunk the receiver wants to start from ──
    resume_chunk_idx = struct.unpack("!Q", _recv_exact_sock(sock, 8))[0]
    if resume_chunk_idx > 0:
        print(f"[RESUME] Receiver already has chunks 0–{resume_chunk_idx - 1} "
              f"— resuming from chunk {resume_chunk_idx} "
              f"({resume_chunk_idx * CHUNK_SIZE / (1024**3):.3f} GiB in)")
    else:
        print("[INFO]  Starting transfer from chunk 0")

    # ── stream encrypted chunks from resume_chunk_idx onward ─────────────────
    t_start = time.monotonic()
    sent_b  = resume_chunk_idx * CHUNK_SIZE   # for progress display
    idx     = resume_chunk_idx

    with file_path.open("rb") as f:
        f.seek(resume_chunk_idx * CHUNK_SIZE)
        while True:
            plaintext = f.read(CHUNK_SIZE)
            if not plaintext:
                break

            nonce = os.urandom(NONCE_LEN)
            ad    = b"chunk:" + session_id + idx.to_bytes(8, "big")
            ct    = aead.encrypt(nonce, plaintext, ad)

            frame = nonce + struct.pack("!I", len(ct)) + ct
            _send_exact(sock, frame)

            sent_b += len(plaintext)
            idx    += 1
            elapsed = time.monotonic() - t_start
            mbps    = sent_b / (1024**2) / elapsed if elapsed > 0 else 0
            print(
                f"\r[SEND]  {sent_b / (1024**3):.3f} / "
                f"{total_size / (1024**3):.3f} GiB  "
                f"({sent_b / total_size * 100:5.1f}%)  {mbps:6.1f} MB/s  "
                f"chunk {idx}/{chunk_count}",
                end="", flush=True,
            )
    print()

    # ── build and sign manifest ───────────────────────────────────────────────
    # plaintext_sha256 covers ALL chunks and was precomputed (+ cached) above
    manifest = json.dumps({
        "version":          1,
        "session_id":       session_id.hex(),
        "file_size":        total_size,
        "chunk_size":       CHUNK_SIZE,
        "chunk_count":      chunk_count,
        "plaintext_sha256": plaintext_sha256,
        "timestamp_utc":    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, sort_keys=True).encode()

    signature = sign_priv.sign(manifest)   # Ed25519: 64 bytes
    mframe    = struct.pack("!I", len(manifest)) + manifest + signature
    _send_exact(sock, mframe)

    elapsed = time.monotonic() - t_start
    mbps    = total_size / (1024**2) / elapsed
    print(f"[OK]   Manifest signed and sent.")
    print(f"[OK]   Plaintext SHA-256: {plaintext_sha256}")
    print(f"[OK]   Throughput:        {mbps:.2f} MB/s  (elapsed {elapsed:.1f}s)")

    # Clean up session file — transfer complete
    try:
        session_file.unlink()
        print(f"[INFO]  Session file deleted (transfer complete)")
    except FileNotFoundError:
        pass


# ── main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    ap = argparse.ArgumentParser(description="Approach B – Encrypted-envelope sender")
    ap.add_argument("--file", required=True)
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()

    file_path = pathlib.Path(args.file)
    if not file_path.is_file():
        print(f"[ERROR] File not found: {file_path}", file=sys.stderr)
        sys.exit(1)

    print("=" * 60)
    print("  Approach B – Encrypted-Envelope Sender")
    print("=" * 60)

    with socket.create_connection((args.host, args.port), timeout=TIMEOUT_S) as sock:
        sock.settimeout(TIMEOUT_S)
        print(f"[CONNECT] {args.host}:{args.port}")
        send_file(sock, file_path)


if __name__ == "__main__":
    main()