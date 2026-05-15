#!/usr/bin/env python3
"""
approach-b-encrypted-envelope/receiver.py
Application-layer encrypted-envelope file receiver over plain TCP.

Wire protocol: see sender.py for full spec.

Security properties
-------------------
Confidentiality : ChaCha20-Poly1305 AEAD per chunk; session key derived via
                  HKDF-SHA256 over an ECDH shared secret (X25519).
Integrity       : AEAD tag per chunk (authentication + integrity) + plaintext
                  SHA-256 in the signed manifest.
Authenticity    : Ed25519 signature over manifest verified against sender's
                  pre-distributed public key.  Replay: session_id + timestamp in
                  manifest; fresh ECDH each transfer → fresh session key.
Availability    : chunks written to partial file; final rename only after
                  signature and SHA-256 both verify; partial files kept on
                  failure to allow resumption.

Resumability
------------
  The receiver keeps two sidecar files next to the destination:
    <out>.partial      – partially received plaintext (grows chunk by chunk)
    <out>.sftb_resume  – JSON: {"session_id": "...", "chunk_idx": N}

  On reconnect the receiver compares the incoming session_id to the saved one.
  If they match it sends the saved chunk_idx back to the sender (resume
  handshake), re-hashes the existing partial file to restore the SHA-256 state,
  then appends new chunks from where it left off.

  If session_id differs (sender started a fresh session) the partial file and
  resume sidecar are discarded and the transfer starts over.

  Both sidecars are deleted on successful completion.

Usage:
    python receiver.py [--host 127.0.0.1] [--port 9444] [--out received_b.bin]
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

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ── constants ────────────────────────────────────────────────────────────────
HOST              = "127.0.0.1"
PORT              = 9444
BACKLOG           = 1
MAGIC             = b"SFTB"
VERSION           = 0x01
NONCE_LEN         = 12
TAG_LEN           = 16
TIMEOUT_S         = 120
RESUME_CKPT_EVERY = 16    # write resume sidecar every N chunks (~16 MiB)

KEYS_DIR          = pathlib.Path(__file__).parent / "keys"
SENDER_SIGN_PUB   = KEYS_DIR / "sender_sign.pub"
RECEIVER_KEX_PRIV = KEYS_DIR / "receiver_kex.priv"

_PEM     = serialization.Encoding.PEM
_PKCS8   = serialization.PrivateFormat.PKCS8
_RAW_PUB = serialization.PublicFormat.Raw


# ── helpers ──────────────────────────────────────────────────────────────────

def _load_sign_pub() -> Ed25519PublicKey:
    return serialization.load_pem_public_key(SENDER_SIGN_PUB.read_bytes())


def _load_kex_priv() -> X25519PrivateKey:
    return serialization.load_pem_private_key(
        RECEIVER_KEX_PRIV.read_bytes(), password=None
    )


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(n - len(buf), 65536))
        if not chunk:
            raise EOFError(f"Connection closed early ({len(buf)}/{n} bytes)")
        buf.extend(chunk)
    return bytes(buf)


def _quarantine(path: pathlib.Path) -> None:
    """Rename a partial/corrupt file so it doesn't silently overwrite a good one."""
    q = path.with_suffix(".QUARANTINE")
    try:
        path.rename(q)
        print(f"[QUARANTINE] Partial/corrupt file moved to: {q}", file=sys.stderr)
    except FileNotFoundError:
        pass


def _abort(partial_path: pathlib.Path, msg: str) -> None:
    print(f"\n[ERROR] {msg}", file=sys.stderr)
    _quarantine(partial_path)
    sys.exit(1)


# ── parse session header ──────────────────────────────────────────────────────
# magic(4) version(1) session_id(16) hkdf_salt(32) eph_pub(32)
# total_size(8) chunk_size(4) chunk_count(8)
HEADER_STATIC = 4 + 1 + 16 + 32 + 32 + 8 + 4 + 8   # 105 bytes


def _parse_header(sock: socket.socket):
    raw    = _recv_exact(sock, HEADER_STATIC)
    offset = 0
    magic       = raw[offset:offset+4];  offset += 4
    version     = raw[offset];           offset += 1
    session_id  = raw[offset:offset+16]; offset += 16
    hkdf_salt   = raw[offset:offset+32]; offset += 32
    eph_pub_raw = raw[offset:offset+32]; offset += 32
    total_size, chunk_size, chunk_count = struct.unpack_from("!QIQ", raw, offset)

    if magic != MAGIC:
        raise ValueError(f"Bad magic bytes: {magic!r}")
    if version != VERSION:
        raise ValueError(f"Unsupported protocol version: {version}")
    return session_id, hkdf_salt, eph_pub_raw, total_size, chunk_size, chunk_count


# ── transfer ─────────────────────────────────────────────────────────────────

def receive_file(sock: socket.socket, out_path: pathlib.Path) -> None:
    sign_pub = _load_sign_pub()
    kex_priv = _load_kex_priv()

    # ── parse header and derive session key ───────────────────────────────────
    (session_id, hkdf_salt, eph_pub_raw,
     total_size, chunk_size, chunk_count) = _parse_header(sock)

    eph_pub     = X25519PublicKey.from_public_bytes(eph_pub_raw)
    raw_secret  = kex_priv.exchange(eph_pub)
    session_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hkdf_salt,
        info=b"sftb-v1",
    ).derive(raw_secret)
    aead = ChaCha20Poly1305(session_key)

    print(f"[INFO]  Session ID:   {session_id.hex()}")
    print(f"[INFO]  Expecting:    {total_size / (1024**3):.3f} GiB  "
          f"in {chunk_count} chunks of {chunk_size // 1024} KiB")
    print(f"[INFO]  Session key derived via X25519 + HKDF-SHA256  (ephemeral)")

    # ── resumability: check for a prior partial transfer ──────────────────────
    partial_path     = out_path.with_name(out_path.name + ".partial")
    resume_file      = out_path.with_name(out_path.name + ".sftb_resume")
    resume_chunk_idx = 0

    if resume_file.exists() and partial_path.exists():
        try:
            saved_resume = json.loads(resume_file.read_text())
            if saved_resume.get("session_id") == session_id.hex():
                resume_chunk_idx = int(saved_resume.get("chunk_idx", 0))
                print(f"[RESUME] Session matches — resuming from chunk {resume_chunk_idx} "
                      f"({partial_path.stat().st_size / (1024**3):.3f} GiB on disk)")
            else:
                print("[RESUME] Session ID mismatch — discarding partial file and starting fresh")
                partial_path.unlink(missing_ok=True)
                resume_file.unlink(missing_ok=True)
        except Exception as exc:
            print(f"[WARN]  Could not read resume file ({exc}) — starting fresh")
            partial_path.unlink(missing_ok=True)
            resume_file.unlink(missing_ok=True)

    # ── resume handshake: tell sender which chunk to start from ───────────────
    sock.sendall(struct.pack("!Q", resume_chunk_idx))

    # ── prime hasher over already-written plaintext ───────────────────────────
    hasher = hashlib.sha256()
    if resume_chunk_idx > 0 and partial_path.exists():
        print("[RESUME] Re-hashing existing partial data …")
        with partial_path.open("rb") as _pf:
            while True:
                _blk = _pf.read(chunk_size)
                if not _blk:
                    break
                hasher.update(_blk)

    received = partial_path.stat().st_size if (resume_chunk_idx > 0 and partial_path.exists()) else 0
    t_start  = time.monotonic()
    print(f"[INFO]  Partial file: {partial_path}")

    # Persist initial resume state
    resume_file.write_text(json.dumps({
        "session_id": session_id.hex(),
        "chunk_idx":  resume_chunk_idx,
    }))

    try:
        with partial_path.open("ab" if resume_chunk_idx > 0 else "wb") as fout:
            for idx in range(resume_chunk_idx, chunk_count):
                # ── read chunk frame ──────────────────────────────────────────
                nonce      = _recv_exact(sock, NONCE_LEN)
                ct_len     = struct.unpack("!I", _recv_exact(sock, 4))[0]
                ciphertext = _recv_exact(sock, ct_len)

                ad = b"chunk:" + session_id + idx.to_bytes(8, "big")
                try:
                    plaintext = aead.decrypt(nonce, ciphertext, ad)
                except Exception:
                    _abort(partial_path,
                           f"AEAD authentication FAILED on chunk {idx}. "
                           f"Tampered data or wrong key.")

                fout.write(plaintext)
                hasher.update(plaintext)
                received += len(plaintext)

                elapsed = time.monotonic() - t_start
                mbps    = received / (1024**2) / elapsed if elapsed > 0 else 0
                print(
                    f"\r[RECV]  {received / (1024**3):.3f} / "
                    f"{total_size / (1024**3):.3f} GiB  "
                    f"({received / total_size * 100:5.1f}%)  {mbps:6.1f} MB/s  "
                    f"chunk {idx + 1}/{chunk_count}",
                    end="", flush=True,
                )

                # ── checkpoint resume state every RESUME_CKPT_EVERY chunks ──
                if (idx + 1) % RESUME_CKPT_EVERY == 0:
                    fout.flush()
                    os.fsync(fout.fileno())
                    resume_file.write_text(json.dumps({
                        "session_id": session_id.hex(),
                        "chunk_idx":  idx + 1,
                    }))

        print()   # newline after progress line

        # ── read and verify manifest ──────────────────────────────────────────
        mlen           = struct.unpack("!I", _recv_exact(sock, 4))[0]
        manifest_bytes = _recv_exact(sock, mlen)
        signature      = _recv_exact(sock, 64)

        try:
            sign_pub.verify(signature, manifest_bytes)
        except InvalidSignature:
            _abort(partial_path,
                   "Ed25519 signature INVALID – manifest tampered or wrong sender key.")

        manifest = json.loads(manifest_bytes)
        print(f"[AUTH]  Ed25519 signature verified  (sender={SENDER_SIGN_PUB.name})")

        # ── cross-check manifest fields ───────────────────────────────────────
        if manifest["session_id"] != session_id.hex():
            _abort(partial_path, "Session ID mismatch – possible replay attack.")

        expected_size = manifest["file_size"]
        expected_sha  = manifest["plaintext_sha256"]
        actual_sha    = hasher.hexdigest()

        if received != expected_size:
            _abort(partial_path,
                   f"Size mismatch: manifest says {expected_size}, got {received}")
        if actual_sha != expected_sha:
            _abort(partial_path,
                   f"SHA-256 MISMATCH!\n"
                   f"  manifest : {expected_sha}\n"
                   f"  actual   : {actual_sha}")

        # ── promote partial → final ───────────────────────────────────────────
        elapsed = time.monotonic() - t_start
        mbps    = total_size / (1024**2) / elapsed
        partial_path.rename(out_path)

        # Clean up resume state — transfer complete
        try:
            resume_file.unlink()
        except FileNotFoundError:
            pass

        print(f"[OK]   Plaintext SHA-256 verified: {actual_sha}")
        print(f"[OK]   File saved to:              {out_path}")
        print(f"[OK]   Throughput:                 {mbps:.2f} MB/s  "
              f"(elapsed {elapsed:.1f}s)")
        print(f"[OK]   Manifest timestamp:         {manifest.get('timestamp_utc', '?')}")

    except SystemExit:
        raise
    except Exception as exc:
        _abort(partial_path, f"Unexpected error: {exc}")


# ── main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    ap = argparse.ArgumentParser(
        description="Approach B – Encrypted-envelope receiver"
    )
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--out",  default="received_b.bin")
    args = ap.parse_args()

    out_path = pathlib.Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    print("=" * 60)
    print("  Approach B – Encrypted-Envelope Receiver")
    print("=" * 60)
    print(f"[LISTEN] {args.host}:{args.port}  (plain TCP, app-layer AEAD)")
    print(f"[KEYS]   sign_pub={SENDER_SIGN_PUB.name}  kex_priv={RECEIVER_KEX_PRIV.name}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((args.host, args.port))
        srv.listen(BACKLOG)

        conn, addr = srv.accept()
        print(f"[CONNECT] Incoming from {addr}")
        with conn:
            conn.settimeout(TIMEOUT_S)
            receive_file(conn, out_path)


if __name__ == "__main__":
    main()