#!/usr/bin/env python3
"""
approach-a-tls-mtls/sender.py
Mutual-TLS streaming file sender.

Security properties
-------------------
Confidentiality : TLS 1.2+ AEAD cipher suite (AES-GCM or ChaCha20-Poly1305)
Integrity       : TLS record integrity  +  pre-computed SHA-256 sent in header
Authenticity    : mutual TLS – presents client cert signed by the shared demo CA
Availability    : streaming chunks, CHUNK_SIZE configurable, timeout, retry hint

Resumability
------------
  After sending the header the sender reads an 8-byte big-endian offset from
  the receiver (how many bytes it already has on disk).  The sender seeks to
  that offset and streams the remainder.  A fresh SHA-256 is always sent in the
  header so the receiver can verify the full file after reassembly.

Usage:
    python sender.py --file ../test_4gb.bin [--host 127.0.0.1] [--port 9443]
"""

import argparse
import hashlib
import pathlib
import socket
import ssl
import struct
import sys
import time

# ── constants ────────────────────────────────────────────────────────────────
CHUNK_SIZE   = 1 * 1024 * 1024   # 1 MiB per write – keeps memory use bounded
HOST         = "127.0.0.1"
PORT         = 9443

CERT_DIR     = pathlib.Path(__file__).parent / "certs"
CA_CERT      = CERT_DIR / "ca.crt"
CLIENT_CERT  = CERT_DIR / "client.crt"
CLIENT_KEY   = CERT_DIR / "client.key"

TIMEOUT_S    = 120
HEADER_FMT   = "!QQ32s"        # total_size (8B)  chunk_size (8B)  sha256 (32B)


# ── helpers ──────────────────────────────────────────────────────────────────

def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode     = ssl.CERT_REQUIRED
    ctx.check_hostname  = True
    ctx.load_verify_locations(str(CA_CERT))
    ctx.load_cert_chain(certfile=str(CLIENT_CERT), keyfile=str(CLIENT_KEY))
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    return ctx


def _sha256_of_file(path: pathlib.Path) -> bytes:
    """Compute SHA-256 by streaming the file; avoids reading 4 GB at once."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            blk = f.read(CHUNK_SIZE)
            if not blk:
                break
            h.update(blk)
    return h.digest()


def _recv_exact(conn: ssl.SSLSocket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        d = conn.recv(n - len(buf))
        if not d:
            raise EOFError(f"Connection closed early ({len(buf)}/{n} bytes)")
        buf.extend(d)
    return bytes(buf)


# ── transfer ─────────────────────────────────────────────────────────────────

def send_file(conn: ssl.SSLSocket, file_path: pathlib.Path) -> None:
    total_size = file_path.stat().st_size

    # ── pre-compute hash (streamed) ───────────────────────────────────────────
    print(f"[HASH]  Computing SHA-256 of {file_path} …")
    t0     = time.monotonic()
    sha256 = _sha256_of_file(file_path)
    print(f"[HASH]  {sha256.hex()}  ({time.monotonic()-t0:.1f}s)")

    # ── send header ───────────────────────────────────────────────────────────
    header = struct.pack(HEADER_FMT, total_size, CHUNK_SIZE, sha256)
    conn.sendall(header)
    print(f"[INFO]  File size {total_size / (1024**3):.3f} GiB  "
          f"chunk={CHUNK_SIZE // 1024} KiB")

    # ── resume handshake: read byte offset from receiver ──────────────────────
    resume_offset = struct.unpack("!Q", _recv_exact(conn, 8))[0]
    if resume_offset > 0:
        print(f"[RESUME] Receiver already has {resume_offset / (1024**3):.3f} GiB "
              f"— resuming from byte {resume_offset}")
    else:
        print("[INFO]  Starting transfer from the beginning")

    # ── stream file from resume_offset ────────────────────────────────────────
    sent    = resume_offset
    t_start = time.monotonic()
    with file_path.open("rb") as f:
        f.seek(resume_offset)
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            conn.sendall(chunk)
            sent += len(chunk)
            elapsed = time.monotonic() - t_start
            mbps    = sent / (1024**2) / elapsed if elapsed > 0 else 0
            print(
                f"\r[SEND]  {sent / (1024**3):.3f} / "
                f"{total_size / (1024**3):.3f} GiB  "
                f"({sent/total_size*100:5.1f}%)  {mbps:6.1f} MB/s",
                end="", flush=True,
            )

    print()
    elapsed = time.monotonic() - t_start
    mbps    = (total_size - resume_offset) / (1024**2) / elapsed if elapsed > 0 else 0
    print(f"[OK]   Transfer complete.  {mbps:.2f} MB/s  (elapsed {elapsed:.1f}s)")
    print(f"[OK]   SHA-256 sent: {sha256.hex()}")

    # Wait for receiver ACK before closing so TLS buffer drains fully
    print(f"[INFO] Waiting for receiver ACK …")
    try:
        ack = conn.recv(8)
        if ack.startswith(b"OK"):
            print(f"[OK]   Receiver acknowledged and verified.")
        else:
            print(f"[WARN] Unexpected ACK: {ack!r}", file=sys.stderr)
    except Exception:
        pass


# ── main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    ap = argparse.ArgumentParser(description="Approach A – mTLS sender")
    ap.add_argument("--file", required=True, help="Path to file to send")
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()

    file_path = pathlib.Path(args.file)
    if not file_path.is_file():
        print(f"[ERROR] File not found: {file_path}", file=sys.stderr)
        sys.exit(1)

    ctx = _build_ssl_context()

    print("=" * 60)
    print("  Approach A – Mutual-TLS Sender")
    print("=" * 60)
    print(f"[CONNECT] Connecting to {args.host}:{args.port} …")

    with socket.create_connection((args.host, args.port), timeout=TIMEOUT_S) as raw_sock:
        with ctx.wrap_socket(
            raw_sock,
            server_hostname="localhost",
        ) as tls_conn:
            tls_conn.settimeout(TIMEOUT_S)
            peer    = tls_conn.getpeercert()
            peer_cn = dict(x[0] for x in peer.get("subject", []))
            print(f"[AUTH]   Server cert CN={peer_cn.get('commonName','?')}  "
                  f"TLS={tls_conn.version()}  "
                  f"cipher={tls_conn.cipher()[0]}")
            send_file(tls_conn, file_path)


if __name__ == "__main__":
    main()