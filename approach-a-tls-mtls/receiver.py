#!/usr/bin/env python3
"""
approach-a-tls-mtls/receiver.py
Mutual-TLS streaming file receiver.

Security properties
-------------------
Confidentiality : TLS 1.2+ AEAD cipher suite (AES-GCM or ChaCha20-Poly1305)
Integrity       : TLS record integrity  +  end-of-transfer SHA-256 of plaintext
Authenticity    : mutual TLS – client cert signed by the shared demo CA
Availability    : streaming chunks, partial-file staging, fail-closed on any error

Resumability
------------
  The receiver writes incoming data to a deterministic partial file:
    <out>.partial

  On reconnect it checks if that file exists, computes its size as the resume
  offset, re-hashes its content to restore the SHA-256 state, then sends the
  offset (8-byte big-endian) to the sender before appending new data.

  The partial file is renamed to the final output path only after the full
  SHA-256 is verified.  On failure it is quarantined (renamed .QUARANTINE) so
  a subsequent run can detect that no valid partial exists and start fresh.

Usage:
    python receiver.py [--host 127.0.0.1] [--port 9443] [--out received.bin]
"""

import argparse
import hashlib
import os
import pathlib
import socket
import ssl
import struct
import sys
import time

# ── constants ────────────────────────────────────────────────────────────────
CHUNK_SIZE    = 1 * 1024 * 1024
HOST          = "127.0.0.1"
PORT          = 9443
BACKLOG       = 1

CERT_DIR      = pathlib.Path(__file__).parent / "certs"
CA_CERT       = CERT_DIR / "ca.crt"
SERVER_CERT   = CERT_DIR / "server.crt"
SERVER_KEY    = CERT_DIR / "server.key"

TIMEOUT_S     = 120
HEADER_FMT    = "!QQ32s"       # total_size (8B)  chunk_size (8B)  sha256 (32B)
HEADER_SIZE   = struct.calcsize(HEADER_FMT)


# ── helpers ──────────────────────────────────────────────────────────────────

def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version          = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode              = ssl.CERT_REQUIRED
    ctx.load_verify_locations(str(CA_CERT))
    ctx.load_cert_chain(certfile=str(SERVER_CERT), keyfile=str(SERVER_KEY))
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    return ctx


def _recv_exact(conn: ssl.SSLSocket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(min(n - len(buf), CHUNK_SIZE))
        if not chunk:
            raise EOFError(f"Connection closed early (got {len(buf)}/{n} bytes)")
        buf.extend(chunk)
    return bytes(buf)


def _quarantine(path: pathlib.Path) -> None:
    q = path.with_suffix(".QUARANTINE")
    try:
        path.rename(q)
        print(f"[QUARANTINE] Partial/corrupt file moved to {q}")
    except FileNotFoundError:
        pass


# ── transfer ─────────────────────────────────────────────────────────────────

def receive_file(conn: ssl.SSLSocket, out_path: pathlib.Path) -> None:
    # ── parse header ──────────────────────────────────────────────────────────
    raw_header = _recv_exact(conn, HEADER_SIZE)
    total_size, sender_chunk_size, expected_sha256 = struct.unpack(HEADER_FMT, raw_header)
    print(f"[INFO] Expecting {total_size / (1024**3):.3f} GiB  "
          f"chunk={sender_chunk_size // 1024} KiB  "
          f"SHA-256={expected_sha256.hex()[:16]}…")

    # ── resumability: check for existing partial file ─────────────────────────
    partial_path  = out_path.with_name(out_path.name + ".partial")
    resume_offset = 0

    if partial_path.exists():
        resume_offset = partial_path.stat().st_size
        if resume_offset >= total_size:
            # Stale or already-complete partial — start over
            print(f"[RESUME] Partial file is >= total size, discarding and starting fresh")
            resume_offset = 0
            partial_path.unlink()
        else:
            print(f"[RESUME] Found partial file: {partial_path}  "
                  f"({resume_offset / (1024**3):.3f} GiB already received)")

    # ── send resume offset to sender ──────────────────────────────────────────
    conn.sendall(struct.pack("!Q", resume_offset))

    # ── prime hasher over already-written bytes ───────────────────────────────
    hasher = hashlib.sha256()
    if resume_offset > 0:
        print("[RESUME] Re-hashing existing partial data …")
        with partial_path.open("rb") as _pf:
            while True:
                _blk = _pf.read(CHUNK_SIZE)
                if not _blk:
                    break
                hasher.update(_blk)

    received = resume_offset
    t_start  = time.monotonic()
    print(f"[INFO] Writing to partial file: {partial_path}")

    try:
        with partial_path.open("ab" if resume_offset > 0 else "wb") as fout:
            while received < total_size:
                want  = min(sender_chunk_size, total_size - received)
                chunk = _recv_exact(conn, want)
                fout.write(chunk)
                hasher.update(chunk)
                received += len(chunk)

                pct     = received / total_size * 100
                elapsed = time.monotonic() - t_start
                mbps    = received / (1024**2) / elapsed if elapsed > 0 else 0
                print(
                    f"\r[RECV]  {received / (1024**3):.3f} / "
                    f"{total_size / (1024**3):.3f} GiB  "
                    f"({pct:5.1f}%)  {mbps:6.1f} MB/s",
                    end="", flush=True,
                )
        print()

        # ── integrity check ───────────────────────────────────────────────────
        actual_sha256 = hasher.digest()
        if received != total_size:
            raise ValueError(
                f"Size mismatch: expected {total_size}, received {received}"
            )
        if actual_sha256 != expected_sha256:
            raise ValueError(
                f"SHA-256 MISMATCH!\n"
                f"  expected : {expected_sha256.hex()}\n"
                f"  actual   : {actual_sha256.hex()}"
            )

        # ── promote partial → final ───────────────────────────────────────────
        elapsed = time.monotonic() - t_start
        mbps    = (total_size - resume_offset) / (1024**2) / elapsed if elapsed > 0 else 0
        partial_path.rename(out_path)
        print(f"[OK]  SHA-256 verified: {actual_sha256.hex()}")
        print(f"[OK]  File saved to:    {out_path}")
        print(f"[OK]  Throughput:       {mbps:.2f} MB/s  (elapsed {elapsed:.1f}s)")

        try:
            conn.sendall(b"OK\r\n")
        except Exception:
            pass

    except Exception as exc:
        print(f"\n[ERROR] Transfer failed: {exc}", file=sys.stderr)
        _quarantine(partial_path)
        sys.exit(1)


# ── main loop ─────────────────────────────────────────────────────────────────

def main() -> None:
    ap = argparse.ArgumentParser(description="Approach A – mTLS receiver")
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--out",  default="received_a.bin",
                    help="Destination file path")
    args = ap.parse_args()

    out_path = pathlib.Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    ctx = _build_ssl_context()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw_sock:
        raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw_sock.bind((args.host, args.port))
        raw_sock.listen(BACKLOG)
        print("=" * 60)
        print("  Approach A – Mutual-TLS Receiver")
        print("=" * 60)
        print(f"[LISTEN] {args.host}:{args.port}  (TLS 1.2+, mutual auth)")
        print(f"[CERT]   server={SERVER_CERT.name}  ca={CA_CERT.name}")

        conn_raw, addr = raw_sock.accept()
        print(f"[CONNECT] Incoming from {addr}")

        with ctx.wrap_socket(conn_raw, server_side=True) as tls_conn:
            tls_conn.settimeout(TIMEOUT_S)
            peer    = tls_conn.getpeercert()
            peer_cn = dict(x[0] for x in peer.get("subject", []))
            print(f"[AUTH]   Client cert CN={peer_cn.get('commonName','?')}  "
                  f"TLS={tls_conn.version()}  "
                  f"cipher={tls_conn.cipher()[0]}")
            receive_file(tls_conn, out_path)


if __name__ == "__main__":
    main()