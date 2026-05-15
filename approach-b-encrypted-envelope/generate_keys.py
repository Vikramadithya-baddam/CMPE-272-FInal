#!/usr/bin/env python3
"""
approach-b-encrypted-envelope/generate_keys.py
Generate an Ed25519 signing key-pair for the sender and an X25519 key-exchange
key-pair for the receiver.

Key-management model
--------------------
  sender_sign.priv   – Ed25519 private key held ONLY by the sender.
  sender_sign.pub    – Ed25519 public key distributed to the receiver (out-of-band
                       in this demo; in production use a verified channel).
  receiver_kex.priv  – X25519 private key held ONLY by the receiver.
  receiver_kex.pub   – X25519 public key distributed to the sender (same caveat).

Session-key derivation (happens at runtime, not here)
------------------------------------------------------
  1. Sender generates an ephemeral X25519 key-pair for this transfer.
  2. Sender performs DH with receiver_kex.pub  →  raw shared secret.
  3. Sender derives a 256-bit session key via HKDF-SHA256 with a fresh
     random salt (sent in the file header, authenticated).
  4. Receiver mirrors the HKDF with the same ephemeral public key + salt.
  5. Session key is used for ChaCha20-Poly1305 per-chunk AEAD.
  6. Long-lived receiver_kex.priv is never used directly as an AEAD key.

Forward secrecy: if the long-lived receiver private key is later compromised,
past session keys cannot be recomputed because the ephemeral sender key is
discarded after the session.

Usage:
    python generate_keys.py

Outputs (inside ./keys/):
    sender_sign.priv        Ed25519 private key (PEM, unencrypted for demo)
    sender_sign.pub         Ed25519 public key  (PEM)
    receiver_kex.priv       X25519 private key  (PEM, unencrypted for demo)
    receiver_kex.pub        X25519 public key   (PEM)
"""

import pathlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

KEYS_DIR = pathlib.Path(__file__).parent / "keys"
KEYS_DIR.mkdir(exist_ok=True)

_NO_ENCRYPT = serialization.NoEncryption()
_PEM        = serialization.Encoding.PEM
_PKCS8      = serialization.PrivateFormat.PKCS8
_SPKI       = serialization.PublicFormat.SubjectPublicKeyInfo


def _save(name: str, data: bytes, mode: int = 0o600) -> None:
    p = KEYS_DIR / name
    p.write_bytes(data)
    p.chmod(mode)
    print(f"  [key]  {p}")


def main() -> None:
    print("=" * 60)
    print("  Approach B – Key Generator")
    print("=" * 60)

    # ── Ed25519 signing keys (sender) ─────────────────────────────────────────
    print("\n[1/2] Generating sender Ed25519 signing key-pair …")
    sign_priv = Ed25519PrivateKey.generate()
    sign_pub  = sign_priv.public_key()

    _save("sender_sign.priv",
          sign_priv.private_bytes(_PEM, _PKCS8, _NO_ENCRYPT))
    _save("sender_sign.pub",
          sign_pub.public_bytes(_PEM, _SPKI),
          mode=0o644)

    # ── X25519 key-exchange keys (receiver) ───────────────────────────────────
    print("\n[2/2] Generating receiver X25519 key-exchange key-pair …")
    kex_priv = X25519PrivateKey.generate()
    kex_pub  = kex_priv.public_key()

    _save("receiver_kex.priv",
          kex_priv.private_bytes(_PEM, _PKCS8, _NO_ENCRYPT))
    _save("receiver_kex.pub",
          kex_pub.public_bytes(_PEM, _SPKI),
          mode=0o644)

    print("\n" + "=" * 60)
    print("  Done.  Keys written to:", KEYS_DIR)
    print("=" * 60)
    print("""
Distribute:
  sender_sign.pub   →  receiver  (so it can verify manifests)
  receiver_kex.pub  →  sender    (so it can encrypt session key)

Keep private:
  sender_sign.priv  →  sender only
  receiver_kex.priv →  receiver only
""")


if __name__ == "__main__":
    main()