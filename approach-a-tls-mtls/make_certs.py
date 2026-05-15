#!/usr/bin/env python3
"""
make_certs.py – Generate a local self-signed CA, a server cert, and a client cert
for the mutual-TLS demo.  All keys are 2048-bit RSA (acceptable for a demo; use
4096 or EC P-256 in production).  Certs expire in 1 day so stale test material
does not linger.

Usage:
    python make_certs.py

Outputs (relative to the script directory):
    certs/ca.crt            Self-signed CA certificate
    certs/ca.key            CA private key  (keep offline in production)
    certs/server.crt        Server (receiver) certificate signed by CA
    certs/server.key        Server private key
    certs/client.crt        Client (sender) certificate signed by CA
    certs/client.key        Client private key
"""

import datetime
import ipaddress
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

CERT_DIR = pathlib.Path(__file__).parent / "certs"
CERT_DIR.mkdir(exist_ok=True)

KEY_SIZE       = 2048
PUBLIC_EXP     = 65537
VALIDITY_DAYS  = 1          # demo only; short-lived certs reduce blast radius


# ── helpers ──────────────────────────────────────────────────────────────────

def _new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=PUBLIC_EXP, key_size=KEY_SIZE)


def _save_key(key: rsa.RSAPrivateKey, path: pathlib.Path) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)
    print(f"  [key]  {path}")


def _save_cert(cert: x509.Certificate, path: pathlib.Path) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"  [cert] {path}")


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


# ── CA ────────────────────────────────────────────────────────────────────────

def make_ca():
    print("\n[1/3] Generating CA key and self-signed certificate …")
    ca_key  = _new_key()
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME,            "Demo CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME,      "SecureTransferDemo"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Testing"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now())
        .not_valid_after(_now() + datetime.timedelta(days=VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    _save_key(ca_key,  CERT_DIR / "ca.key")
    _save_cert(ca_cert, CERT_DIR / "ca.crt")
    return ca_key, ca_cert


# ── leaf cert helper ──────────────────────────────────────────────────────────

def make_leaf(cn: str, ca_key, ca_cert, san_dns: str, san_ip: str, stem: str):
    key  = _new_key()
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureTransferDemo"),
    ])
    san = x509.SubjectAlternativeName([
        x509.DNSName(san_dns),
        x509.IPAddress(ipaddress.IPv4Address(san_ip)),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now())
        .not_valid_after(_now() + datetime.timedelta(days=VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _save_key(key,  CERT_DIR / f"{stem}.key")
    _save_cert(cert, CERT_DIR / f"{stem}.crt")
    return key, cert


# ── main ──────────────────────────────────────────────────────────────────────

def main():
    print("=" * 60)
    print("  Approach A – mTLS Certificate Generator")
    print("=" * 60)

    ca_key, ca_cert = make_ca()

    print("\n[2/3] Generating server (receiver) certificate …")
    make_leaf(
        cn       = "receiver.local",
        ca_key   = ca_key,
        ca_cert  = ca_cert,
        san_dns  = "localhost",
        san_ip   = "127.0.0.1",
        stem     = "server",
    )

    print("\n[3/3] Generating client (sender) certificate …")
    make_leaf(
        cn       = "sender.local",
        ca_key   = ca_key,
        ca_cert  = ca_cert,
        san_dns  = "sender.local",
        san_ip   = "127.0.0.1",
        stem     = "client",
    )

    print("\n" + "=" * 60)
    print("  Done.  Files written to:", CERT_DIR)
    print("=" * 60)
    print("""
Next steps:
  python receiver.py
  python sender.py --file ../test_4gb.bin
""")


if __name__ == "__main__":
    main()