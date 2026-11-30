"""Self-signed certificate for the HTTPS training-lab scenario (local use only).

The certificate is deliberately *untrusted* (self-signed): the lab uses it to
demonstrate AutoSecAgent's TLS checks. It covers localhost, 127.0.0.1, ::1
and the docker-compose host name "lab", and is regenerated when it expires.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
from pathlib import Path

CERT_DIR = Path(__file__).with_name(".certs")


def ensure_cert(directory: Path = CERT_DIR) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    directory.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = directory / "lab-cert.pem", directory / "lab-key.pem"
    now = dt.datetime.now(dt.timezone.utc)
    if cert_path.is_file() and key_path.is_file():
        existing = x509.load_pem_x509_certificate(cert_path.read_bytes())
        if existing.not_valid_after_utc - now > dt.timedelta(days=1):
            return cert_path, key_path

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AutoSecAgent Training Lab (self-signed)")])
    san = x509.SubjectAlternativeName([
        x509.DNSName("localhost"), x509.DNSName("lab"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.IPAddress(ipaddress.ip_address("::1")),
    ])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(san, critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path
