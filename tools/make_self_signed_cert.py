"""Generate a self-signed TLS certificate for the local HTTPS demo.

Usage: python tools/make_self_signed_cert.py
Creates certs/cert.pem + certs/key.pem (git-ignored). This puts real
asymmetric cryptography (RSA key pair + X.509 certificate) into the
project: TLS uses it to authenticate the server and negotiate the
symmetric session keys that encrypt traffic in transit.
Browsers will warn (self-signed) — expected for a local demo;
production would use a CA-issued certificate (e.g. Let's Encrypt).
Then run:
  SECUREVAULT_HTTPS=1 SECUREVAULT_TLS_CERT=certs/cert.pem \
  SECUREVAULT_TLS_KEY=certs/key.pem python app.py
On Windows PowerShell set the variables with $env:NAME="value" first.
"""
import datetime
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent.parent
CERT_DIR = ROOT / "certs"


def main():
    CERT_DIR.mkdir(exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureVault Demo")])
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
            .not_valid_after(datetime.datetime.now(datetime.timezone.utc)
                             + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName("localhost"),
                 x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    (CERT_DIR / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    (CERT_DIR / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"Wrote {CERT_DIR/'cert.pem'} and {CERT_DIR/'key.pem'} (self-signed, demo only)")


if __name__ == "__main__":
    main()
