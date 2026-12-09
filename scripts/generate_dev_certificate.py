import argparse
import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


PROJECT_DIR = Path(__file__).resolve().parents[1]
CERT_DIR = PROJECT_DIR / "certificates"
CERT_FILE = CERT_DIR / "localhost.crt"
KEY_FILE = CERT_DIR / "localhost.key"


def generate_certificate(force=False):
    if CERT_FILE.exists() and KEY_FILE.exists() and not force:
        print("Το πιστοποιητικό localhost υπάρχει ήδη.")
        return
    if (CERT_FILE.exists() or KEY_FILE.exists()) and not force:
        raise FileExistsError(
            "Βρέθηκε μόνο ένα από τα δύο αρχεία. Χρησιμοποίησε --force για ασφαλή αντικατάσταση."
        )

    CERT_DIR.mkdir(parents=True, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "GR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureTasks Development"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )

    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.IPAddress(ipaddress.ip_address("::1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .sign(private_key, hashes.SHA256())
    )

    KEY_FILE.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    CERT_FILE.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    print(f"Δημιουργήθηκε πιστοποιητικό: {CERT_FILE}")
    print(f"Δημιουργήθηκε ιδιωτικό κλειδί: {KEY_FILE}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Δημιουργία πιστοποιητικού HTTPS για localhost.")
    parser.add_argument("--force", action="store_true", help="Αντικατάσταση υπαρχόντων αρχείων.")
    arguments = parser.parse_args()
    generate_certificate(force=arguments.force)
