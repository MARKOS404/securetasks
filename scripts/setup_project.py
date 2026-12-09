import argparse
import secrets
import sys
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]
ENV_FILE = PROJECT_DIR / ".env"
sys.path.insert(0, str(PROJECT_DIR))


def ensure_environment_file(test_certificate=False):
    if ENV_FILE.exists():
        print("Το αρχείο .env υπάρχει ήδη.")
        return

    secret_key = secrets.token_hex(32)
    tls_settings = (
        [
            "CERT_FILE=certificates/localhost.crt",
            "KEY_FILE=certificates/localhost.key",
            "REQUIRE_CLIENT_CERT=false",
        ]
        if test_certificate
        else [
            "CERT_FILE=instance/pki/server/server-fullchain.cert.pem",
            "KEY_FILE=instance/pki/server/server.key.pem",
            "CLIENT_CA_FILE=instance/pki/intermediate/certs/ca-chain.cert.pem",
            "REQUIRE_CLIENT_CERT=true",
        ]
    )
    ENV_FILE.write_text(
        "\n".join(
            [
                f"SECRET_KEY={secret_key}",
                "ENABLE_HTTPS=true",
                "SESSION_COOKIE_SECURE=true",
                "HSTS_ENABLED=true",
                "FLASK_DEBUG=false",
                *tls_settings,
                "",
            ]
        ),
        encoding="utf-8",
    )
    print("Δημιουργήθηκε το αρχείο .env με τυχαίο SECRET_KEY.")


def ensure_database():
    from app import create_app
    from extensions import db

    application = create_app()
    with application.app_context():
        db.create_all()
    print("Η βάση δεδομένων είναι έτοιμη.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--test-certificate", action="store_true",
        help="Create a disposable self-signed certificate without mutual TLS",
    )
    arguments = parser.parse_args()
    ensure_environment_file(test_certificate=arguments.test_certificate)
    if arguments.test_certificate:
        from generate_dev_certificate import generate_certificate

        generate_certificate()
    ensure_database()
    if (not arguments.test_certificate
            and not (PROJECT_DIR / "instance" / "pki" / "server" / "server.cert.pem").is_file()):
        print("Εκκρεμεί η δημιουργία της ιεραρχίας PKI: python scripts/generate_pki.py")
