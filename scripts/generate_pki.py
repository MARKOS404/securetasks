"""Create the SecureTasks Root/Intermediate CA hierarchy with the OpenSSL CLI."""

import argparse
import getpass
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys


PROJECT_DIR = Path(__file__).resolve().parents[1]
CONFIG_DIR = PROJECT_DIR / "pki"
DEFAULT_OUTPUT = PROJECT_DIR / "instance" / "pki"
OPENSSL_WINDOWS_CANDIDATES = (
    Path(r"C:\Program Files\FireDaemon OpenSSL 4\bin\openssl.exe"),
    Path(r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe"),
    Path(r"C:\Program Files\Git\usr\bin\openssl.exe"),
)


def find_openssl(explicit=None):
    if explicit:
        candidate = Path(explicit).expanduser().resolve()
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(f"OpenSSL executable not found: {candidate}")
    discovered = shutil.which("openssl")
    if discovered:
        return Path(discovered).resolve()
    for candidate in OPENSSL_WINDOWS_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("OpenSSL CLI is not installed or could not be located")


def run(openssl, arguments, *, cwd, environment, capture=False):
    command = [str(openssl), *arguments]
    result = subprocess.run(
        command,
        cwd=cwd,
        env=environment,
        check=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=capture,
    )
    return result.stdout if capture else ""


def secret(name, prompt, *, non_interactive=False):
    value = os.getenv(name)
    if value:
        return value
    if non_interactive:
        raise RuntimeError(f"Set {name} for non-interactive generation")
    first = getpass.getpass(prompt)
    if len(first) < 12:
        raise ValueError("Use at least 12 characters for every PKI password")
    second = getpass.getpass("Επανάληψη: ")
    if not secrets.compare_digest(first, second):
        raise ValueError("The password entries did not match")
    return first


def initialize_ca_directory(path):
    for name in ("certs", "crl", "csr", "newcerts", "private"):
        (path / name).mkdir(parents=True, exist_ok=True)
    (path / "index.txt").write_text("", encoding="utf-8")
    (path / "serial").write_text("1000\n", encoding="ascii")
    (path / "crlnumber").write_text("1000\n", encoding="ascii")


def append_files(destination, sources):
    with destination.open("wb") as output:
        for source in sources:
            data = source.read_bytes()
            output.write(data)
            if data and not data.endswith(b"\n"):
                output.write(b"\n")


def enable_mutual_tls_environment():
    env_file = PROJECT_DIR / ".env"
    if not env_file.is_file():
        return
    replacements = {
        "CERT_FILE": "instance/pki/server/server-fullchain.cert.pem",
        "KEY_FILE": "instance/pki/server/server.key.pem",
        "CLIENT_CA_FILE": "instance/pki/intermediate/certs/ca-chain.cert.pem",
        "REQUIRE_CLIENT_CERT": "true",
    }
    lines = env_file.read_text(encoding="utf-8").splitlines()
    seen = set()
    updated = []
    for line in lines:
        name, separator, _value = line.partition("=")
        if separator and name in replacements:
            updated.append(f"{name}={replacements[name]}")
            seen.add(name)
        else:
            updated.append(line)
    for name, value in replacements.items():
        if name not in seen:
            updated.append(f"{name}={value}")
    env_file.write_text("\n".join(updated) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", help="Path to openssl.exe when it is not on PATH")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--force", action="store_true", help="Replace an existing generated PKI")
    parser.add_argument("--non-interactive", action="store_true",
                        help="Read all four passwords from environment variables")
    args = parser.parse_args()

    openssl = find_openssl(args.openssl)
    output = args.output.expanduser().resolve()
    allowed_parent = (PROJECT_DIR / "instance").resolve()
    if output.parent != allowed_parent:
        raise RuntimeError(f"The generated PKI must be a direct child of {allowed_parent}")
    if output.exists():
        if not args.force:
            raise FileExistsError(f"PKI already exists: {output}; use --force to replace it")
        shutil.rmtree(output)

    root_password = secret("ROOT_CA_PASSWORD", "Κωδικός ιδιωτικού κλειδιού Root CA: ",
                           non_interactive=args.non_interactive)
    intermediate_password = secret(
        "INTERMEDIATE_CA_PASSWORD", "Κωδικός ιδιωτικού κλειδιού Intermediate CA: ",
        non_interactive=args.non_interactive,
    )
    client_key_password = secret(
        "CLIENT_KEY_PASSWORD", "Κωδικός ιδιωτικού κλειδιού client: ",
        non_interactive=args.non_interactive,
    )
    client_p12_password = secret(
        "CLIENT_P12_PASSWORD", "Κωδικός εξαγωγής client PKCS#12 (.p12): ",
        non_interactive=args.non_interactive,
    )
    environment = {
        **os.environ,
        "ROOT_CA_PASSWORD": root_password,
        "INTERMEDIATE_CA_PASSWORD": intermediate_password,
        "CLIENT_KEY_PASSWORD": client_key_password,
        "CLIENT_P12_PASSWORD": client_p12_password,
    }

    root = output / "root"
    intermediate = output / "intermediate"
    server = output / "server"
    client = output / "client"
    initialize_ca_directory(root)
    initialize_ca_directory(intermediate)
    server.mkdir()
    client.mkdir()

    generated_config = output / "config"
    generated_config.mkdir()
    shutil.copy2(CONFIG_DIR / "root-openssl.cnf", generated_config / "root-openssl.cnf")
    shutil.copy2(
        CONFIG_DIR / "intermediate-openssl.cnf",
        generated_config / "intermediate-openssl.cnf",
    )
    # Relative ASCII-only paths avoid Windows OpenSSL builds that cannot open
    # a configuration path containing non-ASCII parent directory names.
    root_config = Path("config/root-openssl.cnf")
    intermediate_config = Path("config/intermediate-openssl.cnf")
    root_cert = root / "certs" / "root-ca.cert.pem"
    intermediate_cert = intermediate / "certs" / "intermediate-ca.cert.pem"
    ca_chain = intermediate / "certs" / "ca-chain.cert.pem"
    server_cert = server / "server.cert.pem"
    client_cert = client / "client.cert.pem"

    try:
        run(openssl, ["genpkey", "-algorithm", "RSA", "-aes-256-cbc",
                      "-pass", "env:ROOT_CA_PASSWORD", "-pkeyopt", "rsa_keygen_bits:4096",
                      "-out", "root/private/root-ca.key.pem"], cwd=output, environment=environment)
        run(openssl, ["req", "-config", str(root_config), "-key", "root/private/root-ca.key.pem",
                      "-passin", "env:ROOT_CA_PASSWORD", "-new", "-x509", "-days", "3650",
                      "-sha256", "-extensions", "v3_ca",
                      "-subj", "/C=GR/ST=Attica/L=Piraeus/O=SecureTasks Lab/OU=Root CA/CN=SecureTasks Root CA",
                      "-out", "root/certs/root-ca.cert.pem"], cwd=output, environment=environment)

        run(openssl, ["genpkey", "-algorithm", "RSA", "-aes-256-cbc",
                      "-pass", "env:INTERMEDIATE_CA_PASSWORD", "-pkeyopt", "rsa_keygen_bits:4096",
                      "-out", "intermediate/private/intermediate-ca.key.pem"],
            cwd=output, environment=environment)
        run(openssl, ["req", "-config", str(intermediate_config), "-new", "-sha256",
                      "-key", "intermediate/private/intermediate-ca.key.pem",
                      "-passin", "env:INTERMEDIATE_CA_PASSWORD",
                      "-subj", "/C=GR/ST=Attica/L=Piraeus/O=SecureTasks Lab/OU=Intermediate CA/CN=SecureTasks Intermediate CA",
                      "-out", "intermediate/csr/intermediate-ca.csr.pem"],
            cwd=output, environment=environment)
        run(openssl, ["ca", "-config", str(root_config), "-extensions", "v3_intermediate_ca",
                      "-days", "1825", "-notext", "-md", "sha256", "-batch",
                      "-passin", "env:ROOT_CA_PASSWORD",
                      "-in", "intermediate/csr/intermediate-ca.csr.pem",
                      "-out", "intermediate/certs/intermediate-ca.cert.pem"],
            cwd=output, environment=environment)
        append_files(ca_chain, (intermediate_cert, root_cert))

        run(openssl, ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
                      "-out", "server/server.key.pem"], cwd=output, environment=environment)
        run(openssl, ["req", "-config", str(intermediate_config), "-new", "-sha256",
                      "-key", "server/server.key.pem",
                      "-subj", "/C=GR/ST=Attica/L=Piraeus/O=SecureTasks Lab/OU=Web Server/CN=localhost",
                      "-out", "server/server.csr.pem"], cwd=output, environment=environment)
        run(openssl, ["ca", "-config", str(intermediate_config), "-extensions", "server_cert",
                      "-days", "825", "-notext", "-md", "sha256", "-batch",
                      "-passin", "env:INTERMEDIATE_CA_PASSWORD", "-in", "server/server.csr.pem",
                      "-out", "server/server.cert.pem"], cwd=output, environment=environment)
        append_files(server / "server-fullchain.cert.pem", (server_cert, intermediate_cert))

        run(openssl, ["genpkey", "-algorithm", "RSA", "-aes-256-cbc",
                      "-pass", "env:CLIENT_KEY_PASSWORD", "-pkeyopt", "rsa_keygen_bits:3072",
                      "-out", "client/client.key.pem"], cwd=output, environment=environment)
        run(openssl, ["req", "-config", str(intermediate_config), "-new", "-sha256",
                      "-key", "client/client.key.pem",
                      "-passin", "env:CLIENT_KEY_PASSWORD",
                      "-subj", "/C=GR/ST=Attica/L=Piraeus/O=SecureTasks Lab/OU=Client/CN=SecureTasks Demo Client",
                      "-out", "client/client.csr.pem"], cwd=output, environment=environment)
        run(openssl, ["ca", "-config", str(intermediate_config), "-extensions", "client_cert",
                      "-days", "825", "-notext", "-md", "sha256", "-batch",
                      "-passin", "env:INTERMEDIATE_CA_PASSWORD", "-in", "client/client.csr.pem",
                      "-out", "client/client.cert.pem"], cwd=output, environment=environment)
        append_files(client / "client-fullchain.cert.pem", (client_cert, intermediate_cert))
        run(openssl, ["pkcs12", "-export", "-name", "SecureTasks Demo Client",
                      "-inkey", "client/client.key.pem", "-passin", "env:CLIENT_KEY_PASSWORD",
                      "-in", "client/client.cert.pem", "-certfile", "intermediate/certs/ca-chain.cert.pem",
                      "-out", "client/client.p12", "-passout", "env:CLIENT_P12_PASSWORD"],
            cwd=output, environment=environment)

        verification = []
        verification.append(run(openssl, ["verify", "-CAfile", "root/certs/root-ca.cert.pem",
                                          "intermediate/certs/intermediate-ca.cert.pem"],
                                cwd=output, environment=environment, capture=True).strip())
        for certificate, purpose in (("server/server.cert.pem", "sslserver"),
                                     ("client/client.cert.pem", "sslclient")):
            verification.append(run(
                openssl,
                ["verify", "-purpose", purpose, "-CAfile", "root/certs/root-ca.cert.pem",
                 "-untrusted", "intermediate/certs/intermediate-ca.cert.pem", certificate],
                cwd=output, environment=environment, capture=True,
            ).strip())
        verification.append(run(openssl, ["x509", "-in", "server/server.cert.pem", "-noout",
                                          "-checkip", "127.0.0.1"],
                                cwd=output, environment=environment, capture=True).strip())
        (output / "verification.txt").write_text("\n".join(verification) + "\n", encoding="utf-8")

        inventory = {
            "openssl": run(openssl, ["version"], cwd=output, environment=environment,
                           capture=True).strip(),
            "hierarchy": "SecureTasks Root CA -> SecureTasks Intermediate CA -> server/client",
            "root_ca": "root/certs/root-ca.cert.pem",
            "intermediate_ca": "intermediate/certs/intermediate-ca.cert.pem",
            "ca_chain": "intermediate/certs/ca-chain.cert.pem",
            "server_certificate": "server/server.cert.pem",
            "server_fullchain": "server/server-fullchain.cert.pem",
            "server_private_key": "server/server.key.pem",
            "client_certificate": "client/client.cert.pem",
            "client_private_key": "client/client.key.pem",
            "client_pkcs12": "client/client.p12",
            "private_artifacts_are_local_only": True,
        }
        (output / "inventory.json").write_text(
            json.dumps(inventory, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        enable_mutual_tls_environment()
    except Exception:
        shutil.rmtree(output, ignore_errors=True)
        raise
    finally:
        for name in ("ROOT_CA_PASSWORD", "INTERMEDIATE_CA_PASSWORD",
                     "CLIENT_KEY_PASSWORD", "CLIENT_P12_PASSWORD"):
            environment.pop(name, None)

    print(f"PKI created and verified in: instance/{output.name}")
    print("Import root/certs/root-ca.cert.pem as a trusted root and client/client.p12 as the client identity.")


if __name__ == "__main__":
    try:
        main()
    except (FileNotFoundError, FileExistsError, RuntimeError, ValueError,
            subprocess.CalledProcessError) as error:
        raise SystemExit(str(error)) from error
