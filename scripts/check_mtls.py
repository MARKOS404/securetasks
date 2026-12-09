"""Prove that SecureTasks accepts a trusted client certificate and rejects no-certificate TLS."""

import argparse
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import ssl
import sys
import threading
from urllib.error import URLError
from urllib.request import urlopen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[1]
    pki = project / "instance" / "pki"
    password = os.getenv("CLIENT_KEY_PASSWORD") or getpass.getpass(
        "Κωδικός ιδιωτικού κλειδιού client: "
    )

    sys.path.insert(0, str(project))
    from app import app
    from security import make_tls_context
    from werkzeug.serving import make_server

    server_context = make_tls_context(
        pki / "server" / "server-fullchain.cert.pem",
        pki / "server" / "server.key.pem",
        client_ca_file=pki / "intermediate" / "certs" / "ca-chain.cert.pem",
        require_client_cert=True,
    )
    server = make_server("127.0.0.1", 0, app, ssl_context=server_context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"https://127.0.0.1:{server.server_port}/"
    outcomes = {"target": target}
    try:
        without_client = ssl.create_default_context(
            cafile=str(pki / "root" / "certs" / "root-ca.cert.pem")
        )
        try:
            with urlopen(target, context=without_client, timeout=5):
                raise AssertionError("The mTLS server accepted a connection without a client certificate")
        except (URLError, ssl.SSLError, ConnectionError, OSError) as error:
            outcomes["without_client_certificate"] = {
                "rejected": True,
                "error_type": type(error).__name__,
            }

        with_client = ssl.create_default_context(
            cafile=str(pki / "root" / "certs" / "root-ca.cert.pem")
        )
        with_client.load_cert_chain(
            certfile=str(pki / "client" / "client-fullchain.cert.pem"),
            keyfile=str(pki / "client" / "client.key.pem"),
            password=password,
        )
        with urlopen(target, context=with_client, timeout=5) as response:
            outcomes["with_trusted_client_certificate"] = {
                "accepted": True,
                "status": response.status,
                "server_certificate_verified": True,
            }
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()

    outcomes["captured_at"] = datetime.now(timezone.utc).isoformat()
    outcomes["scope"] = "Loopback mTLS handshake against the generated Root/Intermediate CA hierarchy"
    rendered = json.dumps(outcomes, indent=2, ensure_ascii=False)
    if args.output:
        destination = args.output.resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            raise FileExistsError(f"Output already exists: {destination}")
        destination.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
