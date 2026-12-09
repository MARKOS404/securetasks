
import json
import logging
import ssl
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import unquote, urlsplit

from flask import current_app


def is_safe_redirect(target):
    """Accept only local absolute paths; reject browser/parser ambiguities."""
    if not isinstance(target, str) or not target:
        return False
    decoded = unquote(target)
    for value in (target, decoded):
        if not value.startswith("/") or value.startswith("//"):
            return False
        if "\\" in value or any(ord(char) < 33 or ord(char) == 127 for char in value):
            return False
        try:
            parsed = urlsplit(value)
        except ValueError:
            return False
        if parsed.scheme or parsed.netloc:
            return False
    return True


def init_audit(app):
    path = Path(app.config["AUDIT_LOG_PATH"])
    path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.Logger(f"securetasks.audit.{id(app)}", logging.INFO)
    logger.propagate = False
    handler = RotatingFileHandler(path, maxBytes=1_048_576, backupCount=5,
                                  encoding="utf-8", delay=True)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    app.extensions["audit_logger"] = logger


def audit(event, *, actor_id=None, subject_id=None, outcome="success"):
    """Call with constants and numeric IDs only, never credentials or input text."""
    record = {
        "time_utc": datetime.now(timezone.utc).isoformat(),
        "event": event, "actor_id": actor_id,
        "subject_id": subject_id, "outcome": outcome,
    }
    current_app.extensions["audit_logger"].info(json.dumps(record, ensure_ascii=True))


def make_tls_context(cert_file, key_file, *, client_ca_file=None, require_client_cert=False):
    """Build the server TLS context and optionally require a trusted client certificate."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    context.load_cert_chain(str(cert_file), str(key_file))
    if require_client_cert:
        if not client_ca_file:
            raise ValueError("A client CA file is required when mutual TLS is enabled")
        context.load_verify_locations(cafile=str(client_ca_file))
        context.verify_mode = ssl.CERT_REQUIRED
    return context
