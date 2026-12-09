import json
from pathlib import Path
import sqlite3
import ssl
import tempfile
import unittest
from unittest.mock import patch

from security import is_safe_redirect, make_tls_context
from scripts.backup_database import backup_database
from test_app import AppFixtureMixin, PASSWORD
from extensions import db, limiter
from models import User, utcnow
from datetime import timedelta


class SecurityControlsTestCase(AppFixtureMixin, unittest.TestCase):
    def test_redirect_rejects_external_and_malformed_targets(self):
        for target in ("https://evil.example", "//evil.example", "///evil.example",
                       "/\\evil.example", "/%5cevil.example", "/%2fevil.example",
                       "\t/dashboard", "/dashboard\n", "/%0d%0aLocation:evil",
                       "http://[", "https://localhost/dashboard", None):
            with self.subTest(target=target):
                self.assertFalse(is_safe_redirect(target))
        self.assertTrue(is_safe_redirect("/dashboard"))
        self.assertTrue(is_safe_redirect("/tasks/1/edit?view=all"))
        self.register("redirectuser", "redirect@example.com")
        response = self.client.post("/login?next=http://[", data={
            "identity": "redirectuser", "password": PASSWORD})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/dashboard")

    def test_lockout_then_expiry(self):
        self.register("lockeduser", "locked@example.com")
        for _ in range(5):
            self.assertEqual(self.login("lockeduser", "WrongPassword!123").status_code, 401)
        self.assertEqual(self.login("lockeduser").status_code, 429)
        with self.app.app_context():
            user = db.session.scalar(db.select(User))
            self.assertTrue(user.is_locked)
            user.locked_until = utcnow() - timedelta(seconds=1)
            db.session.commit()
        self.assertEqual(self.login("lockeduser").status_code, 302)

    def test_role_and_account_changes_revoke_access(self):
        self.register("roleuser", "role@example.com")
        with self.app.app_context():
            user = db.session.scalar(db.select(User))
            user.role = "admin"
            db.session.commit()
        self.login("roleuser")
        self.assertEqual(self.client.get("/admin/users").status_code, 200)
        with self.app.app_context():
            user = db.session.scalar(db.select(User))
            user.role = "user"
            db.session.commit()
        self.assertEqual(self.client.get("/admin/users").status_code, 403)
        with self.app.app_context():
            user = db.session.scalar(db.select(User))
            user.active = False
            db.session.commit()
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_audit_contains_events_but_no_credentials(self):
        self.register("audituser", "audit@example.com")
        self.login("audituser", "WrongPassword!123")
        self.login("audituser")
        self.client.get("/admin/users")
        self.logout()
        raw = Path(self.app.config["AUDIT_LOG_PATH"]).read_text(encoding="utf-8")
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertIn("denied", [entry["outcome"] for entry in records])
        self.assertIn("logout", [entry["event"] for entry in records])
        for value in (PASSWORD, "WrongPassword!123", "audituser", "audit@example.com",
                      "csrf_token", "session="):
            self.assertNotIn(value, raw)
        for entry in records:
            self.assertEqual(set(entry), {"time_utc", "event", "actor_id", "subject_id", "outcome"})

    def test_secure_cookie_and_hsts(self):
        self.register("cookieuser", "cookie@example.com")
        self.app.config.update(SESSION_COOKIE_SECURE=True, HSTS_ENABLED=True)
        response = self.client.post("/login", base_url="https://localhost", data={
            "identity": "cookieuser", "password": PASSWORD})
        cookie = response.headers["Set-Cookie"]
        for flag in ("Secure", "HttpOnly", "SameSite=Lax"):
            self.assertIn(flag, cookie)
        self.assertEqual(response.headers["Strict-Transport-Security"], "max-age=31536000")
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_csrf_blocks_authenticated_mutation(self):
        self.register("csrfowner", "csrfowner@example.com")
        self.login("csrfowner")
        self.app.config["WTF_CSRF_ENABLED"] = True
        self.assertEqual(self.client.post("/tasks/new", data={"title": "blocked"}).status_code, 400)
        self.assertEqual(self.client.post("/logout").status_code, 400)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

    def test_rate_limit_rejects_eleventh_login_request(self):
        # Flask-Limiter reads enabled at initialization, so use its public enabled switch.
        previous = limiter.enabled
        limiter.enabled = True
        try:
            with self.app.app_context():
                limiter.reset()
            for _ in range(10):
                self.assertEqual(self.client.get("/login").status_code, 200)
            self.assertEqual(self.client.get("/login").status_code, 429)
        finally:
            limiter.enabled = previous


class BackupAndTLSTestCase(unittest.TestCase):
    def test_backup_restores_content_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source.db"
            destination = Path(temporary) / "backup.db"
            connection = sqlite3.connect(source)
            try:
                connection.execute("CREATE TABLE example (value TEXT)")
                connection.execute("INSERT INTO example VALUES (?)", ("fixture-only",))
                connection.commit()
                result = backup_database(source, destination)
            finally:
                connection.close()
            self.assertEqual(result["restore_integrity_check"], "ok")
            restored = sqlite3.connect(destination)
            try:
                self.assertEqual(restored.execute("SELECT value FROM example").fetchone()[0], "fixture-only")
            finally:
                restored.close()
            original = destination.read_bytes()
            with self.assertRaises(FileExistsError):
                backup_database(source, destination)
            self.assertEqual(destination.read_bytes(), original)
            with self.assertRaises(ValueError):
                backup_database(source, source)

    def test_tls_policy_excludes_legacy_versions_and_rsa_key_exchange(self):
        with patch.object(ssl.SSLContext, "load_cert_chain"):
            context = make_tls_context("certificate", "key")
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertTrue(all(cipher["kea"] != "kx-rsa" for cipher in context.get_ciphers()))

    def test_mutual_tls_requires_a_client_certificate_from_the_configured_ca(self):
        with (patch.object(ssl.SSLContext, "load_cert_chain"),
              patch.object(ssl.SSLContext, "load_verify_locations") as load_ca):
            context = make_tls_context(
                "server-certificate", "server-key",
                client_ca_file="ca-chain", require_client_cert=True,
            )
        load_ca.assert_called_once_with(cafile="ca-chain")
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_mutual_tls_refuses_missing_client_ca_configuration(self):
        with patch.object(ssl.SSLContext, "load_cert_chain"):
            with self.assertRaises(ValueError):
                make_tls_context("server-certificate", "server-key", require_client_cert=True)


if __name__ == "__main__":
    unittest.main()
