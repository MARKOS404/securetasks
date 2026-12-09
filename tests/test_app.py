import re
import tempfile
import unittest
from pathlib import Path

from app import create_app
from extensions import db
from models import Task, User


PASSWORD = "StrongPassword!123"


class AppFixtureMixin:
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        database_path = Path(self.temp_directory.name) / "test.db"
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key-with-at-least-32-chars",
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path}",
                "WTF_CSRF_ENABLED": False,
                "RATELIMIT_ENABLED": False,
                "SESSION_COOKIE_SECURE": False,
                "ENABLE_HTTPS": False,
                "HSTS_ENABLED": False,
                "AUDIT_LOG_PATH": str(Path(self.temp_directory.name) / "audit.jsonl"),
            }
        )
        self.client = self.app.test_client()
        with self.app.app_context():
            db.create_all()

    def tearDown(self):
        for handler in self.app.extensions["audit_logger"].handlers:
            handler.close()
        with self.app.app_context():
            db.session.remove()
            db.drop_all()
            db.engine.dispose()
        self.temp_directory.cleanup()

    def register(self, username, email, password=PASSWORD):
        return self.client.post(
            "/register",
            data={
                "username": username,
                "email": email,
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=False,
        )

    def login(self, identity, password=PASSWORD):
        return self.client.post(
            "/login",
            data={"identity": identity, "password": password},
            follow_redirects=False,
        )

    def logout(self):
        return self.client.post("/logout", follow_redirects=False)


class SecureTasksTestCase(AppFixtureMixin, unittest.TestCase):
    def test_home_page_and_security_headers(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SecureTasks", response.data)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cross-Origin-Embedder-Policy"], "require-corp")
        self.assertEqual(response.headers["Cross-Origin-Resource-Policy"], "same-origin")
        self.assertEqual(response.headers["X-Permitted-Cross-Domain-Policies"], "none")

    def test_registration_hashes_password_and_login_succeeds(self):
        response = self.register("markos", "markos@example.com")
        self.assertEqual(response.status_code, 302)

        with self.app.app_context():
            user = db.session.scalar(db.select(User).where(User.username == "markos"))
            self.assertIsNotNone(user)
            self.assertNotEqual(user.password_hash, PASSWORD)
            self.assertTrue(user.check_password(PASSWORD))

        response = self.login("markos")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/dashboard"))

    def test_weak_password_is_rejected(self):
        response = self.register("weakuser", "weak@example.com", "password")
        self.assertEqual(response.status_code, 200)
        self.assertIn("12", response.get_data(as_text=True))

        with self.app.app_context():
            self.assertEqual(db.session.scalar(db.select(db.func.count(User.id))), 0)

    def test_csrf_and_sql_injection_protection(self):
        self.app.config["WTF_CSRF_ENABLED"] = True
        response = self.client.post(
            "/register",
            data={
                "username": "csrfuser",
                "email": "csrf@example.com",
                "password": PASSWORD,
                "confirm_password": PASSWORD,
            },
        )
        self.assertEqual(response.status_code, 400)

        self.app.config["WTF_CSRF_ENABLED"] = False
        response = self.login("' OR 1=1 --", "irrelevant-password")
        self.assertEqual(response.status_code, 401)

    def test_login_succeeds_with_csrf_enabled(self):
        with self.app.app_context():
            admin = User(username="csrfadmin", email="csrfadmin@example.com", role="admin")
            admin.set_password(PASSWORD)
            db.session.add(admin)
            db.session.commit()

        self.app.config["WTF_CSRF_ENABLED"] = True
        login_page = self.client.get("/login", base_url="https://localhost")
        match = re.search(
            r'name="csrf_token"[^>]*value="([^"]+)"',
            login_page.get_data(as_text=True),
        )
        self.assertIsNotNone(match)

        response = self.client.post(
            "/login",
            data={
                "identity": "csrfadmin",
                "password": PASSWORD,
                "csrf_token": match.group(1),
            },
            base_url="https://localhost",
            headers={"Referer": "https://localhost/login"},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/dashboard"))

    def test_task_crud_and_html_input_rejection(self):
        self.register("owner", "owner@example.com")
        self.login("owner")

        response = self.client.post(
            "/tasks/new",
            data={"title": "Προετοιμασία παρουσίασης", "description": "Έλεγχος διαφανειών"},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)

        with self.app.app_context():
            task = db.session.scalar(db.select(Task))
            task_id = task.id
            self.assertEqual(task.title, "Προετοιμασία παρουσίασης")

        response = self.client.post(
            "/tasks/new",
            data={"title": "<script>alert(1)</script>", "description": "δοκιμή"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("Δεν επιτρέπεται HTML", response.get_data(as_text=True))

        response = self.client.post(f"/tasks/{task_id}/toggle", follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            self.assertTrue(db.session.get(Task, task_id).completed)

        response = self.client.post(f"/tasks/{task_id}/delete", follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            self.assertIsNone(db.session.get(Task, task_id))

    def test_user_cannot_access_another_users_task(self):
        self.register("first", "first@example.com")
        self.login("first")
        self.client.post("/tasks/new", data={"title": "Ιδιωτική εργασία", "description": ""})
        with self.app.app_context():
            task_id = db.session.scalar(db.select(Task.id))

        self.logout()
        self.register("second", "second@example.com")
        self.login("second")

        self.assertEqual(self.client.get(f"/tasks/{task_id}/edit").status_code, 404)
        self.assertEqual(self.client.post(f"/tasks/{task_id}/toggle").status_code, 404)
        self.assertEqual(self.client.post(f"/tasks/{task_id}/delete").status_code, 404)

    def test_admin_route_is_role_protected(self):
        self.register("normal", "normal@example.com")
        self.login("normal")
        self.assertEqual(self.client.get("/admin/users").status_code, 403)

        self.logout()
        with self.app.app_context():
            admin = User(username="admin", email="admin@example.com", role="admin")
            admin.set_password(PASSWORD)
            db.session.add(admin)
            db.session.commit()

        self.login("admin")
        self.assertEqual(self.client.get("/admin/users").status_code, 200)


if __name__ == "__main__":
    unittest.main()
