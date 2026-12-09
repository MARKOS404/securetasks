import os
import re
import unicodedata
from datetime import timedelta
from functools import wraps
from pathlib import Path

import click
from dotenv import load_dotenv
from email_validator import EmailNotValidError, validate_email
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf.csrf import CSRFError
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from extensions import csrf, db, limiter, login_manager
from forms import EmptyForm, LoginForm, RegistrationForm, TaskForm
from models import Task, User, utcnow
from security import audit, init_audit, is_safe_redirect, make_tls_context


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
DUMMY_PASSWORD_HASH = generate_password_hash("not-a-real-account-password", method="scrypt")


def env_flag(name, default=False):
    """Μετατρέπει μία μεταβλητή περιβάλλοντος σε boolean."""
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def normalized_text(value):
    """Κανονικοποιεί Unicode και αφαιρεί κενά από την αρχή και το τέλος."""
    return unicodedata.normalize("NFKC", value or "").strip()


def admin_required(view_function):
    """Περιορίζει μία διαδρομή μόνο σε ενεργούς administrators."""

    @wraps(view_function)
    @login_required
    def wrapped_view(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view_function(*args, **kwargs)

    return wrapped_view


def create_app(test_config=None):
    app = Flask(__name__)

    secret_key = os.getenv("SECRET_KEY")
    if test_config and test_config.get("SECRET_KEY"):
        secret_key = test_config["SECRET_KEY"]
    if not secret_key or secret_key == "replace-with-a-random-64-character-value" or len(secret_key) < 32:
        raise RuntimeError(
            "Δεν έχει οριστεί ασφαλές SECRET_KEY. Εκτέλεσε: "
            "python scripts/setup_project.py"
        )

    use_https = env_flag("ENABLE_HTTPS", True)
    app.config.from_mapping(
        SECRET_KEY=secret_key,
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{BASE_DIR / 'instance' / 'securetasks.db'}",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,
        WTF_CSRF_TIME_LIMIT=30 * 60,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=env_flag("SESSION_COOKIE_SECURE", use_https),
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        SESSION_REFRESH_EACH_REQUEST=True,
        REMEMBER_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_SAMESITE="Lax",
        REMEMBER_COOKIE_SECURE=env_flag("SESSION_COOKIE_SECURE", use_https),
        PREFERRED_URL_SCHEME="https" if use_https else "http",
        ENABLE_HTTPS=use_https,
        HSTS_ENABLED=env_flag("HSTS_ENABLED", use_https),
        REQUIRE_CLIENT_CERT=env_flag("REQUIRE_CLIENT_CERT", False),
        RATELIMIT_STORAGE_URI="memory://",
        RATELIMIT_HEADERS_ENABLED=True,
        AUDIT_LOG_PATH=str(BASE_DIR / "instance" / "logs" / "security.jsonl"),
    )

    if test_config:
        app.config.update(test_config)

    init_audit(app)
    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    limiter.init_app(app)

    login_manager.login_view = "login"
    login_manager.login_message = "Συνδέσου για να συνεχίσεις."
    login_manager.login_message_category = "warning"
    login_manager.session_protection = "strong"

    @login_manager.user_loader
    def load_user(user_id):
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    @app.before_request
    def reject_inactive_sessions():
        if current_user.is_authenticated and not current_user.active:
            logout_user()
            session.clear()
            flash("Ο λογαριασμός σου έχει απενεργοποιηθεί.", "error")
            return redirect(url_for("login"))
        return None

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self'; "
            "script-src 'self'; "
            "font-src 'self'; "
            "form-action 'self'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "object-src 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        if request.is_secure and app.config["HSTS_ENABLED"]:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        if current_user.is_authenticated:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.route("/register", methods=["GET", "POST"])
    @limiter.limit("5 per minute")
    def register():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        form = RegistrationForm()
        if form.validate_on_submit():
            user = User(
                username=normalized_text(form.username.data).lower(),
                email=normalized_text(form.email.data).lower(),
                role="user",
            )
            user.set_password(form.password.data)
            db.session.add(user)

            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                flash("Το όνομα χρήστη ή το email χρησιμοποιείται ήδη.", "error")
                return render_template("register.html", form=form), 409

            flash("Ο λογαριασμός δημιουργήθηκε. Μπορείς τώρα να συνδεθείς.", "success")
            audit("registration", subject_id=user.id)
            return redirect(url_for("login"))

        return render_template("register.html", form=form)

    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit("10 per minute")
    def login():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        form = LoginForm()
        if form.validate_on_submit():
            identity = normalized_text(form.identity.data).lower()
            user = db.session.scalar(
                db.select(User).where(
                    or_(
                        func.lower(User.username) == identity,
                        func.lower(User.email) == identity,
                    )
                )
            )

            if user and user.is_locked:
                audit("login", subject_id=user.id, outcome="locked")
                flash("Η σύνδεση δεν ήταν δυνατή. Δοκίμασε ξανά αργότερα.", "error")
                return render_template("login.html", form=form), 429

            if user:
                password_is_valid = user.check_password(form.password.data)
            else:
                check_password_hash(DUMMY_PASSWORD_HASH, form.password.data)
                password_is_valid = False
            if not user or not password_is_valid or not user.active:
                if user and user.active:
                    user.record_failed_login()
                    db.session.commit()
                audit("login", subject_id=user.id if user else None, outcome="denied")
                flash("Λανθασμένο όνομα χρήστη, email ή κωδικός.", "error")
                return render_template("login.html", form=form), 401

            user.record_successful_login()
            db.session.commit()
            session.clear()
            login_user(user, remember=False, fresh=True)
            session.permanent = True
            audit("login", actor_id=user.id)

            next_page = request.args.get("next")
            if next_page and is_safe_redirect(next_page):
                return redirect(next_page)
            return redirect(url_for("dashboard"))

        return render_template("login.html", form=form)

    @app.post("/logout")
    @login_required
    def logout():
        EmptyForm().validate_on_submit()
        audit("logout", actor_id=current_user.id)
        logout_user()
        session.clear()
        flash("Αποσυνδέθηκες με ασφάλεια.", "success")
        return redirect(url_for("index"))

    @app.get("/dashboard")
    @login_required
    def dashboard():
        tasks = db.session.scalars(
            db.select(Task)
            .where(Task.owner_id == current_user.id)
            .order_by(Task.completed.asc(), Task.created_at.desc())
        ).all()
        return render_template("dashboard.html", tasks=tasks)

    @app.route("/tasks/new", methods=["GET", "POST"])
    @login_required
    @limiter.limit("30 per hour")
    def create_task():
        form = TaskForm()
        if form.validate_on_submit():
            task = Task(
                title=normalized_text(form.title.data),
                description=normalized_text(form.description.data) or None,
                owner_id=current_user.id,
            )
            db.session.add(task)
            db.session.commit()
            flash("Η εργασία δημιουργήθηκε.", "success")
            return redirect(url_for("dashboard"))
        return render_template("task_form.html", form=form, page_title="Νέα εργασία")

    @app.route("/tasks/<int:task_id>/edit", methods=["GET", "POST"])
    @login_required
    def edit_task(task_id):
        task = get_owned_task(task_id)
        form = TaskForm(obj=task)
        if form.validate_on_submit():
            task.title = normalized_text(form.title.data)
            task.description = normalized_text(form.description.data) or None
            task.updated_at = utcnow()
            db.session.commit()
            flash("Η εργασία ενημερώθηκε.", "success")
            return redirect(url_for("dashboard"))
        return render_template("task_form.html", form=form, page_title="Επεξεργασία εργασίας")

    @app.post("/tasks/<int:task_id>/toggle")
    @login_required
    def toggle_task(task_id):
        EmptyForm().validate_on_submit()
        task = get_owned_task(task_id)
        task.completed = not task.completed
        task.updated_at = utcnow()
        db.session.commit()
        flash("Η κατάσταση της εργασίας ενημερώθηκε.", "success")
        return redirect(url_for("dashboard"))

    @app.post("/tasks/<int:task_id>/delete")
    @login_required
    def delete_task(task_id):
        EmptyForm().validate_on_submit()
        task = get_owned_task(task_id)
        db.session.delete(task)
        db.session.commit()
        flash("Η εργασία διαγράφηκε.", "success")
        return redirect(url_for("dashboard"))

    @app.get("/admin/users")
    @admin_required
    def admin_users():
        users = db.session.scalars(db.select(User).order_by(User.created_at.desc())).all()
        return render_template("admin_users.html", users=users)

    @app.post("/admin/users/<int:user_id>/toggle-active")
    @admin_required
    def toggle_user_active(user_id):
        EmptyForm().validate_on_submit()
        user = db.get_or_404(User, user_id)
        if user.id == current_user.id:
            flash("Δεν μπορείς να απενεργοποιήσεις τον δικό σου λογαριασμό.", "error")
            return redirect(url_for("admin_users"))
        user.active = not user.active
        db.session.commit()
        audit("account_enabled" if user.active else "account_disabled",
              actor_id=current_user.id, subject_id=user.id)
        flash("Η κατάσταση του χρήστη ενημερώθηκε.", "success")
        return redirect(url_for("admin_users"))

    @app.post("/admin/users/<int:user_id>/toggle-role")
    @admin_required
    def toggle_user_role(user_id):
        EmptyForm().validate_on_submit()
        user = db.get_or_404(User, user_id)
        if user.id == current_user.id:
            flash("Δεν μπορείς να αλλάξεις τον δικό σου ρόλο.", "error")
            return redirect(url_for("admin_users"))
        user.role = "admin" if user.role == "user" else "user"
        db.session.commit()
        audit("role_admin" if user.role == "admin" else "role_user",
              actor_id=current_user.id, subject_id=user.id)
        flash("Ο ρόλος του χρήστη ενημερώθηκε.", "success")
        return redirect(url_for("admin_users"))

    @app.cli.command("init-db")
    def init_db_command():
        """Δημιουργεί τους πίνακες της βάσης δεδομένων."""
        db.create_all()
        click.echo("Η βάση δεδομένων δημιουργήθηκε.")

    @app.cli.command("create-admin")
    @click.option("--username", prompt="Όνομα administrator")
    @click.option("--email", prompt="Email administrator")
    @click.option(
        "--password",
        prompt="Κωδικός administrator",
        hide_input=True,
        confirmation_prompt=True,
    )
    def create_admin_command(username, email, password):
        """Δημιουργεί λογαριασμό administrator από το terminal."""
        username = normalized_text(username).lower()
        email = normalized_text(email).lower()

        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username):
            raise click.ClickException(
                "Το όνομα πρέπει να έχει 3-30 λατινικούς χαρακτήρες, αριθμούς ή . _ -."
            )
        password_error = RegistrationForm.password_policy_error(password)
        if password_error:
            raise click.ClickException(password_error)
        try:
            email = validate_email(email, check_deliverability=False).normalized
        except EmailNotValidError as error:
            raise click.ClickException("Το email δεν είναι έγκυρο.") from error
        if db.session.scalar(
            db.select(User).where(
                or_(func.lower(User.username) == username.lower(), User.email == email)
            )
        ):
            raise click.ClickException("Υπάρχει ήδη χρήστης με αυτό το όνομα ή email.")

        user = User(username=username, email=email, role="admin")
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        click.echo("Ο λογαριασμός administrator δημιουργήθηκε.")
        audit("admin_created_cli", subject_id=user.id)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        app.logger.warning("Απορρίφθηκε αίτημα CSRF: %s", error.description)
        audit("csrf", outcome="denied")
        return render_template(
            "error.html",
            code=400,
            title="Μη έγκυρο αίτημα",
            message="Η φόρμα έληξε ή δεν ήταν έγκυρη. Ανανεώστε τη σελίδα και δοκιμάστε ξανά.",
        ), 400

    @app.errorhandler(403)
    def forbidden(_error):
        audit("authorization", actor_id=current_user.id if current_user.is_authenticated else None,
              outcome="denied")
        return render_template(
            "error.html",
            code=403,
            title="Απαγορευμένη πρόσβαση",
            message="Δεν έχεις δικαίωμα πρόσβασης σε αυτή τη σελίδα.",
        ), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template(
            "error.html",
            code=404,
            title="Η σελίδα δεν βρέθηκε",
            message="Η σελίδα ή η εργασία που ζήτησες δεν υπάρχει.",
        ), 404

    @app.errorhandler(429)
    def too_many_requests(_error):
        audit("rate_limit", outcome="denied")
        return render_template(
            "error.html",
            code=429,
            title="Πάρα πολλά αιτήματα",
            message="Περίμενε λίγο πριν δοκιμάσεις ξανά.",
        ), 429

    @app.errorhandler(500)
    def internal_error(_error):
        db.session.rollback()
        return render_template(
            "error.html",
            code=500,
            title="Εσωτερικό σφάλμα",
            message="Παρουσιάστηκε προσωρινό πρόβλημα. Δοκίμασε ξανά αργότερα.",
        ), 500

    return app


def get_owned_task(task_id):
    """Επιστρέφει μόνο εργασία που ανήκει στον συνδεδεμένο χρήστη."""
    task = db.session.scalar(
        db.select(Task).where(Task.id == task_id, Task.owner_id == current_user.id)
    )
    if task is None:
        abort(404)
    return task


app = create_app()


if __name__ == "__main__":
    debug = env_flag("FLASK_DEBUG", False)
    if app.config["ENABLE_HTTPS"]:
        cert_file = BASE_DIR / os.getenv(
            "CERT_FILE", "instance/pki/server/server-fullchain.cert.pem"
        )
        key_file = BASE_DIR / os.getenv("KEY_FILE", "instance/pki/server/server.key.pem")
        if not cert_file.exists() or not key_file.exists():
            raise RuntimeError(
                "Δεν βρέθηκε το πιστοποιητικό ή το κλειδί του server. Εκτέλεσε πρώτα: "
                "python scripts/generate_pki.py"
            )
        require_client_cert = app.config["REQUIRE_CLIENT_CERT"]
        client_ca_file = BASE_DIR / os.getenv(
            "CLIENT_CA_FILE", "instance/pki/intermediate/certs/ca-chain.cert.pem"
        )
        if require_client_cert and not client_ca_file.exists():
            raise RuntimeError("Το mutual TLS απαιτεί το CLIENT_CA_FILE της αλυσίδας CA.")
        app.run(
            host="127.0.0.1",
            port=5000,
            debug=debug,
            ssl_context=make_tls_context(
                cert_file,
                key_file,
                client_ca_file=client_ca_file if require_client_cert else None,
                require_client_cert=require_client_cert,
            ),
        )
    else:
        app.run(host="127.0.0.1", port=5000, debug=debug)
