import re

from flask_wtf import FlaskForm
from sqlalchemy import func
from wtforms import PasswordField, StringField, SubmitField, TextAreaField
from wtforms.validators import (
    DataRequired,
    Email,
    EqualTo,
    Length,
    Optional,
    Regexp,
    ValidationError,
)

from extensions import db
from models import User


class NoHTML:
    """Απορρίπτει HTML tags και μη επιτρεπτούς χαρακτήρες ελέγχου."""

    def __init__(self, message=None):
        self.message = message or "Δεν επιτρέπεται HTML σε αυτό το πεδίο."

    def __call__(self, _form, field):
        value = field.data or ""
        has_control_char = any(ord(char) < 32 and char not in "\r\n\t" for char in value)
        if "<" in value or ">" in value or has_control_char:
            raise ValidationError(self.message)


class RegistrationForm(FlaskForm):
    username = StringField(
        "Όνομα χρήστη",
        validators=[
            DataRequired(message="Το όνομα χρήστη είναι υποχρεωτικό."),
            Length(min=3, max=30, message="Χρησιμοποίησε από 3 έως 30 χαρακτήρες."),
            Regexp(
                r"^[A-Za-z0-9_.-]+$",
                message="Επιτρέπονται λατινικά γράμματα, αριθμοί και οι χαρακτήρες . _ -.",
            ),
        ],
    )
    email = StringField(
        "Email",
        validators=[
            DataRequired(message="Το email είναι υποχρεωτικό."),
            Length(max=254),
            Email(message="Πληκτρολόγησε έγκυρη διεύθυνση email."),
        ],
    )
    password = PasswordField(
        "Κωδικός",
        validators=[
            DataRequired(message="Ο κωδικός είναι υποχρεωτικός."),
            Length(min=12, max=128, message="Ο κωδικός πρέπει να έχει 12-128 χαρακτήρες."),
        ],
    )
    confirm_password = PasswordField(
        "Επιβεβαίωση κωδικού",
        validators=[
            DataRequired(message="Επιβεβαίωσε τον κωδικό."),
            EqualTo("password", message="Οι κωδικοί δεν ταιριάζουν."),
        ],
    )
    submit = SubmitField("Δημιουργία λογαριασμού")

    @staticmethod
    def password_policy_error(password):
        rules = [
            (len(password) >= 12, "Ο κωδικός πρέπει να έχει τουλάχιστον 12 χαρακτήρες."),
            (len(password) <= 128, "Ο κωδικός δεν μπορεί να ξεπερνά τους 128 χαρακτήρες."),
            (re.search(r"[a-z]", password), "Πρόσθεσε τουλάχιστον ένα πεζό γράμμα."),
            (re.search(r"[A-Z]", password), "Πρόσθεσε τουλάχιστον ένα κεφαλαίο γράμμα."),
            (re.search(r"\d", password), "Πρόσθεσε τουλάχιστον έναν αριθμό."),
            (
                re.search(r"[^A-Za-z0-9]", password),
                "Πρόσθεσε τουλάχιστον ένα σύμβολο.",
            ),
        ]
        for passed, message in rules:
            if not passed:
                return message
        return None

    def validate_username(self, field):
        value = field.data.strip().lower()
        if db.session.scalar(db.select(User).where(func.lower(User.username) == value)):
            raise ValidationError("Αυτό το όνομα χρήστη χρησιμοποιείται ήδη.")

    def validate_email(self, field):
        value = field.data.strip().lower()
        if db.session.scalar(db.select(User).where(func.lower(User.email) == value)):
            raise ValidationError("Αυτό το email χρησιμοποιείται ήδη.")

    def validate_password(self, field):
        error = self.password_policy_error(field.data or "")
        if error:
            raise ValidationError(error)


class LoginForm(FlaskForm):
    identity = StringField(
        "Όνομα χρήστη ή email",
        validators=[DataRequired(message="Συμπλήρωσε το όνομα χρήστη ή το email."), Length(max=254)],
    )
    password = PasswordField(
        "Κωδικός",
        validators=[DataRequired(message="Συμπλήρωσε τον κωδικό."), Length(max=128)],
    )
    submit = SubmitField("Σύνδεση")


class TaskForm(FlaskForm):
    title = StringField(
        "Τίτλος",
        validators=[
            DataRequired(message="Ο τίτλος είναι υποχρεωτικός."),
            Length(min=3, max=120, message="Ο τίτλος πρέπει να έχει 3-120 χαρακτήρες."),
            NoHTML(),
        ],
    )
    description = TextAreaField(
        "Περιγραφή",
        validators=[
            Optional(),
            Length(max=2000, message="Η περιγραφή δεν μπορεί να ξεπερνά τους 2.000 χαρακτήρες."),
            NoHTML(),
        ],
    )
    submit = SubmitField("Αποθήκευση")


class EmptyForm(FlaskForm):
    submit = SubmitField("Υποβολή")
