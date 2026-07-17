"""
auth.py
-------
Handles password hashing/verification and the authentication flow
(register, login, account lockout, forgot password).

SECURITY NOTE: passwords are NEVER stored in plain text. Each password
gets its own random salt (via secrets.token_hex), and we store
sha256(salt + password) as the hash. On login we redo the same hash
with the stored salt and compare - the plain password is never saved
anywhere.
"""

import hashlib
import secrets
import re
from datetime import datetime, timedelta

from db_manager import DBManager, DatabaseError

MAX_FAILED_ATTEMPTS = 3
LOCKOUT_MINUTES = 5

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AuthError(Exception):
    pass


def hash_password(password: str, salt: str = None) -> tuple:
    """Returns (hash, salt). Generates a new salt if one isn't provided."""
    if salt is None:
        salt = secrets.token_hex(16)
    hashed = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return hashed, salt


def validate_registration_input(username, email, password, phone):
    if not username or len(username.strip()) < 3:
        raise AuthError("Username must be at least 3 characters.")
    if not email or not EMAIL_REGEX.match(email.strip()):
        raise AuthError("Please enter a valid email address.")
    if not password or len(password) < 6:
        raise AuthError("Password must be at least 6 characters.")
    if phone and not re.match(r"^\+?\d{7,15}$", phone.strip()):
        raise AuthError("Phone number format looks invalid (digits only, optional leading +).")


class AuthManager:
    def __init__(self, db: DBManager):
        self.db = db

    def register(self, username, email, password, phone, role="User",
                 security_question=None, security_answer=None):
        validate_registration_input(username, email, password, phone)

        if self.db.get_user_by_username(username):
            raise AuthError(f"Username '{username}' is already taken.")
        if self.db.get_user_by_email(email):
            raise AuthError(f"Email '{email}' is already registered.")

        password_hash, salt = hash_password(password)

        security_answer_hash = None
        if security_answer:
            security_answer_hash, _ = hash_password(security_answer.lower().strip(), salt)

        try:
            self.db.create_user(
                username=username.strip(),
                email=email.strip(),
                password_hash=password_hash,
                salt=salt,
                phone=phone.strip() if phone else "",
                role=role,
                security_question=security_question,
                security_answer_hash=security_answer_hash,
            )
        except DatabaseError as e:
            raise AuthError(str(e))

        return self.db.get_user_by_username(username)

    def login(self, username, password):
        user = self.db.get_user_by_username(username)
        if not user:
            raise AuthError("Invalid username or password.")

        # Check lockout
        if user["locked_until"]:
            locked_until = datetime.strptime(user["locked_until"], "%Y-%m-%d %H:%M:%S")
            if datetime.now() < locked_until:
                remaining = int((locked_until - datetime.now()).total_seconds() / 60) + 1
                raise AuthError(
                    f"Account locked due to too many failed attempts. "
                    f"Try again in about {remaining} minute(s)."
                )
            else:
                self.db.reset_failed_attempts(user["id"])
                user = self.db.get_user_by_username(username)

        computed_hash, _ = hash_password(password, user["salt"])
        if computed_hash != user["password_hash"]:
            self.db.increment_failed_attempts(user["id"])
            attempts = user["failed_attempts"] + 1
            remaining_tries = MAX_FAILED_ATTEMPTS - attempts

            if attempts >= MAX_FAILED_ATTEMPTS:
                locked_until = (datetime.now() + timedelta(minutes=LOCKOUT_MINUTES)) \
                    .strftime("%Y-%m-%d %H:%M:%S")
                self.db.set_lock(user["id"], locked_until)
                raise AuthError(
                    f"Too many failed attempts. Account locked for {LOCKOUT_MINUTES} minutes."
                )

            raise AuthError(
                f"Invalid username or password. {remaining_tries} attempt(s) remaining "
                "before lockout."
            )

        self.db.reset_failed_attempts(user["id"])
        return user

    def forgot_password(self, username, security_answer, new_password):
        user = self.db.get_user_by_username(username)
        if not user:
            raise AuthError("Invalid username.")
        if not user["security_question"]:
            raise AuthError("No security question set up for this account.")

        answer_hash, _ = hash_password(security_answer.lower().strip(), user["salt"])
        if answer_hash != user["security_answer_hash"]:
            raise AuthError("Security answer is incorrect.")

        if len(new_password) < 6:
            raise AuthError("New password must be at least 6 characters.")

        new_hash, new_salt = hash_password(new_password)
        self.db.update_user_field(user["id"], "password_hash", new_hash)
        self.db.update_user_field(user["id"], "salt", new_salt)
        self.db.reset_failed_attempts(user["id"])
        return True
