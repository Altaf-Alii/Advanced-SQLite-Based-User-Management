"""
db_manager.py
-------------
Handles ALL database interaction (SQLite). Every other module talks to
the database only through this file - this keeps SQL in one place and
makes it easy to review for injection safety.

SECURITY NOTE: every single query below uses parameterized placeholders
(the "?" marks) instead of string formatting/concatenation. This is what
prevents SQL injection - user input is NEVER inserted directly into a
SQL string.
"""

import sqlite3
import os
from datetime import datetime


class DatabaseError(Exception):
    pass


class DBManager:
    def __init__(self, db_path="data/users.db"):
        folder = os.path.dirname(db_path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        self.db_path = db_path
        self._init_db()

    def _get_connection(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_db(self):
        conn = self._get_connection()
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    phone TEXT,
                    role TEXT NOT NULL DEFAULT 'User',
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT,
                    security_question TEXT,
                    security_answer_hash TEXT,
                    created_at TEXT NOT NULL
                )
            """)
            conn.commit()
        finally:
            conn.close()

    # ---------- CREATE ----------
    def create_user(self, username, email, password_hash, salt, phone, role,
                     security_question, security_answer_hash):
        conn = self._get_connection()
        try:
            conn.execute(
                """INSERT INTO users
                   (username, email, password_hash, salt, phone, role,
                    security_question, security_answer_hash, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (username, email, password_hash, salt, phone, role,
                 security_question, security_answer_hash,
                 datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
            conn.commit()
        except sqlite3.IntegrityError as e:
            raise DatabaseError(f"Username or email already exists. ({e})")
        finally:
            conn.close()

    # ---------- READ ----------
    def get_user_by_username(self, username):
        conn = self._get_connection()
        try:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def get_user_by_email(self, email):
        conn = self._get_connection()
        try:
            row = conn.execute(
                "SELECT * FROM users WHERE email = ?", (email,)
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def get_user_by_id(self, user_id):
        conn = self._get_connection()
        try:
            row = conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def get_all_users(self):
        conn = self._get_connection()
        try:
            rows = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def search_users(self, keyword):
        """Search by username or email using a parameterized LIKE query."""
        conn = self._get_connection()
        try:
            pattern = f"%{keyword}%"
            rows = conn.execute(
                "SELECT * FROM users WHERE username LIKE ? OR email LIKE ?",
                (pattern, pattern),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def filter_by_role(self, role):
        conn = self._get_connection()
        try:
            rows = conn.execute(
                "SELECT * FROM users WHERE role = ?", (role,)
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    # ---------- UPDATE ----------
    def update_user_field(self, user_id, field, value):
        """
        Update a single field. `field` is restricted to a safe allow-list
        (never taken directly from user input) so this can't be abused
        to inject arbitrary column names.
        """
        allowed_fields = {"username", "email", "phone", "password_hash",
                          "salt", "role", "failed_attempts", "locked_until"}
        if field not in allowed_fields:
            raise DatabaseError(f"Invalid field for update: {field}")

        conn = self._get_connection()
        try:
            conn.execute(
                f"UPDATE users SET {field} = ? WHERE id = ?", (value, user_id)
            )
            conn.commit()
        except sqlite3.IntegrityError as e:
            raise DatabaseError(f"Update failed - value may already be in use. ({e})")
        finally:
            conn.close()

    def increment_failed_attempts(self, user_id):
        conn = self._get_connection()
        try:
            conn.execute(
                "UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?",
                (user_id,),
            )
            conn.commit()
        finally:
            conn.close()

    def reset_failed_attempts(self, user_id):
        conn = self._get_connection()
        try:
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                (user_id,),
            )
            conn.commit()
        finally:
            conn.close()

    def set_lock(self, user_id, locked_until_str):
        conn = self._get_connection()
        try:
            conn.execute(
                "UPDATE users SET locked_until = ? WHERE id = ?",
                (locked_until_str, user_id),
            )
            conn.commit()
        finally:
            conn.close()

    # ---------- DELETE ----------
    def delete_user(self, user_id):
        conn = self._get_connection()
        try:
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            conn.commit()
        finally:
            conn.close()
