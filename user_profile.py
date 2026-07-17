"""
user_profile.py
----------------
Profile-related operations for the CURRENTLY LOGGED-IN user:
view, update, and delete their own account.
"""

from auth import hash_password, validate_registration_input, AuthError
from db_manager import DBManager, DatabaseError


class ProfileError(Exception):
    pass


def display_user(user: dict, show_sensitive=False):
    print(f"ID       : {user['id']}")
    print(f"Username : {user['username']}")
    print(f"Email    : {user['email']}")
    print(f"Phone    : {user['phone'] or '-'}")
    print(f"Role     : {user['role']}")
    print(f"Joined   : {user['created_at']}")


class ProfileManager:
    def __init__(self, db: DBManager):
        self.db = db

    def update_field(self, user_id, field, new_value):
        if field == "email":
            validate_registration_input("placeholder_ok", new_value, "placeholder6", "")
            if self.db.get_user_by_email(new_value) and \
                    self.db.get_user_by_email(new_value)["id"] != user_id:
                raise ProfileError(f"Email '{new_value}' is already in use.")
        elif field == "phone":
            if new_value and not new_value.replace("+", "").isdigit():
                raise ProfileError("Phone number should contain digits only (optional leading +).")

        try:
            self.db.update_user_field(user_id, field, new_value)
        except DatabaseError as e:
            raise ProfileError(str(e))

    def change_password(self, user_id, new_password):
        if len(new_password) < 6:
            raise ProfileError("Password must be at least 6 characters.")
        new_hash, new_salt = hash_password(new_password)
        self.db.update_user_field(user_id, "password_hash", new_hash)
        self.db.update_user_field(user_id, "salt", new_salt)

    def delete_account(self, user_id):
        self.db.delete_user(user_id)
