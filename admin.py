"""
admin.py
--------
Admin-only operations: view all users, search, filter by role,
delete any user, and export the user list to CSV.
"""

import csv
import os
from db_manager import DBManager


class AdminError(Exception):
    pass


class AdminManager:
    def __init__(self, db: DBManager):
        self.db = db

    def require_admin(self, current_user: dict):
        if not current_user or current_user.get("role") != "Admin":
            raise AdminError("Access denied. Admin role required.")

    def view_all_users(self, current_user: dict):
        self.require_admin(current_user)
        return self.db.get_all_users()

    def search_users(self, current_user: dict, keyword: str):
        self.require_admin(current_user)
        return self.db.search_users(keyword)

    def filter_by_role(self, current_user: dict, role: str):
        self.require_admin(current_user)
        return self.db.filter_by_role(role)

    def delete_any_user(self, current_user: dict, target_user_id: int):
        self.require_admin(current_user)
        target = self.db.get_user_by_id(target_user_id)
        if not target:
            raise AdminError(f"No user found with ID {target_user_id}.")
        self.db.delete_user(target_user_id)
        return target

    def export_to_csv(self, current_user: dict, path="data/users_export.csv"):
        self.require_admin(current_user)
        users = self.db.get_all_users()
        if not users:
            raise AdminError("No users to export.")

        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)

        # Exclude sensitive fields from the export
        safe_fields = ["id", "username", "email", "phone", "role", "created_at"]

        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=safe_fields)
            writer.writeheader()
            for u in users:
                writer.writerow({k: u[k] for k in safe_fields})

        return path
