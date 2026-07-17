"""
main.py
-------
Entry point of the Advanced SQLite-Based User Management System.
Menu:
1. Register
2. Login
3. View Profile
4. Update Profile
5. Delete Account
6. Admin Panel
7. Forgot Password
8. Logout
9. Exit
"""

import getpass

from db_manager import DBManager
from auth import AuthManager, AuthError
from user_profile import ProfileManager, ProfileError, display_user
from admin import AdminManager, AdminError


def print_header(title: str):
    print("\n" + "=" * 45)
    print(title.center(45))
    print("=" * 45)


def get_password(prompt="Password: "):
    """
    NOTE: VS Code's terminal has a known issue where getpass can hang.
    Using input() instead for reliability (password will be visible).
    """
    return input(prompt)


def register_flow(auth: AuthManager):
    print_header("Register New User")
    username = input("Username: ").strip()
    email = input("Email: ").strip()
    password = get_password("Password: ")
    confirm = get_password("Confirm password: ")
    phone = input("Phone number (optional): ").strip()

    if password != confirm:
        print("Error: Passwords do not match.")
        return

    set_security = input("Set up a security question for password recovery? (y/n): ").strip().lower()
    security_question = None
    security_answer = None
    if set_security == "y":
        security_question = input("Security question (e.g., What is your favorite color?): ").strip()
        security_answer = get_password("Security answer: ")

    role = "User"
    make_admin = input("Register as Admin? (y/n) [only for demo/testing]: ").strip().lower()
    if make_admin == "y":
        role = "Admin"

    try:
        user = auth.register(username, email, password, phone, role,
                              security_question, security_answer)
        print(f"\nUser '{user['username']}' registered successfully as {user['role']}.")
    except AuthError as e:
        print(f"Error: {e}")


def login_flow(auth: AuthManager):
    print_header("Login")
    username = input("Username: ").strip()
    password = get_password("Password: ")

    try:
        user = auth.login(username, password)
        print(f"\nWelcome back, {user['username']}! (Role: {user['role']})")
        return user
    except AuthError as e:
        print(f"Error: {e}")
        return None


def view_profile_flow(current_user: dict):
    if not current_user:
        print("You must be logged in to view your profile.")
        return
    print_header("Your Profile")
    display_user(current_user)


def update_profile_flow(profile_mgr: ProfileManager, current_user: dict):
    if not current_user:
        print("You must be logged in to update your profile.")
        return None

    print_header("Update Profile")
    print("1. Update email")
    print("2. Update phone")
    print("3. Change password")
    choice = input("Choose option (1-3): ").strip()

    try:
        if choice == "1":
            new_email = input("New email: ").strip()
            profile_mgr.update_field(current_user["id"], "email", new_email)
            current_user["email"] = new_email
            print("Email updated.")
        elif choice == "2":
            new_phone = input("New phone: ").strip()
            profile_mgr.update_field(current_user["id"], "phone", new_phone)
            current_user["phone"] = new_phone
            print("Phone updated.")
        elif choice == "3":
            new_password = get_password("New password: ")
            confirm = get_password("Confirm new password: ")
            if new_password != confirm:
                print("Error: Passwords do not match.")
                return current_user
            profile_mgr.change_password(current_user["id"], new_password)
            print("Password changed.")
        else:
            print("Invalid option.")
    except ProfileError as e:
        print(f"Error: {e}")

    return current_user


def delete_account_flow(profile_mgr: ProfileManager, current_user: dict):
    if not current_user:
        print("You must be logged in to delete your account.")
        return current_user

    confirm = input(f"Are you sure you want to delete '{current_user['username']}'? "
                     "This cannot be undone. (yes/no): ").strip().lower()
    if confirm == "yes":
        profile_mgr.delete_account(current_user["id"])
        print("Account deleted.")
        return None
    print("Cancelled.")
    return current_user


def admin_panel_flow(admin_mgr: AdminManager, current_user: dict):
    if not current_user:
        print("You must be logged in to access the Admin Panel.")
        return

    print_header("Admin Panel")
    print("1. View all users")
    print("2. Search users")
    print("3. Filter by role")
    print("4. Delete any user")
    print("5. Export users to CSV")
    choice = input("Choose option (1-5): ").strip()

    try:
        if choice == "1":
            users = admin_mgr.view_all_users(current_user)
            print_header(f"All Users ({len(users)})")
            for u in users:
                print(f"[{u['id']}] {u['username']} | {u['email']} | {u['role']}")

        elif choice == "2":
            keyword = input("Search keyword (username/email): ").strip()
            users = admin_mgr.search_users(current_user, keyword)
            print(f"Found {len(users)} match(es):")
            for u in users:
                print(f"[{u['id']}] {u['username']} | {u['email']} | {u['role']}")

        elif choice == "3":
            role = input("Role to filter by (Admin/User): ").strip()
            users = admin_mgr.filter_by_role(current_user, role)
            print(f"Found {len(users)} user(s) with role '{role}':")
            for u in users:
                print(f"[{u['id']}] {u['username']} | {u['email']}")

        elif choice == "4":
            target_id = input("User ID to delete: ").strip()
            if not target_id.isdigit():
                print("Invalid ID.")
                return
            deleted = admin_mgr.delete_any_user(current_user, int(target_id))
            print(f"Deleted user '{deleted['username']}' (ID {deleted['id']}).")

        elif choice == "5":
            path = admin_mgr.export_to_csv(current_user)
            print(f"Users exported to: {path}")

        else:
            print("Invalid option.")

    except AdminError as e:
        print(f"Error: {e}")


def forgot_password_flow(auth: AuthManager):
    print_header("Forgot Password")
    username = input("Username: ").strip()
    user = auth.db.get_user_by_username(username)
    if not user:
        print("Error: Invalid username.")
        return
    if not user["security_question"]:
        print("Error: No security question set up for this account.")
        return

    print(f"Security question: {user['security_question']}")
    answer = get_password("Your answer: ")
    new_password = get_password("New password: ")
    confirm = get_password("Confirm new password: ")

    if new_password != confirm:
        print("Error: Passwords do not match.")
        return

    try:
        auth.forgot_password(username, answer, new_password)
        print("Password reset successfully. You can now log in with your new password.")
    except AuthError as e:
        print(f"Error: {e}")


def main():
    db = DBManager()
    auth = AuthManager(db)
    profile_mgr = ProfileManager(db)
    admin_mgr = AdminManager(db)

    current_user = None

    while True:
        print_header("User Management System")
        if current_user:
            print(f"Logged in as: {current_user['username']} ({current_user['role']})")
        else:
            print("Not logged in.")

        print("1. Register")
        print("2. Login")
        print("3. View Profile")
        print("4. Update Profile")
        print("5. Delete Account")
        print("6. Admin Panel")
        print("7. Forgot Password")
        print("8. Logout")
        print("9. Exit")
        choice = input("Select an option (1-9): ").strip()

        if choice == "1":
            register_flow(auth)
        elif choice == "2":
            result = login_flow(auth)
            if result:
                current_user = result
        elif choice == "3":
            view_profile_flow(current_user)
        elif choice == "4":
            current_user = update_profile_flow(profile_mgr, current_user)
        elif choice == "5":
            current_user = delete_account_flow(profile_mgr, current_user)
        elif choice == "6":
            admin_panel_flow(admin_mgr, current_user)
        elif choice == "7":
            forgot_password_flow(auth)
        elif choice == "8":
            current_user = None
            print("Logged out.")
        elif choice == "9":
            print("Goodbye!")
            break
        else:
            print("Invalid choice. Please select 1-9.")


if __name__ == "__main__":
    main()
