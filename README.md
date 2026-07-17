# 🔐 Advanced SQLite-Based User Management System

A CLI-based Python application that manages users with full CRUD
operations, secure authentication (hashed + salted passwords), an
admin panel, and a real SQLite database — no external dependencies.

## 🎥 Demo Video

Watch here: [Demo Video Link](https://drive.google.com/file/d/17w2wCDFEGrY-7EMYNjh7Hx49yTkcteKF/view?usp=sharing)

## 📁 Project Structure

```
user_management_system/
├── main.py             # CLI menu / entry point
├── db_manager.py         # ALL SQLite queries (parameterized, injection-safe)
├── auth.py               # Registration, login, hashing, lockout, forgot password
├── user_profile.py        # Logged-in user's own CRUD operations
├── admin.py               # Admin panel: view/search/filter/delete/export
├── requirements.txt        # (standard library only - no installs needed)
├── data/
│   └── sample_users.db     # Pre-populated sample database (3 demo users)
└── README.md
```

## ⚙️ 1. Setup

No external packages are required — this project only uses Python's
standard library (`sqlite3`, `hashlib`, `secrets`, `getpass`, `csv`, `re`).

```bash
cd user_management_system
```

That's it. No `pip install` needed.

## ▶️ 2. Run the App

```bash
python main.py
```

On first run, a fresh database is created at `data/users.db` (empty —
you register your own users). If you want to explore the pre-made demo
data instead, copy `data/sample_users.db` over `data/users.db` before
running, or point `DBManager(db_path=...)` at the sample file.

### Demo accounts in `sample_users.db`

| Username     | Password      | Role  |
|--------------|---------------|-------|
| admin_demo   | AdminPass123  | Admin |
| john_doe     | JohnPass123   | User  |
| sara_khan    | SaraPass123   | User  |

Menu:

```
1. Register
2. Login
3. View Profile
4. Update Profile
5. Delete Account
6. Admin Panel
7. Forgot Password
8. Logout
9. Exit
```

- **Register** – create a new account (username, email, password, phone,
  optional security question for password recovery). You can also mark
  an account as Admin during registration, for testing the Admin Panel.
- **Login** – authenticate with username + password. Locks the account
  for 5 minutes after 3 failed attempts (bonus security feature).
- **View Profile** – see your own account details.
- **Update Profile** – change your email, phone, or password.
- **Delete Account** – permanently remove your own account (confirmation required).
- **Admin Panel** – (Admin role only) view all users, search by
  username/email, filter by role, delete any user, export users to CSV.
- **Forgot Password** – reset your password using your security question,
  without needing to know your old password.
- **Logout / Exit** – as expected.

## 🗄 Database Schema (`users` table)

| Column                | Type    | Notes                              |
|-----------------------|---------|-------------------------------------|
| id                    | INTEGER | Primary key, auto-increment         |
| username              | TEXT    | Unique                              |
| email                 | TEXT    | Unique                              |
| password_hash         | TEXT    | SHA-256(salt + password)            |
| salt                  | TEXT    | Random per-user salt                |
| phone                 | TEXT    |                                     |
| role                  | TEXT    | 'User' or 'Admin'                   |
| failed_attempts       | INTEGER | For login lockout                   |
| locked_until          | TEXT    | Timestamp, NULL if not locked        |
| security_question     | TEXT    | For forgot-password recovery         |
| security_answer_hash  | TEXT    | Hashed, never stored in plain text   |
| created_at            | TEXT    | Timestamp                          |

## 🛡 Security & Error Handling

- **Password hashing** – every password is hashed with SHA-256 plus a
  unique random salt per user (via `secrets.token_hex`). Plain-text
  passwords are never stored or logged.
- **Parameterized queries everywhere** – every single SQL query in
  `db_manager.py` uses `?` placeholders, never raw string
  concatenation, which prevents SQL injection.
- **Password input hidden** – uses `getpass` so passwords aren't echoed
  to the terminal.
- **Login lockout** – 3 failed attempts locks the account for 5 minutes.
- **Field allow-listing** – profile update functions only allow a fixed
  set of column names to be updated, so user input can never control
  which database column gets modified.
- **Clear exception handling** – `AuthError`, `ProfileError`,
  `AdminError`, and `DatabaseError` are raised with specific, readable
  messages instead of raw stack traces.

## 🌟 Bonus Features Included

- Login attempt limit with timed account lockout
- Forgot-password flow via a security question (no email/SMS needed)
- Role-based access control — Admin Panel is blocked for non-admins
- CSV export of the user list (sensitive fields like password hashes
  are excluded from the export)

## 🚀 Possible Extensions

- Tkinter GUI
- Email-based password reset (real email dispatch)
- JWT/session-token based auth for a web version

## 📄 License

Free to use for learning and educational purposes.
