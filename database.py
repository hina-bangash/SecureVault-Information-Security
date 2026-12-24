"""SQLite database: schema creation and fictional demo seed data.

Sensitive customer fields (national ID, income, repayment history) are
stored ONLY as AES-256-GCM ciphertext. Passwords are stored ONLY as
Argon2id hashes. All seed people/numbers below are fictional.
"""
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from auth import hash_password, new_totp_secret
from encryption import encrypt_text
from integrity import canonical_loan_record, compute_hmac

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("SECUREVAULT_DB", BASE_DIR / "database" / "securevault.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('customer','loan_officer','auditor','admin')),
    full_name TEXT NOT NULL,
    totp_secret_enc TEXT NOT NULL,
    customer_id INTEGER REFERENCES customers(id),
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    mfa_failed_attempts INTEGER NOT NULL DEFAULT 0,
    mfa_locked_until TEXT,
    is_active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS customers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    national_id_enc TEXT NOT NULL,
    monthly_income_enc TEXT NOT NULL,
    repayment_history_enc TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS loans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    amount INTEGER NOT NULL,
    purpose TEXT NOT NULL,
    term_months INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'Pending'
        CHECK (status IN ('Pending','Approved','Rejected')),
    applied_at TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    decision_note TEXT,
    hmac_tag TEXT
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    prev_tag TEXT NOT NULL DEFAULT 'GENESIS',
    hmac_tag TEXT NOT NULL
);
"""

# Fictional demo accounts. No demo password is stored in source code:
# set SECUREVAULT_DEMO_PASSWORD in your local environment before the
# first run; that value is used for every seeded demo account and is
# stored only as an Argon2id hash. MFA secrets are generated randomly
# at seed time and stored AES-GCM encrypted. The local operator can
# enrol them in an authenticator app only by explicitly opting in to
# a one-time console display during that first seed (see README).
DEMO_USERS = [
    # username, role, full name, linked customer index
    ("customer1", "customer", "Ayesha Khan (Demo Customer)", 0),
    ("customer2", "customer", "Bilal Ahmed (Demo Customer)", 1),
    ("officer1", "loan_officer", "Sara Malik (Loan Officer)", None),
    ("auditor1", "auditor", "Omar Farooq (Auditor)", None),
    ("admin1", "admin", "Fatima Noor (IT Administrator)", None),
]


def _demo_password():
    value = os.environ.get("SECUREVAULT_DEMO_PASSWORD")
    if not value:
        raise RuntimeError(
            "Set SECUREVAULT_DEMO_PASSWORD before first run so demo "
            "accounts can be seeded without a password in source code.")
    return value

DEMO_CUSTOMERS = [
    ("Ayesha Khan", "ayesha.demo@example.com", "0300-0000001",
     "35202-0000001-1", "PKR 85,000", "12/12 instalments paid on time; no defaults."),
    ("Bilal Ahmed", "bilal.demo@example.com", "0300-0000002",
     "35202-0000002-2", "PKR 60,000", "8/10 instalments on time; 2 paid late."),
    ("Chen Wei", "chen.demo@example.com", "0300-0000003",
     "35202-0000003-3", "PKR 120,000", "New customer; no repayment history yet."),
    ("Dana Iqbal", "dana.demo@example.com", "0300-0000004",
     "35202-0000004-4", "PKR 45,000", "6/6 instalments paid on time."),
]

# customer index, amount PKR, purpose, term, status, decided_by
DEMO_LOANS = [
    (0, 150000, "Small tailoring business equipment", 12, "Approved", "officer1"),
    (1, 80000, "Motorcycle for delivery work", 10, "Pending", None),
    (2, 250000, "Shop inventory expansion", 18, "Pending", None),
    (3, 50000, "Home sewing machine and materials", 8, "Rejected", "officer1"),
    (0, 60000, "School fees for two children", 6, "Pending", None),
]


def get_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(seed=True):
    """Create tables and, on first run, insert fictional demo data."""
    db = get_db()
    db.executescript(SCHEMA)
    # Migration for databases created before MFA lockout existed.
    cols = {row[1] for row in db.execute("PRAGMA table_info(users)")}
    if "mfa_failed_attempts" not in cols:
        db.execute("ALTER TABLE users ADD COLUMN mfa_failed_attempts INTEGER NOT NULL DEFAULT 0")
    if "mfa_locked_until" not in cols:
        db.execute("ALTER TABLE users ADD COLUMN mfa_locked_until TEXT")
    audit_cols = {row[1] for row in db.execute("PRAGMA table_info(audit_logs)")}
    if "prev_tag" not in audit_cols:
        db.execute("ALTER TABLE audit_logs ADD COLUMN prev_tag TEXT NOT NULL DEFAULT 'GENESIS'")
    if seed and db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        customer_ids = []
        for name, email, phone, nid, income, history in DEMO_CUSTOMERS:
            cur = db.execute(
                "INSERT INTO customers (full_name,email,phone,national_id_enc,"
                "monthly_income_enc,repayment_history_enc,created_at) VALUES (?,?,?,?,?,?,?)",
                (name, email, phone, "", "", "", now),
            )
            cid = cur.lastrowid
            # AAD binds each ciphertext to this customer + column, so a
            # ciphertext swapped from another row fails decryption.
            db.execute(
                "UPDATE customers SET national_id_enc=?, monthly_income_enc=?,"
                " repayment_history_enc=? WHERE id=?",
                (encrypt_text(nid, f"{cid}:national_id"),
                 encrypt_text(income, f"{cid}:monthly_income"),
                 encrypt_text(history, f"{cid}:repayment_history"), cid))
            customer_ids.append(cid)
        demo_password = _demo_password()
        show_enrolment = os.environ.get(
            "SECUREVAULT_SHOW_DEMO_MFA_ENROLMENT") == "1"
        enrolment = []
        for username, role, full_name, cust_idx in DEMO_USERS:
            # Random per-user MFA secret, stored only as AES-GCM ciphertext
            # bound to the username. Nothing in source code can generate codes.
            totp_secret = new_totp_secret()
            if show_enrolment:
                enrolment.append((username, totp_secret))
            secret_enc = encrypt_text(totp_secret, f"{username}:totp_secret")
            db.execute(
                "INSERT INTO users (username,password_hash,role,full_name,totp_secret_enc,customer_id)"
                " VALUES (?,?,?,?,?,?)",
                (username, hash_password(demo_password), role, full_name, secret_enc,
                 customer_ids[cust_idx] if cust_idx is not None else None),
            )
        for cust_idx, amount, purpose, term, status, decided_by in DEMO_LOANS:
            decided_at = now if decided_by else None
            cur = db.execute(
                "INSERT INTO loans (customer_id,amount,purpose,term_months,status,applied_at,"
                "decided_by,decided_at,decision_note) VALUES (?,?,?,?,?,?,?,?,?)",
                (customer_ids[cust_idx], amount, purpose, term, status, now,
                 decided_by, decided_at,
                 "Demo decision seeded for integrity verification." if decided_by else None),
            )
            tag = compute_hmac(canonical_loan_record(
                cur.lastrowid, customer_ids[cust_idx], amount, status,
                decided_by, decided_at, purpose, term))
            db.execute("UPDATE loans SET hmac_tag=? WHERE id=?", (tag, cur.lastrowid))
        if enrolment:
            # One-time, explicit local-operator opt-in only: these fictional
            # demo secrets are shown once so they can be added to an
            # authenticator app. They are never written to a file or log.
            print("\nSecureVault local demo MFA enrolment (shown once):")
            print("Add each secret to your authenticator app, then unset "
                  "SECUREVAULT_SHOW_DEMO_MFA_ENROLMENT. Do not share or save "
                  "this output.")
            for username, totp_secret in enrolment:
                print(f"  {username}: {totp_secret}")
            print()
    db.commit()
    db.close()


if __name__ == "__main__":
    init_db()
    print(f"Database ready at {DB_PATH}")
