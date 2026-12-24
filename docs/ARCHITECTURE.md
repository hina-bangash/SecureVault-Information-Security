# SecureVault Architecture

SecureVault is a modular Flask application backed by SQLite. Routes and session handling live in `app.py`; each security control is implemented in a focused module so it can be reviewed and tested independently.

## Components

| Component | Responsibility |
|---|---|
| `app.py` | Routes, login/MFA flow, dashboards, loan workflow, CSRF protection, security headers, error pages |
| `auth.py` | Argon2id password hashing and verification, TOTP generation/verification, password policy, lockout constants |
| `access_control.py` | Single RBAC permission matrix plus `login_required` and `permission_required` route guards |
| `encryption.py` | AES-256-GCM encryption/decryption with per-message nonce and context-binding associated data |
| `integrity.py` | Canonical loan-record format and HMAC-SHA-256 seal creation/verification |
| `audit.py` | HMAC-sealed, hash-chained audit entries and chain verification |
| `network_security.py` | Reference firewall policy, hardening checklist, ARP-spoofing detector, live ARP-table reader |
| `database.py` | SQLite schema, fictional demo seed data, encrypted-field insertion, initial loan seals |
| `templates/` + `static/` | Server-rendered interface |
| `tests/` | End-to-end and unit-style `unittest` coverage using a temporary database |

## Request flow

1. The browser connects over HTTPS (self-signed certificate locally; CA-issued certificate in production).
2. `app.py` applies CSRF validation to POST requests and checks that a signed-in account is still active.
3. Protected routes pass through the RBAC guard for the required permission. A signed-in user without that permission receives HTTP 403 and the attempt is audit-logged.
4. Route handlers read/write SQLite through parameterised queries, decrypt sensitive fields only for authorised views, and seal loan/audit changes with HMAC-SHA-256.
5. Responses carry CSP, frame, content-type, referrer and (on HTTPS) HSTS headers.

## Data model

- `users`: username, Argon2id password hash, role, display name, AES-GCM-encrypted TOTP secret, optional linked customer, lockout counters/state, active flag.
- `customers`: fictional contact details plus AES-GCM ciphertext for national ID, monthly income and repayment history.
- `loans`: customer, amount, purpose, term, status, decision metadata and HMAC seal.
- `audit_logs`: timestamp, username, action, details, source IP, previous-entry tag and HMAC tag.

## Key handling

Encryption, HMAC and Flask session secrets are read from environment variables when supplied. For local evaluation only, missing values are generated into git-ignored files under `database/`. A production deployment should use a secrets manager or KMS/HSM, key rotation and a managed database.
