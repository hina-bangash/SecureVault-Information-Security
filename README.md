# SecureVault

SecureVault is a security-focused micro-finance loan management web application built with Python, Flask and SQLite. It demonstrates how authentication, encryption, integrity protection, role-based access control and audit logging can be combined in a working application rather than treated as isolated features.

All people, accounts and financial records in the seeded data are fictional and intended for local demonstration.

![Loan Officer dashboard](screenshots/03-loan-officer-dashboard.png)

## What the application does

SecureVault supports four roles — Customer, Loan Officer, Auditor and IT Administrator — each with a separate dashboard and a backend-enforced permission set.

- Customers view their own profile and loans and apply for new loans.
- Loan Officers review customers and approve or reject loan applications.
- Auditors review customer and loan records, verify record integrity, inspect audit logs and open the security monitoring page.
- IT Administrators manage user accounts, audit logs, integrity checks and security monitoring, but deliberately cannot access customer or loan data.

Sensitive customer fields are encrypted before storage. Loan records and audit entries are integrity-sealed so unauthorised database edits can be detected. Security-relevant actions are written to a hash-chained audit log.

## Security features

### Authentication

- Passwords are hashed with **Argon2id** (`time_cost=3`, `memory_cost=65536`, `parallelism=2`) and a random salt.
- Login requires a second step: a six-digit **TOTP** code (`pyotp`, one-step verification window).
- TOTP secrets are generated per user and stored encrypted with AES-256-GCM.
- Five failed password attempts lock the account for 15 minutes. Repeated MFA failures are separately rate-limited and locked.
- A per-IP failed-login limit provides an additional brute-force control.
- Unknown usernames and wrong passwords return the same generic response, and a dummy Argon2id verification is performed for unknown users to reduce timing-based account enumeration.
- Password changes enforce a minimum policy: at least 10 characters with upper-case, lower-case, digit and symbol characters.

![MFA verification](screenshots/02-mfa-verification.png)

### Encryption at rest

- National ID, monthly income, repayment history and TOTP secrets are encrypted with **AES-256-GCM** through the `cryptography` library.
- Every encryption uses a fresh 96-bit nonce.
- Associated data binds each ciphertext to its customer and field, or to the username for a TOTP secret. Copying ciphertext into another row or column therefore fails authentication instead of decrypting silently.
- The national ID is masked by default for staff. Revealing it is an explicit, audit-logged action.

![Decrypted customer record in an authorised view](screenshots/05-customer-record-revealed.png)

### Integrity protection

- Loan records are sealed with **HMAC-SHA-256** when an application is created and re-sealed when a decision is recorded.
- The HMAC covers the loan and customer identifiers, amount, purpose, term, status, decision maker and decision time.
- Audit entries are also HMAC-sealed and chained to the previous entry, so editing or deleting an earlier audit record breaks verification.
- The Integrity page recomputes every loan seal and includes a safe in-memory tamper simulation that demonstrates detection without modifying the database.

![HMAC integrity verification and tamper detection](screenshots/13-tamper-simulation-detected.png)

### Role-based access control

Permissions are defined in one matrix in `access_control.py` and checked on the server for every protected route. Hiding a link in the interface is never the only control: a customer who manually opens another customer's record receives HTTP 403.

| Capability | Customer | Loan Officer | Auditor | IT Administrator |
|---|:---:|:---:|:---:|:---:|
| View own profile and loans | Yes | — | — | — |
| Apply for a loan | Yes | — | — | — |
| View customers and loans | — | Yes | Yes | — |
| Approve or reject loans | — | Yes | — | — |
| Reveal masked national ID | Own record | Yes, logged | Yes, logged | — |
| View audit logs | — | — | Yes | Yes |
| Verify integrity | — | — | Yes | Yes |
| View security monitoring | — | — | Yes | Yes |
| Manage user accounts | — | — | — | Yes |

![Backend access denial](screenshots/09-access-denied-403.png)

### Sessions, CSRF and transport

- HTTPS is the default. For local use the application generates a self-signed certificate on first run; a browser warning is expected with that certificate.
- Session cookies are `HttpOnly`, `SameSite=Lax`, `Secure` in HTTPS mode, and sessions expire after 30 minutes.
- The session is cleared after the password step to reduce session-fixation risk, and deactivated accounts lose access even if they still hold a session cookie.
- Every POST form requires a per-session CSRF token, compared in constant time.
- Responses include a restrictive Content Security Policy, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, a same-origin referrer policy and HSTS on secure requests.

### Audit logging

Login successes and failures, MFA events, loan applications and decisions, sensitive-record reveals, integrity checks, access denials, account changes and controlled ARP tests are recorded with timestamp, username, action, details and source IP. Each entry is HMAC-sealed and linked to the previous entry.

![Hash-chained audit logs](screenshots/11-audit-logs.png)

### Network security

The Security page combines application security counters with network-defence tooling implemented in `network_security.py`:

- a reference default-deny firewall policy;
- a server/workstation hardening checklist;
- an ARP-spoofing detector that flags an IP suddenly claimed by a new MAC address, or one MAC claiming multiple IP addresses;
- a controlled, clearly labelled simulated ARP test that runs sample observations through the real detector without sending spoofed packets or modifying a network;
- a read-only view of the host machine's current ARP table where the operating system exposes it;
- reference firewall setup scripts for Linux (`docs/linux_firewall_setup.sh`, dry-run by default) and Windows (`docs/windows_firewall_setup.ps1`).

![Security monitoring and ARP detection](screenshots/14-security-network-arp.png)

## Technology stack

| Layer | Technology |
|---|---|
| Language | Python 3.10+ |
| Web framework | Flask 3 |
| Database | SQLite |
| Password hashing | Argon2id (`argon2-cffi`) |
| MFA | TOTP (`pyotp`) |
| Encryption | AES-256-GCM (`cryptography`) |
| Integrity | HMAC-SHA-256 (Python `hmac` / `hashlib`) |
| Interface | Server-rendered Jinja templates and CSS |
| Tests | Python `unittest` |

## Architecture

```text
Browser
   |
   | HTTPS
   v
Flask application (app.py)
   |-- Authentication ............ auth.py
   |-- RBAC permission matrix .... access_control.py
   |-- AES-256-GCM encryption .... encryption.py
   |-- HMAC integrity ............ integrity.py
   |-- Hash-chained audit log .... audit.py
   |-- ARP / firewall policy ..... network_security.py
   |
   v
SQLite database (database.py)
   users | customers | loans | audit_logs
```

The application is intentionally modular: each security control lives in a focused module that can be read and tested independently, while `app.py` coordinates routes, sessions and page rendering. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md) for more detail.

## Application workflow

1. A user signs in with a username and password.
2. The application verifies the Argon2id password hash, checks lockout state and then requires a TOTP code.
3. After MFA, the user reaches a dashboard limited to their role.
4. A customer applies for a loan; the new loan is HMAC-sealed immediately.
5. A Loan Officer reviews the customer record — sensitive fields are decrypted only for the authorised view and the national ID stays masked unless explicitly revealed — and approves or rejects the loan.
6. The decision re-seals the loan record and is written to the audit log.
7. An Auditor or IT Administrator can verify loan seals and the audit chain, and investigate access-denied or failed-login events on the Security page.

## Running locally

### Prerequisites

- Python 3.10 or newer
- `pip`

### Setup

```bash
git clone <repository-url>
cd SecureVault-Information-Security
python -m venv .venv
```

Activate the virtual environment:

```bash
# macOS / Linux
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Choose a password for the seeded fictional demo accounts. It is read from your local environment and stored only as an Argon2id hash; no demo password exists in the source code.

```bash
# macOS / Linux
export SECUREVAULT_DEMO_PASSWORD="<choose-a-strong-local-demo-password>"

# Windows PowerShell
$env:SECUREVAULT_DEMO_PASSWORD = 'choose-a-local-demo-password'
```

For the first run only, also set `SECUREVAULT_SHOW_DEMO_MFA_ENROLMENT=1` in the same terminal. When the fictional demo accounts are seeded, each account's TOTP secret is shown once in your local console so you can add it to an authenticator app. The secrets are stored in the database only as AES-256-GCM ciphertext and are not written to a file or log by the application. Do not share or save the console output, and unset the enrolment variable immediately after enrolling.

```bash
# macOS / Linux (first run only)
export SECUREVAULT_SHOW_DEMO_MFA_ENROLMENT=1

# Windows PowerShell (first run only)
$env:SECUREVAULT_SHOW_DEMO_MFA_ENROLMENT="1"
```

Start the application:

```bash
python app.py
```

Open <https://127.0.0.1:5000>. The first run creates the SQLite database, fictional demo data, local key files and a self-signed TLS certificate. Accept the browser warning for the self-signed local certificate.

### Demo accounts

All seeded accounts use the password you set in `SECUREVAULT_DEMO_PASSWORD`.

| Username | Role |
|---|---|
| `customer1` | Customer |
| `customer2` | Customer |
| `officer1` | Loan Officer |
| `auditor1` | Auditor |
| `admin1` | IT Administrator |

Sign in with the demo password you chose, then enter the current six-digit code from the authenticator entry you enrolled for that account during the first run. There is no authenticator-enrolment interface and no distributed code-retrieval helper: enrolment is a one-time local-operator step at seed time, as described in Setup above. If you seeded the database without enrolling, delete the local demo database and seed again with the enrolment opt-in set, or provision fresh accounts through your own local administration process. A production deployment should provide proper enrolment, recovery and account-administration flows instead.

## Configuration

Copy `.env.example` as a reference for supported variables. The application reads environment variables directly; it does not load a `.env` file automatically.

| Variable | Purpose |
|---|---|
| `SECUREVAULT_DEMO_PASSWORD` | Required before first run; password for seeded fictional demo accounts |
| `SECUREVAULT_SHOW_DEMO_MFA_ENROLMENT=1` | Optional first-seed-only opt-in: show fictional demo MFA enrolment secrets once in the local console; unset immediately after enrolling |
| `SECUREVAULT_ENCRYPTION_KEY` | Base64-encoded 32-byte AES-256 key |
| `SECUREVAULT_HMAC_KEY` | Secret used for HMAC integrity tags |
| `SECUREVAULT_SECRET_KEY` | Flask session signing secret |
| `SECUREVAULT_DB` | Optional SQLite database path |
| `SECUREVAULT_TLS_CERT` / `SECUREVAULT_TLS_KEY` | Optional TLS certificate and key paths |
| `SECUREVAULT_HTTP=1` | Local-development HTTP opt-out; HTTPS is the default |
| `HOST` / `PORT` | Optional bind address and port |

When the key variables are not supplied, local key files are generated under `database/`. Those files, the database and generated certificates are excluded by `.gitignore`. In production, keys belong in a secrets manager or KMS/HSM, TLS should use a CA-issued certificate, and the app should run behind a production WSGI server or reverse proxy.

## Tests

```bash
python -m unittest discover -s tests -v
```

The suite contains 34 automated tests covering, among other areas:

- valid and invalid login and MFA for all four roles;
- password and MFA lockout behaviour;
- customer-to-customer access denial and role restrictions on loan decisions;
- loan approval and HMAC integrity verification;
- AES-GCM round-trip, tamper failure and ciphertext-swap failure;
- audit-log role gating and hash-chain edit/deletion detection;
- absence of plaintext secrets in the database;
- session cookie flags and CSRF enforcement;
- masked national ID, audit-logged reveal and administrator separation from customer data;
- controlled ARP normal/change/reset behaviour and its RBAC.

Verified result for this release: **34 tests run, 34 passed**.

## Project structure

```text
SecureVault-Information-Security/
|-- app.py                  # Flask routes, sessions, CSRF, security headers
|-- auth.py                 # Argon2id hashing, TOTP, password policy
|-- access_control.py       # RBAC permission matrix and route guards
|-- encryption.py           # AES-256-GCM field encryption
|-- integrity.py            # HMAC-SHA-256 loan seals
|-- audit.py                # HMAC hash-chained audit log
|-- network_security.py     # Firewall policy, hardening, ARP detector
|-- database.py             # SQLite schema and fictional demo seed data
|-- templates/              # Jinja page templates
|-- static/                 # Application stylesheet
|-- screenshots/            # Genuine screenshots with fictional demo data
|-- tests/                  # Automated unittest suite
|-- tools/                  # Local diagnostic helpers (no MFA code-retrieval helper)
|-- docs/                   # Architecture, security design, firewall scripts
|-- .env.example            # Sanitised configuration reference
|-- requirements.txt
`-- README.md
```

## Screenshots

The `screenshots/` folder contains genuine full-page captures from the running application using fictional demo data: login, MFA, Customer / Loan Officer / Auditor / IT Administrator dashboards, masked and revealed customer records, loan approval, loan application, HTTP 403 access denial, audit logs, integrity verification, tamper detection, security monitoring with ARP detection, and user management.

## Security scope and limitations

SecureVault is a complete local demonstration application, not a production banking system. In particular:

- SQLite and generated local key files are appropriate for local evaluation; production needs a managed database, centralised secrets management, key rotation, backups and monitoring.
- The self-signed certificate proves the TLS workflow locally but does not provide public trust; production needs a CA-issued certificate.
- The built-in ARP capture and controlled test are simulated observations passed through the real detector. They do not attack a network, and the detector is a focused heuristic rather than a full intrusion-detection system.
- The firewall policy and scripts are reference configuration. Review and adapt every rule before applying them to a machine you administer.
- There is no public registration, authenticator enrolment, password-reset email flow or payment processing.

## Team

SecureVault was developed as a team project by:

- <a href="https://www.linkedin.com/in/gul-i-hina" target="_blank" rel="noopener noreferrer">Gul I Hina</a>
- <a href="https://www.linkedin.com/in/noor-fatima-326b71409/" target="_blank" rel="noopener noreferrer">Noor Fatima</a>
- <a href="https://www.linkedin.com/in/haleema-sadia-a485332a4/" target="_blank" rel="noopener noreferrer">Haleema Sadia</a>

## Licence

No licence file is included. The repository remains without a licence until all three teammates agree on ownership and reuse terms; all rights are reserved by the project team in the meantime.
