# SecureVault Security Design

This document summarises the controls implemented in the application and the reasoning behind them. It describes the local demonstration build honestly, including where production hardening would differ.

## Authentication

Passwords are never stored or compared in plaintext. Argon2id provides salted, memory-hard hashing, which raises the cost of offline guessing if the database is exposed. TOTP MFA adds a possession factor, and its secret is stored AES-GCM encrypted rather than beside the password hash in readable form.

Account lockout, separate MFA throttling and a per-IP failed-login limit slow online guessing. Generic login errors plus dummy Argon2id verification for unknown users reduce account enumeration through response content and timing.

## Authorisation

Authorisation is role-based and enforced on the server through one permission matrix. The most important separation is that the IT Administrator can manage accounts and inspect security evidence but cannot read customer or loan records, while only the Loan Officer can decide loans and the Auditor is read-only for business records. Direct URL access is tested and returns HTTP 403 where a role lacks permission.

## Confidentiality

AES-256-GCM protects sensitive fields at rest and authenticates each ciphertext. Associated data binds ciphertext to its record and field, preventing silent ciphertext swapping. HTTPS protects data in transit; the local self-signed certificate demonstrates the TLS flow but must be replaced by a CA-issued certificate for public trust.

National IDs are masked by default for staff. A reveal is explicit and audit-logged, reducing casual exposure while preserving an accountable path for legitimate work.

## Integrity and accountability

Encryption hides data; it does not by itself prove that visible business values were not edited. Loan records therefore carry HMAC-SHA-256 seals created at application time and renewed at decision time. Audit entries are individually sealed and chained to the previous entry, so modification or deletion is detectable during verification.

## Browser and session controls

Sessions use HttpOnly, SameSite=Lax and Secure cookies in HTTPS mode, expire after 30 minutes, are cleared across the MFA boundary, and stop working immediately when an account is deactivated. CSRF tokens protect every POST form. CSP and related response headers reduce script-injection, framing and content-sniffing risk.

## Network controls

The application includes a default-deny reference firewall policy, hardening checklist, host ARP-table reader and an ARP anomaly detector. The detector flags an IP claimed by a new MAC or one MAC claiming several IPs. Its built-in capture and controlled test are simulated inputs to the real detection logic; they are not a network attack and not a substitute for a managed IDS/IPS.

## Production differences

A production deployment would additionally need a CA-issued certificate, production WSGI/reverse-proxy hosting, a managed database, secrets in a KMS/HSM with rotation, authenticator enrolment and recovery flows, centralised logging/monitoring, tested backups and a formal incident-response process.
