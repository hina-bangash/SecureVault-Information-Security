"""Authentication: Argon2id password hashing + TOTP multi-factor auth.

Argon2id is memory-hard, which makes offline GPU cracking of a stolen
database expensive. TOTP (RFC 6238) adds a second factor: something you
have (authenticator app) on top of something you know (password).
"""
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# OWASP-recommended ballpark parameters for Argon2id on modest hardware.
_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15
# MFA is rate-limited separately: a stolen password must not allow
# unlimited guessing of the 6-digit TOTP code (only 1,000,000 options).
MAX_FAILED_MFA = 5
MFA_LOCKOUT_MINUTES = 15


def hash_password(password: str) -> str:
    """Hash a password with Argon2id and a random salt (handled internally)."""
    return _hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash, password)
    except (VerifyMismatchError, Exception):
        return False


def new_totp_secret() -> str:
    return pyotp.random_base32()


def verify_totp(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code, allowing one 30s window of clock drift."""
    if not secret or not code or not code.strip().isdigit():
        return False
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)


def current_totp(secret: str) -> str:
    """Current TOTP code for a secret (used by the automated tests)."""
    return pyotp.TOTP(secret).now()


def validate_password_policy(password: str):
    """Return an error string, or None if the password meets policy."""
    if len(password) < 10:
        return "Password must be at least 10 characters."
    if not any(c.isupper() for c in password):
        return "Password must contain an uppercase letter."
    if not any(c.islower() for c in password):
        return "Password must contain a lowercase letter."
    if not any(c.isdigit() for c in password):
        return "Password must contain a digit."
    if not any(not c.isalnum() for c in password):
        return "Password must contain a symbol (e.g. @ # !)."

    return None
