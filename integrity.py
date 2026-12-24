"""HMAC-SHA-256 integrity protection for loan decisions and audit records.

HMAC uses a secret key, so an attacker who edits a database row cannot
recompute a valid tag. This detects tampering; it does not hide the data
(that is encryption's job) and it is not a digital signature (which would
also give non-repudiation via asymmetric keys).
"""
import hashlib
import hmac
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
_KEY_FILE = BASE_DIR / "database" / ".hmac_key"


def _load_key() -> bytes:
    env_key = os.environ.get("SECUREVAULT_HMAC_KEY")
    if env_key:
        return env_key.encode()
    if _KEY_FILE.exists():
        return _KEY_FILE.read_bytes()
    _KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    _KEY_FILE.write_bytes(key)
    try:
        os.chmod(_KEY_FILE, 0o600)
    except OSError:
        pass
    return key


def canonical_loan_record(loan_id, customer_id, amount, status, decided_by,
                          decided_at, purpose="", term_months="") -> str:
    """Stable string form of a loan record that the HMAC is computed over.

    Loans are sealed at APPLICATION time (including purpose and term), so
    a pending amount cannot be quietly changed before approval, and the
    approval re-seals the decided record.
    """
    return (f"{loan_id}|{customer_id}|{amount}|{purpose}|{term_months}|"
            f"{status}|{decided_by}|{decided_at}")


def compute_hmac(message: str) -> str:
    return hmac.new(_load_key(), message.encode(), hashlib.sha256).hexdigest()


def verify_hmac(message: str, expected_tag: str) -> bool:
    """Constant-time comparison to avoid timing attacks."""
    if not expected_tag:
        return False
    return hmac.compare_digest(compute_hmac(message), expected_tag)
