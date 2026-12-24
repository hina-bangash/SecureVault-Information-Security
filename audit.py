"""Tamper-evident audit logging with a hash chain.

Each row's HMAC covers the PREVIOUS row's tag plus timestamp, username,
action, details AND IP address. Editing any field (including IP) breaks
that row's tag, and DELETING a row breaks the chain link of the next
row — both are flagged on the Audit Logs page. Even the IT Administrator
cannot rewrite history silently.
"""
from datetime import datetime, timezone

from integrity import compute_hmac, verify_hmac

GENESIS = "GENESIS"


def _message(prev_tag, timestamp, username, action, details, ip):
    return f"{prev_tag}|{timestamp}|{username}|{action}|{details}|{ip}"


def log_event(db, username: str, action: str, details: str = "", ip: str = ""):
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    last = db.execute(
        "SELECT hmac_tag FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    prev_tag = last[0] if last else GENESIS
    tag = compute_hmac(_message(prev_tag, timestamp, username, action, details, ip))
    db.execute(
        "INSERT INTO audit_logs (timestamp, username, action, details, ip_address,"
        " prev_tag, hmac_tag) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (timestamp, username, action, details, ip, prev_tag, tag),
    )
    db.commit()


def verify_log_row(row) -> bool:
    message = _message(row["prev_tag"], row["timestamp"], row["username"],
                       row["action"], row["details"], row["ip_address"])
    return verify_hmac(message, row["hmac_tag"])


def verify_chain(rows_ascending):
    """Return set of row ids whose chain link or tag is broken.

    A deleted row shows up here: the following row's prev_tag no longer
    matches the tag of the row before it.
    """
    broken = set()
    expected_prev = GENESIS
    for row in rows_ascending:
        if row["prev_tag"] != expected_prev or not verify_log_row(row):
            broken.add(row["id"])
        expected_prev = row["hmac_tag"]
    return broken
