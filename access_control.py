"""Role-Based Access Control (RBAC), enforced on the backend.

Hiding a button in HTML is not security: every route checks the signed-in
user's role here before doing any work, so a crafted URL still gets denied.
"""
from functools import wraps

from flask import abort, redirect, session, url_for

# Permission matrix: role -> set of permissions. This single table is the
# policy; routes ask "can this role do X?" instead of scattering role names.
PERMISSIONS = {
    "customer": {"view_own_profile", "view_own_loans", "apply_loan"},
    "loan_officer": {"view_customers", "view_loans", "decide_loans", "reveal_sensitive"},
    "auditor": {"view_customers", "view_loans", "view_audit", "verify_integrity", "view_security", "reveal_sensitive"},
    # IT Admin manages accounts/security only — NO customer or loan data
    # access (least privilege).
    "admin": {"view_audit", "verify_integrity", "manage_users", "view_security"},
}

ROLE_LABELS = {
    "customer": "Customer",
    "loan_officer": "Loan Officer",
    "auditor": "Auditor",
    "admin": "IT Administrator",
}


def can(role: str, permission: str) -> bool:
    return permission in PERMISSIONS.get(role, set())


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id") or not session.get("mfa_verified"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def permission_required(permission):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id") or not session.get("mfa_verified"):
                return redirect(url_for("login"))
            if not can(session.get("role", ""), permission):
                abort(403)  # Access denied — handled by the 403 error page
            return view(*args, **kwargs)
        return wrapped
    return decorator
