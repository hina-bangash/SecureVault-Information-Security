"""SecureVault Micro-Finance — security-focused loan management application.

Run:  python app.py   then open https://127.0.0.1:5000
Demo accounts and MFA instructions are in README.md.

Security summary:
- Argon2id password hashing + TOTP MFA + brute-force lockout (auth.py)
- AES-256-GCM encryption of sensitive customer fields (encryption.py)
- HMAC-SHA-256 integrity tags on loan decisions + audit logs (integrity.py)
- Backend RBAC on every route (access_control.py)
- Secure session cookies, CSRF tokens, security headers (below)
"""
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)

from access_control import ROLE_LABELS, can, login_required, permission_required
from audit import log_event, verify_chain, verify_log_row
from auth import (LOCKOUT_MINUTES, MAX_FAILED_LOGINS, MAX_FAILED_MFA,
                  MFA_LOCKOUT_MINUTES, hash_password, validate_password_policy,
                  verify_password, verify_totp)
from database import get_db, init_db
from encryption import decrypt_text
from integrity import canonical_loan_record, compute_hmac, verify_hmac
from network_security import (FIREWALL_RULES, HARDENING_CHECKLIST,
                              SIMULATED_ARP_CAPTURE, detect_arp_spoofing,
                              read_live_arp_table)

BASE_DIR = Path(__file__).resolve().parent
# Verified against when the username does not exist, so unknown-user and
# wrong-password responses take the same Argon2 time (no enumeration).
_DUMMY_HASH = ("$argon2id$v=19$m=65536,t=3,p=2$lYx1OSZxmJbd2VKypch4jA"
               "$rN0jKTsla7Ms9NRZtouL2I3sRppNfV1nKGvQrNWUgvA")
MAX_FAILED_PER_IP = 20
IP_WINDOW_MINUTES = 15


def _secret_key():
    env = os.environ.get("SECUREVAULT_SECRET_KEY")
    if env:
        return env
    key_file = BASE_DIR / "database" / ".flask_secret"
    if key_file.exists():
        return key_file.read_text().strip()
    key_file.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_hex(32)
    key_file.write_text(value)
    return value


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=_secret_key(),
        # Session security: HttpOnly (no JS access), SameSite=Lax (CSRF defence),
        # Secure by default because the app serves HTTPS (see __main__ below).
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SECUREVAULT_HTTP") != "1",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    )
    if test_config:
        app.config.update(test_config)

    init_db()

    # ---------- helpers ----------
    def db():
        if "db" not in g:
            g.db = get_db()
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    @app.context_processor
    def inject_globals():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(16)
        return {"csrf_token": session["csrf_token"], "role_labels": ROLE_LABELS,
                "can": can, "current_role": session.get("role")}

    @app.before_request
    def csrf_protect():
        if request.method == "POST":
            token = request.form.get("csrf_token", "")
            # Compare as bytes: compare_digest on str raises TypeError for
            # non-ASCII input, which would crash with a 500.
            if not secrets.compare_digest(token.encode("utf-8", "ignore"),
                                          session.get("csrf_token", "").encode()):
                abort(400, "Invalid CSRF token. Please reload the page and try again.")

    @app.before_request
    def enforce_active_account():
        # A deactivated account loses access immediately, even with a
        # live session cookie.
        if session.get("user_id"):
            row = db().execute("SELECT is_active FROM users WHERE id=?",
                               (session["user_id"],)).fetchone()
            if row is None or not row["is_active"]:
                session.clear()
                flash("Your account has been deactivated. Contact IT.", "error")
                return redirect(url_for("login"))

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; img-src 'self' data:; "
            "script-src 'self'; frame-ancestors 'none'")
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    def audit(action, details=""):
        log_event(db(), session.get("username", "anonymous"), action, details,
                  request.remote_addr or "")

    def decrypt_or_flag(value, aad=None):
        try:
            return decrypt_text(value, aad)
        except ValueError:
            return "⚠ DECRYPTION FAILED — data may have been tampered with"

    def loan_integrity(loan):
        """Return True/False for decided loans, None if not decided yet."""
        if not loan["hmac_tag"]:
            return False  # every loan is sealed at application; no tag = forged
        message = canonical_loan_record(loan["id"], loan["customer_id"], loan["amount"],
                                        loan["status"], loan["decided_by"], loan["decided_at"],
                                        loan["purpose"], loan["term_months"])
        return verify_hmac(message, loan["hmac_tag"])

    # ---------- authentication ----------
    @app.route("/")
    def index():
        return redirect(url_for("dashboard" if session.get("mfa_verified") else "login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            user = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            now = datetime.now(timezone.utc)
            # Per-IP rate limit on top of the per-account lockout.
            since = (now - timedelta(minutes=IP_WINDOW_MINUTES)).isoformat()
            ip_failures = db().execute(
                "SELECT COUNT(*) FROM audit_logs WHERE action='LOGIN_FAILED' "
                "AND ip_address=? AND timestamp>=?",
                (request.remote_addr or "", since)).fetchone()[0]
            # Always run Argon2 (dummy hash for unknown users) and always
            # return the same generic error/status, so neither timing nor
            # the response reveals whether the account exists or is locked.
            password_ok = verify_password(
                user["password_hash"] if user else _DUMMY_HASH, password)
            locked = bool(user and user["locked_until"] and
                          datetime.fromisoformat(user["locked_until"]) > now)
            if locked:
                log_event(db(), username, "LOGIN_BLOCKED_LOCKED", "", request.remote_addr or "")
            if ip_failures >= MAX_FAILED_PER_IP:
                log_event(db(), username or "unknown", "LOGIN_BLOCKED_IP_LIMIT", "",
                          request.remote_addr or "")
                flash("Invalid username or password.", "error")
                return render_template("login.html"), 401
            if user and user["is_active"] and password_ok and not locked:
                db().execute("UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?",
                             (user["id"],))
                db().commit()
                session.clear()  # prevent session fixation
                session["pending_user_id"] = user["id"]
                session["csrf_token"] = secrets.token_hex(16)
                log_event(db(), username, "PASSWORD_OK_MFA_PENDING", "", request.remote_addr or "")
                return redirect(url_for("mfa"))
            # Failure: count it (brute-force defence) without revealing which
            # part was wrong.
            if user:
                failed = user["failed_logins"] + 1
                locked_until = None
                if failed >= MAX_FAILED_LOGINS:
                    locked_until = (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
                    failed = 0
                db().execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?",
                             (failed, locked_until, user["id"]))
                db().commit()
            log_event(db(), username or "unknown", "LOGIN_FAILED", "", request.remote_addr or "")
            flash("Invalid username or password.", "error")
            return render_template("login.html"), 401
        return render_template("login.html")

    @app.route("/mfa", methods=["GET", "POST"])
    def mfa():
        if not session.get("pending_user_id"):
            return redirect(url_for("login"))
        user = db().execute("SELECT * FROM users WHERE id=?",
                            (session["pending_user_id"],)).fetchone()
        if request.method == "POST":
            now = datetime.now(timezone.utc)
            # Server-side MFA rate limiting: repeated wrong codes lock the
            # MFA step temporarily, even with the correct password.
            if user and user["mfa_locked_until"] and \
                    datetime.fromisoformat(user["mfa_locked_until"]) > now:
                log_event(db(), user["username"], "MFA_BLOCKED_LOCKED", "",
                          request.remote_addr or "")
                flash("Too many incorrect codes. Please wait and try again later.", "error")
                return render_template("mfa.html"), 429
            totp_secret = None
            if user:
                try:
                    totp_secret = decrypt_text(user["totp_secret_enc"],
                                               f"{user['username']}:totp_secret")
                except ValueError:
                    totp_secret = None
            if user and totp_secret and verify_totp(totp_secret, request.form.get("code", "")):
                db().execute("UPDATE users SET mfa_failed_attempts=0, mfa_locked_until=NULL"
                             " WHERE id=?", (user["id"],))
                db().commit()
                session.clear()
                session.permanent = True
                session.update(user_id=user["id"], username=user["username"],
                               role=user["role"], full_name=user["full_name"],
                               customer_id=user["customer_id"], mfa_verified=True,
                               csrf_token=secrets.token_hex(16))
                audit("LOGIN_SUCCESS_MFA", f"role={user['role']}")
                flash(f"Welcome, {user['full_name']}.", "success")
                return redirect(url_for("dashboard"))
            if user:
                failed = user["mfa_failed_attempts"] + 1
                mfa_locked_until = None
                if failed >= MAX_FAILED_MFA:
                    mfa_locked_until = (now + timedelta(
                        minutes=MFA_LOCKOUT_MINUTES)).isoformat()
                    failed = 0
                db().execute("UPDATE users SET mfa_failed_attempts=?, mfa_locked_until=?"
                             " WHERE id=?", (failed, mfa_locked_until, user["id"]))
                db().commit()
            log_event(db(), user["username"] if user else "unknown", "MFA_FAILED", "",
                      request.remote_addr or "")
            flash("Invalid MFA code. Codes change every 30 seconds — try the current one.", "error")
            return render_template("mfa.html"), 401
        return render_template("mfa.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        audit("LOGOUT")
        session.clear()
        flash("You have been logged out securely.", "success")
        return redirect(url_for("login"))

    @app.route("/change-password", methods=["GET", "POST"])
    @login_required
    def change_password():
        if request.method == "POST":
            user = db().execute("SELECT * FROM users WHERE id=?",
                                (session["user_id"],)).fetchone()
            current = request.form.get("current_password", "")
            new = request.form.get("new_password", "")
            if not verify_password(user["password_hash"], current):
                flash("Current password is incorrect.", "error")
                return render_template("change_password.html"), 401
            policy_error = validate_password_policy(new)
            if policy_error:
                flash(policy_error, "error")
                return render_template("change_password.html"), 400
            if new == current:
                flash("New password must differ from the current password.", "error")
                return render_template("change_password.html"), 400
            db().execute("UPDATE users SET password_hash=? WHERE id=?",
                         (hash_password(new), user["id"]))
            db().commit()
            audit("PASSWORD_CHANGED")
            flash("Password changed successfully.", "success")
            return redirect(url_for("dashboard"))
        return render_template("change_password.html")

    # ---------- dashboard ----------
    @app.route("/dashboard")
    @login_required
    def dashboard():
        role = session["role"]
        stats = {}
        if role == "customer":
            loans = db().execute("SELECT * FROM loans WHERE customer_id=? ORDER BY id DESC",
                                 (session["customer_id"],)).fetchall()
            stats = {"my_loans": len(loans),
                     "pending": sum(1 for l in loans if l["status"] == "Pending"),
                     "approved": sum(1 for l in loans if l["status"] == "Approved")}
            recent = loans[:5]
        elif role == "admin":
            # Admin sees system/security counts only, never customer/loan data.
            stats = {
                "users": db().execute("SELECT COUNT(*) FROM users").fetchone()[0],
                "audit_events": db().execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0],
                "failed_logins": db().execute(
                    "SELECT COUNT(*) FROM audit_logs WHERE action='LOGIN_FAILED'").fetchone()[0],
            }
            recent = []
        else:
            stats = {
                "customers": db().execute("SELECT COUNT(*) FROM customers").fetchone()[0],
                "pending": db().execute(
                    "SELECT COUNT(*) FROM loans WHERE status='Pending'").fetchone()[0],
                "approved": db().execute(
                    "SELECT COUNT(*) FROM loans WHERE status='Approved'").fetchone()[0],
                "audit_events": db().execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0],
            }
            recent = db().execute(
                "SELECT loans.*, customers.full_name AS customer_name FROM loans "
                "JOIN customers ON customers.id=loans.customer_id ORDER BY loans.id DESC LIMIT 5"
            ).fetchall()
        return render_template("dashboard.html", stats=stats, recent=recent)

    # ---------- customers ----------
    @app.route("/customers")
    @permission_required("view_customers")
    def customers():
        rows = db().execute("SELECT id, full_name, email, phone, created_at FROM customers "
                            "ORDER BY id").fetchall()
        audit("CUSTOMER_LIST_VIEWED", f"{len(rows)} records")
        return render_template("customers.html", customers=rows)

    @app.route("/my-profile")
    @login_required
    def my_profile():
        if session["role"] != "customer":
            abort(403)
        return redirect(url_for("customer_detail", customer_id=session["customer_id"]))

    @app.route("/customers/<int:customer_id>")
    @login_required
    def customer_detail(customer_id):
        # Customers may open only their own record — enforced here, not in HTML.
        if session["role"] == "customer" and session["customer_id"] != customer_id:
            audit("ACCESS_DENIED", f"customer tried to view customer_id={customer_id}")
            abort(403)
        if session["role"] != "customer" and not can(session["role"], "view_customers"):
            abort(403)
        row = db().execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
        if row is None:
            abort(404)
        loans = db().execute("SELECT * FROM loans WHERE customer_id=? ORDER BY id DESC",
                             (customer_id,)).fetchall()
        audit("CUSTOMER_RECORD_VIEWED", f"customer_id={customer_id}")
        customer = dict(row)
        full_id = decrypt_or_flag(row["national_id_enc"], f"{customer_id}:national_id")
        # Least privilege: staff see a masked ID by default. Only the
        # customer themself, or an officer/auditor who used the logged
        # Reveal action, sees the full number. IT Admin cannot reveal.
        revealed = session.get("revealed_customer_id") == customer_id
        if session["role"] == "customer" or revealed:
            customer["national_id"] = full_id
            customer["id_masked"] = False
        else:
            customer["national_id"] = "*****-*******-" + (full_id[-1:] if full_id else "*")
            customer["id_masked"] = True
        customer["can_reveal"] = can(session["role"], "reveal_sensitive")
        customer["monthly_income"] = decrypt_or_flag(
            row["monthly_income_enc"], f"{customer_id}:monthly_income")
        customer["repayment_history"] = decrypt_or_flag(
            row["repayment_history_enc"], f"{customer_id}:repayment_history")
        return render_template("customer_detail.html", customer=customer, loans=loans)

    @app.route("/customers/<int:customer_id>/reveal", methods=["POST"])
    @permission_required("reveal_sensitive")  # officer/auditor only, never admin
    def reveal_customer(customer_id):
        session["revealed_customer_id"] = customer_id
        audit("SENSITIVE_ID_REVEALED", f"customer_id={customer_id}")
        return redirect(url_for("customer_detail", customer_id=customer_id))

    # ---------- loans ----------
    @app.route("/loans")
    @login_required
    def loans():
        if session["role"] == "customer":
            rows = db().execute(
                "SELECT loans.*, customers.full_name AS customer_name FROM loans "
                "JOIN customers ON customers.id=loans.customer_id "
                "WHERE loans.customer_id=? ORDER BY loans.id DESC",
                (session["customer_id"],)).fetchall()
        elif can(session["role"], "view_loans"):
            rows = db().execute(
                "SELECT loans.*, customers.full_name AS customer_name FROM loans "
                "JOIN customers ON customers.id=loans.customer_id ORDER BY loans.id DESC").fetchall()
        else:
            abort(403)
        audit("LOAN_LIST_VIEWED", f"{len(rows)} records")
        return render_template("loans.html", loans=rows)

    @app.route("/loans/apply", methods=["GET", "POST"])
    @permission_required("apply_loan")
    def apply_loan():
        if request.method == "POST":
            try:
                amount = int(request.form["amount"])
                term = int(request.form["term_months"])
            except (KeyError, ValueError):
                flash("Amount and term must be numbers.", "error")
                return render_template("apply_loan.html"), 400
            if not (1000 <= amount <= 1000000 and 1 <= term <= 36):
                flash("Amount must be PKR 1,000–1,000,000 and term 1–36 months.", "error")
                return render_template("apply_loan.html"), 400
            purpose = request.form.get("purpose", "").strip()[:200]
            if not purpose:
                flash("Please state the loan purpose.", "error")
                return render_template("apply_loan.html"), 400
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            cur = db().execute(
                "INSERT INTO loans (customer_id,amount,purpose,term_months,status,applied_at)"
                " VALUES (?,?,?,?, 'Pending', ?)",
                (session["customer_id"], amount, purpose, term, now))
            # Seal immediately so the pending amount/purpose/term cannot
            # be changed before an officer decides.
            tag = compute_hmac(canonical_loan_record(
                cur.lastrowid, session["customer_id"], amount, "Pending",
                None, None, purpose, term))
            db().execute("UPDATE loans SET hmac_tag=? WHERE id=?", (tag, cur.lastrowid))
            db().commit()
            audit("LOAN_APPLIED", f"loan_id={cur.lastrowid} amount={amount}")
            flash("Loan application submitted. Status: Pending.", "success")
            return redirect(url_for("loans"))
        return render_template("apply_loan.html")

    @app.route("/loans/<int:loan_id>")
    @login_required
    def loan_detail(loan_id):
        row = db().execute(
            "SELECT loans.*, customers.full_name AS customer_name FROM loans "
            "JOIN customers ON customers.id=loans.customer_id WHERE loans.id=?",
            (loan_id,)).fetchone()
        if row is None:
            abort(404)
        if session["role"] == "customer" and row["customer_id"] != session["customer_id"]:
            audit("ACCESS_DENIED", f"customer tried to view loan_id={loan_id}")
            abort(403)
        if session["role"] != "customer" and not can(session["role"], "view_loans"):
            abort(403)
        audit("LOAN_RECORD_VIEWED", f"loan_id={loan_id}")
        return render_template("loan_detail.html", loan=row, integrity=loan_integrity(row))

    @app.route("/loans/<int:loan_id>/decide", methods=["POST"])
    @permission_required("decide_loans")  # only loan officers; auditors get 403
    def decide_loan(loan_id):
        decision = request.form.get("decision")
        if decision not in ("Approved", "Rejected"):
            abort(400)
        row = db().execute("SELECT * FROM loans WHERE id=?", (loan_id,)).fetchone()
        if row is None:
            abort(404)
        if row["status"] != "Pending":
            flash("This loan has already been decided; decisions cannot be overwritten.", "error")
            return redirect(url_for("loan_detail", loan_id=loan_id))
        if not loan_integrity(row):
            audit("LOAN_SEAL_INVALID_ON_DECIDE", f"loan_id={loan_id}")
            flash("Integrity check failed for this application — decision blocked "
                  "and the attempt logged.", "error")
            return redirect(url_for("loan_detail", loan_id=loan_id))
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        note = request.form.get("note", "").strip()[:300]
        tag = compute_hmac(canonical_loan_record(
            loan_id, row["customer_id"], row["amount"], decision, session["username"],
            now, row["purpose"], row["term_months"]))
        db().execute(
            "UPDATE loans SET status=?, decided_by=?, decided_at=?, decision_note=?, hmac_tag=?"
            " WHERE id=?", (decision, session["username"], now, note, tag, loan_id))
        db().commit()
        audit("LOAN_DECIDED", f"loan_id={loan_id} decision={decision}")
        flash(f"Loan #{loan_id} {decision.lower()} and integrity-sealed with HMAC-SHA-256.",
              "success")
        return redirect(url_for("loan_detail", loan_id=loan_id))

    # ---------- audit & integrity ----------
    @app.route("/audit-logs")
    @permission_required("view_audit")
    def audit_logs():
        all_rows = db().execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
        broken = verify_chain(all_rows)  # catches edits AND deletions
        rows = list(reversed(all_rows[-200:]))
        checked = [(r, r["id"] not in broken) for r in rows]
        return render_template("audit_logs.html", logs=checked, broken=broken)

    @app.route("/integrity", methods=["GET", "POST"])
    @permission_required("verify_integrity")
    def integrity():
        rows = db().execute(
            "SELECT loans.*, customers.full_name AS customer_name FROM loans "
            "JOIN customers ON customers.id=loans.customer_id "
            "ORDER BY loans.id").fetchall()
        results = [(r, loan_integrity(r)) for r in rows]
        tamper_result = None
        if request.method == "POST":
            # Adverse-condition demo: modify a COPY in memory only. The real
            # database row is never touched, so the demo is safe to repeat.
            if rows:
                original = rows[0]
                forged_amount = original["amount"] + 100000
                forged_message = canonical_loan_record(
                    original["id"], original["customer_id"], forged_amount,
                    original["status"], original["decided_by"], original["decided_at"],
                    original["purpose"], original["term_months"])
                detected = not verify_hmac(forged_message, original["hmac_tag"])
                tamper_result = {
                    "loan_id": original["id"], "original_amount": original["amount"],
                    "forged_amount": forged_amount, "detected": detected}
                audit("TAMPER_SIMULATION", f"loan_id={original['id']} detected={detected}")
        audit("INTEGRITY_CHECK_RUN", f"{sum(1 for _, ok in results if ok)}/{len(results)} valid")
        return render_template("integrity.html", results=results, tamper=tamper_result)

    # ---------- security / network / admin ----------
    # Controlled ARP-change test: entirely local/simulated observations fed
    # through the real detector. No packets are sent and the real ARP table
    # is never modified.
    ARP_TEST_IP = "192.168.1.1"
    ARP_TEST_NORMAL_MAC = "aa:bb:cc:00:00:01"
    ARP_TEST_CHANGED_MAC = "de:ad:be:ef:00:99"

    @app.route("/security")
    @permission_required("view_security")
    def security():
        alerts = detect_arp_spoofing(SIMULATED_ARP_CAPTURE)
        failed = db().execute(
            "SELECT COUNT(*) FROM audit_logs WHERE action IN ('LOGIN_FAILED','MFA_FAILED')"
        ).fetchone()[0]
        denied = db().execute(
            "SELECT COUNT(*) FROM audit_logs WHERE action='ACCESS_DENIED'").fetchone()[0]
        return render_template("security.html", firewall=FIREWALL_RULES,
                               hardening=HARDENING_CHECKLIST, arp_capture=SIMULATED_ARP_CAPTURE,
                               arp_alerts=alerts, failed_logins=failed, denied=denied,
                               live_arp=read_live_arp_table(),
                               arp_test=session.get("arp_test_result"),
                               arp_test_ip=ARP_TEST_IP,
                               arp_test_normal_mac=ARP_TEST_NORMAL_MAC,
                               arp_test_changed_mac=ARP_TEST_CHANGED_MAC)

    @app.route("/security/arp-test", methods=["POST"])
    @permission_required("view_security")
    def arp_controlled_test():
        action = request.form.get("action", "")
        if action == "reset":
            session.pop("arp_test_observations", None)
            session.pop("arp_test_result", None)
            audit("ARP_CONTROLLED_TEST_RESET", "controlled test state cleared")
            flash("ARP controlled test state reset.", "success")
            return redirect(url_for("security"))
        if action not in ("normal", "changed"):
            abort(400)
        observations = session.get("arp_test_observations", [])
        previous_mac = observations[-1]["mac"] if observations else None
        new_mac = ARP_TEST_NORMAL_MAC if action == "normal" else ARP_TEST_CHANGED_MAC
        observations = observations + [{
            "timestamp": f"test-{len(observations) + 1}",
            "ip": ARP_TEST_IP, "mac": new_mac}]
        alerts = detect_arp_spoofing(observations)
        detected = bool(alerts)
        result = {"action": action, "ip": ARP_TEST_IP,
                  "previous_mac": previous_mac or "(none — first observation)",
                  "new_mac": new_mac, "detected": detected,
                  "alerts": alerts, "observation_count": len(observations)}
        session["arp_test_observations"] = observations
        session["arp_test_result"] = result
        audit("ARP_CONTROLLED_TEST",
              f"action={action} ip={ARP_TEST_IP} previous_mac={previous_mac} "
              f"new_mac={new_mac} detected={detected} simulated=True")
        return redirect(url_for("security"))

    @app.route("/admin/users", methods=["GET", "POST"])
    @permission_required("manage_users")
    def admin_users():
        if request.method == "POST":
            user_id = request.form.get("user_id", type=int)
            action = request.form.get("action")
            target = db().execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
            if target is None:
                abort(404)
            if action == "toggle_active":
                if target["id"] == session["user_id"]:
                    flash("You cannot deactivate your own account.", "error")
                else:
                    db().execute("UPDATE users SET is_active=? WHERE id=?",
                                 (0 if target["is_active"] else 1, user_id))
                    db().commit()
                    audit("USER_ACTIVE_TOGGLED", f"username={target['username']}")
                    flash(f"Account {target['username']} updated (action audit-logged).", "success")
            elif action == "unlock":
                db().execute("UPDATE users SET failed_logins=0, locked_until=NULL, "
                             "mfa_failed_attempts=0, mfa_locked_until=NULL WHERE id=?",
                             (user_id,))
                db().commit()
                audit("USER_UNLOCKED", f"username={target['username']}")
                flash(f"Account {target['username']} unlocked (action audit-logged).", "success")
            return redirect(url_for("admin_users"))
        rows = db().execute(
            "SELECT id, username, role, full_name, is_active, failed_logins, locked_until "
            "FROM users ORDER BY id").fetchall()
        return render_template("admin_users.html", users=rows)

    # ---------- errors ----------
    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("error.html", code=403, title="Access Denied",
                               message="Your role does not permit this action. "
                                       "This attempt has been recorded in the audit log."), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("error.html", code=404, title="Not Found",
                               message="The page or record you requested does not exist."), 404

    return app


app = create_app()

if __name__ == "__main__":
    # HTTPS by default: auto-generate a self-signed cert on first run so
    # the demo is over TLS without extra setup. SECUREVAULT_HTTP=1 opts
    # out for local development only; HTTPS remains the default.
    ssl_context = None
    cert = os.environ.get("SECUREVAULT_TLS_CERT", str(BASE_DIR / "certs" / "cert.pem"))
    key = os.environ.get("SECUREVAULT_TLS_KEY", str(BASE_DIR / "certs" / "key.pem"))
    if os.environ.get("SECUREVAULT_HTTP") != "1":
        if not (Path(cert).exists() and Path(key).exists()):
            import subprocess
            import sys as _sys
            subprocess.run([_sys.executable,
                            str(BASE_DIR / "tools" / "make_self_signed_cert.py")],
                           check=True)
        os.environ["SECUREVAULT_HTTPS"] = "1"
        ssl_context = (cert, key)
        print("Serving over HTTPS (self-signed demo certificate). "
              "Browser warning is expected; production uses a CA certificate.")
    app.run(host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", "5000")), debug=False,
            ssl_context=ssl_context)
