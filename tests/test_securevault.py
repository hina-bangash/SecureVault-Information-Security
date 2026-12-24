"""Automated tests for SecureVault. Run from the project root:

    python -m unittest discover -s tests -v

Uses a temporary database so demo data is never disturbed.
"""
import os
import re
import secrets
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
_tmp = tempfile.mkdtemp()
os.environ["SECUREVAULT_DB"] = str(Path(_tmp) / "test.db")
_DEMO_PASSWORD = secrets.token_urlsafe(18)
_NEW_PASSWORD = "Aa1!" + secrets.token_urlsafe(18)
os.environ["SECUREVAULT_DEMO_PASSWORD"] = _DEMO_PASSWORD

from app import create_app  # noqa: E402
from auth import current_totp, verify_totp  # noqa: E402
from database import DEMO_USERS  # noqa: E402
from encryption import decrypt_text, encrypt_text  # noqa: E402
from integrity import compute_hmac, verify_hmac  # noqa: E402
from network_security import SIMULATED_ARP_CAPTURE, detect_arp_spoofing  # noqa: E402

PASSWORDS = {u[0]: _DEMO_PASSWORD for u in DEMO_USERS}


def secret_for(username):
    """MFA secrets are random + encrypted at seed; read/decrypt from DB."""
    conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
    row = conn.execute("SELECT totp_secret_enc FROM users WHERE username=?",
                       (username,)).fetchone()
    conn.close()
    from encryption import decrypt_text
    return decrypt_text(row[0], f"{username}:totp_secret")


def csrf(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, username):
    token = csrf(client)
    resp = client.post("/login", data={"username": username,
                                       "password": PASSWORDS[username],
                                       "csrf_token": token})
    assert resp.status_code == 302, resp.status_code
    token = csrf(client, "/mfa")
    resp = client.post("/mfa", data={"code": current_totp(secret_for(username)),
                                     "csrf_token": token})
    assert resp.status_code == 302, resp.status_code
    return client


class SecureVaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app({"TESTING": True})

    def client(self):
        return self.app.test_client()

    def test_01_invalid_login_rejected(self):
        c = self.client()
        resp = c.post("/login", data={"username": "officer1", "password": "wrong",
                                      "csrf_token": csrf(c)})
        self.assertEqual(resp.status_code, 401)

    def test_02_wrong_mfa_rejected(self):
        c = self.client()
        c.post("/login", data={"username": "officer1", "password": PASSWORDS["officer1"],
                               "csrf_token": csrf(c)})
        resp = c.post("/mfa", data={"code": "000000", "csrf_token": csrf(c, "/mfa")})
        self.assertIn(resp.status_code, (401, 302))  # 000000 is wrong unless coincidence
        if resp.status_code == 302:  # pragma: no cover - 1-in-a-million coincidence guard
            self.skipTest("000000 happened to be the valid code")

    def test_03_all_four_roles_can_login(self):
        for username in ("customer1", "officer1", "auditor1", "admin1"):
            c = login(self.client(), username)
            self.assertEqual(c.get("/dashboard").status_code, 200, username)

    def test_04_customer_cannot_view_other_customer(self):
        c = login(self.client(), "customer1")
        self.assertEqual(c.get("/customers/2").status_code, 403)
        self.assertEqual(c.get("/customers/1").status_code, 200)

    def test_05_customer_and_auditor_cannot_decide_loans(self):
        for username in ("customer1", "auditor1", "admin1"):
            c = login(self.client(), username)
            token = csrf(c, "/dashboard")
            resp = c.post("/loans/2/decide",
                          data={"decision": "Approved", "csrf_token": token})
            self.assertEqual(resp.status_code, 403, username)

    def test_06_officer_approves_and_integrity_valid(self):
        c = login(self.client(), "officer1")
        token = csrf(c, "/loans/2")
        resp = c.post("/loans/2/decide",
                      data={"decision": "Approved", "note": "test", "csrf_token": token})
        self.assertEqual(resp.status_code, 302)
        page = c.get("/loans/2").get_data(as_text=True)
        self.assertIn("VALID", page)

    def test_07_encryption_roundtrip_and_tamper(self):
        ciphertext = encrypt_text("35202-0000001-1")
        self.assertNotIn("35202", ciphertext)
        self.assertEqual(decrypt_text(ciphertext), "35202-0000001-1")
        tampered = ciphertext[:-4] + "AAAA"
        with self.assertRaises(ValueError):
            decrypt_text(tampered)

    def test_08_hmac_detects_modification(self):
        tag = compute_hmac("1|1|150000|Approved|officer1|2026-01-01")
        self.assertTrue(verify_hmac("1|1|150000|Approved|officer1|2026-01-01", tag))
        self.assertFalse(verify_hmac("1|1|250000|Approved|officer1|2026-01-01", tag))

    def test_09_audit_logs_role_gated(self):
        self.assertEqual(login(self.client(), "auditor1").get("/audit-logs").status_code, 200)
        self.assertEqual(login(self.client(), "customer1").get("/audit-logs").status_code, 403)

    def test_10_unauthenticated_redirected(self):
        self.assertEqual(self.client().get("/dashboard").status_code, 302)

    def test_11_arp_spoofing_detected(self):
        alerts = detect_arp_spoofing(SIMULATED_ARP_CAPTURE)
        self.assertGreaterEqual(len(alerts), 2)

    def test_12_no_plaintext_secrets_in_db(self):
        conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
        hashes = [r[0] for r in conn.execute("SELECT password_hash FROM users")]
        self.assertTrue(all(h.startswith("$argon2id$") for h in hashes))
        enc = [r[0] for r in conn.execute(
            "SELECT national_id_enc || monthly_income_enc FROM customers")]
        self.assertTrue(all("35202" not in e and "PKR" not in e for e in enc))

    def test_13_admin_only_user_management(self):
        self.assertEqual(login(self.client(), "admin1").get("/admin/users").status_code, 200)
        self.assertEqual(login(self.client(), "officer1").get("/admin/users").status_code, 403)

    def test_14_session_cookie_flags(self):
        c = self.client()
        resp = c.get("/login")
        cookie = resp.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)

    def test_15_csrf_required(self):
        c = self.client()
        c.get("/login")
        resp = c.post("/login", data={"username": "officer1",
                                      "password": PASSWORDS["officer1"]})
        self.assertEqual(resp.status_code, 400)

    def test_16_security_page_and_tamper_demo(self):
        c = login(self.client(), "auditor1")
        self.assertEqual(c.get("/security").status_code, 200)
        token = csrf(c, "/integrity")
        page = c.post("/integrity", data={"csrf_token": token}).get_data(as_text=True)
        self.assertIn("TAMPERING DETECTED", page)


    def _wrong_code(self, username):
        for candidate in ("000000", "111111", "222222", "333333"):
            if not verify_totp(secret_for(username), candidate):
                return candidate
        raise AssertionError("no wrong code found")

    def test_17_mfa_lockout_after_repeated_failures(self):
        c = self.client()
        c.post("/login", data={"username": "customer2",
                               "password": PASSWORDS["customer2"],
                               "csrf_token": csrf(c)})
        for _ in range(5):
            resp = c.post("/mfa", data={"code": self._wrong_code("customer2"),
                                        "csrf_token": csrf(c, "/mfa")})
            self.assertEqual(resp.status_code, 401)
        # Even the CORRECT code is now refused while MFA is locked.
        resp = c.post("/mfa", data={"code": current_totp(secret_for("customer2")),
                                    "csrf_token": csrf(c, "/mfa")})
        self.assertEqual(resp.status_code, 429)

    def test_18_mfa_succeeds_after_lockout_expires(self):
        # Simulate the lockout period passing (move expiry into the past).
        conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
        conn.execute("UPDATE users SET mfa_locked_until='2000-01-01T00:00:00+00:00' "
                     "WHERE username='customer2'")
        conn.commit(); conn.close()
        c = login(self.client(), "customer2")
        self.assertEqual(c.get("/dashboard").status_code, 200)


    def test_19_audit_chain_detects_edit_and_deletion(self):
        from audit import verify_chain
        conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id").fetchall()
        self.assertEqual(verify_chain(rows), set())
        # Edit IP of a middle row -> detected
        mid = rows[len(rows) // 2]
        conn.execute("UPDATE audit_logs SET ip_address='9.9.9.9' WHERE id=?", (mid["id"],))
        conn.commit()
        rows2 = conn.execute("SELECT * FROM audit_logs ORDER BY id").fetchall()
        self.assertIn(mid["id"], verify_chain(rows2))
        conn.execute("UPDATE audit_logs SET ip_address=? WHERE id=?",
                     (mid["ip_address"], mid["id"]))
        # Delete a row -> next row's chain link breaks
        victim, nxt = rows[1], rows[2]
        conn.execute("DELETE FROM audit_logs WHERE id=?", (victim["id"],))
        conn.commit()
        rows3 = conn.execute("SELECT * FROM audit_logs ORDER BY id").fetchall()
        self.assertIn(nxt["id"], verify_chain(rows3))
        conn.close()

    def test_20_pending_loan_sealed_and_forged_approved_flagged(self):
        conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
        pending = conn.execute(
            "SELECT hmac_tag FROM loans WHERE status='Pending' LIMIT 1").fetchone()
        self.assertTrue(pending[0])  # sealed at application time
        conn.execute("INSERT INTO loans (customer_id,amount,purpose,term_months,"
                     "status,applied_at,hmac_tag) VALUES (1,999999,'forged',12,"
                     "'Approved','2026-01-01',NULL)")
        conn.commit(); conn.close()
        c = login(self.client(), "auditor1")
        page = c.get("/integrity").get_data(as_text=True)
        self.assertIn("TAMPERING DETECTED", page)  # forged row is listed

    def test_21_ciphertext_swap_between_customers_fails(self):
        from encryption import decrypt_text
        conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
        enc3 = conn.execute("SELECT monthly_income_enc FROM customers WHERE id=3").fetchone()[0]
        conn.close()
        with self.assertRaises(ValueError):
            decrypt_text(enc3, "1:monthly_income")  # wrong customer AAD

    def test_22_mfa_secrets_encrypted_and_unique(self):
        conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
        encs = [r[0] for r in conn.execute("SELECT totp_secret_enc FROM users")]
        conn.close()
        self.assertEqual(len(set(encs)), len(encs))
        self.assertTrue(all(len(e) > 40 for e in encs))  # ciphertext, not base32

    def test_23_admin_no_customer_access_officer_masked_then_reveal(self):
        c = login(self.client(), "admin1")
        self.assertEqual(c.get("/customers/1").status_code, 403)
        # Officer can reveal, and it is audit-logged
        o = login(self.client(), "officer1")
        token = csrf(o, "/customers/1")
        o.post("/customers/1/reveal", data={"csrf_token": token})
        page = o.get("/customers/1").get_data(as_text=True)
        self.assertIn("35202-0000001-1", page)

    def test_24_deactivated_user_session_blocked(self):
        c = login(self.client(), "customer1")
        self.assertEqual(c.get("/dashboard").status_code, 200)
        conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
        conn.execute("UPDATE users SET is_active=0 WHERE username='customer1'")
        conn.commit(); conn.close()
        resp = c.get("/dashboard")
        self.assertEqual(resp.status_code, 302)  # bounced to login
        conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
        conn.execute("UPDATE users SET is_active=1 WHERE username='customer1'")
        conn.commit(); conn.close()

    def test_25_unknown_user_same_response_as_wrong_password(self):
        c = self.client()
        r1 = c.post("/login", data={"username": "no_such_user", "password": "x",
                                    "csrf_token": csrf(c)})
        r2 = c.post("/login", data={"username": "officer1", "password": "wrong",
                                    "csrf_token": csrf(c)})
        self.assertEqual(r1.status_code, r2.status_code)
        self.assertIn("Invalid username or password", r1.get_data(as_text=True))

    def test_26_non_ascii_csrf_token_is_400_not_500(self):
        c = self.client()
        c.get("/login")
        resp = c.post("/login", data={"username": "officer1", "password": "x",
                                      "csrf_token": "tökén-✓-✓"})
        self.assertEqual(resp.status_code, 400)

    def test_27_password_change_and_policy(self):
        c = login(self.client(), "auditor1")
        token = csrf(c, "/change-password")
        resp = c.post("/change-password",
                      data={"current_password": PASSWORDS["auditor1"],
                            "new_password": "weak", "csrf_token": token})
        self.assertEqual(resp.status_code, 400)  # policy enforced
        token = csrf(c, "/change-password")
        resp = c.post("/change-password",
                      data={"current_password": PASSWORDS["auditor1"],
                            "new_password": _NEW_PASSWORD, "csrf_token": token})
        self.assertEqual(resp.status_code, 302)
        PASSWORDS["auditor1"] = _NEW_PASSWORD  # later logins use new password

    def test_32_per_ip_login_limit(self):
        # Seed 20 recent failures from this IP in the audit log.
        from audit import log_event
        from database import get_db
        db = get_db()
        for _ in range(20):
            log_event(db, "probe", "LOGIN_FAILED", "", "127.0.0.1")
        db.close()
        c = self.client()
        resp = c.post("/login", data={"username": "officer1",
                                      "password": PASSWORDS["officer1"],
                                      "csrf_token": csrf(c)})
        self.assertEqual(resp.status_code, 401)  # blocked despite correct password


    def test_29_admin_cannot_access_customer_or_loan_data(self):
        c = login(self.client(), "admin1")
        self.assertEqual(c.get("/customers").status_code, 403)
        self.assertEqual(c.get("/customers/1").status_code, 403)
        self.assertEqual(c.get("/loans").status_code, 403)
        self.assertEqual(c.get("/loans/1").status_code, 403)
        self.assertEqual(c.get("/dashboard").status_code, 200)

    def test_31_loan_views_are_audit_logged(self):
        c = login(self.client(), "officer1")
        c.get("/loans"); c.get("/loans/1")
        conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
        actions = [r[0] for r in conn.execute(
            "SELECT action FROM audit_logs WHERE username='officer1'")]
        conn.close()
        self.assertIn("LOAN_LIST_VIEWED", actions)
        self.assertIn("LOAN_RECORD_VIEWED", actions)

    def test_30_brute_force_lockout(self):
        c = self.client()
        for _ in range(5):
            c.post("/login", data={"username": "customer2", "password": "wrong",
                                   "csrf_token": csrf(c)})
        resp = c.post("/login", data={"username": "customer2",
                                      "password": PASSWORDS["customer2"],
                                      "csrf_token": csrf(c)})
        # Generic 401, identical to unknown-user (no enumeration oracle).
        self.assertEqual(resp.status_code, 401)


    def _reset_ip_failure_counter(self):
        # Earlier tests intentionally trigger the per-IP login limit on the
        # shared test-client address; clear those rows in the test DB only.
        conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
        conn.execute("DELETE FROM audit_logs WHERE action='LOGIN_FAILED'")
        conn.commit(); conn.close()

    def _arp_audit_rows(self):
        conn = sqlite3.connect(os.environ["SECUREVAULT_DB"])
        rows = conn.execute(
            "SELECT action, details FROM audit_logs "
            "WHERE action LIKE 'ARP_CONTROLLED_TEST%' ORDER BY id").fetchall()
        conn.close()
        return rows

    def test_33_arp_controlled_test_normal_no_alert_and_audited(self):
        self._reset_ip_failure_counter()
        c = login(self.client(), "admin1")
        page = c.get("/security").get_data(as_text=True)
        self.assertIn("ARP Detection — Controlled Test", page)
        resp = c.post("/security/arp-test",
                      data={"action": "normal", "csrf_token": csrf(c, "/security")})
        self.assertEqual(resp.status_code, 302)
        page = c.get("/security").get_data(as_text=True)
        self.assertIn("No anomaly detected", page)
        self.assertIn("192.168.1.1", page)
        rows = self._arp_audit_rows()
        self.assertTrue(any(a == "ARP_CONTROLLED_TEST" and "detected=False" in d
                            for a, d in rows))

    def test_34_arp_controlled_test_mac_change_detected_and_audited(self):
        self._reset_ip_failure_counter()
        c = login(self.client(), "auditor1")
        c.post("/security/arp-test",
               data={"action": "normal", "csrf_token": csrf(c, "/security")})
        resp = c.post("/security/arp-test",
                      data={"action": "changed", "csrf_token": csrf(c, "/security")})
        self.assertEqual(resp.status_code, 302)
        page = c.get("/security").get_data(as_text=True)
        self.assertIn("CHANGE DETECTED", page)
        self.assertIn("aa:bb:cc:00:00:01", page)   # previous MAC shown
        self.assertIn("de:ad:be:ef:00:99", page)   # new MAC shown
        rows = self._arp_audit_rows()
        self.assertTrue(any(a == "ARP_CONTROLLED_TEST" and "detected=True" in d
                            for a, d in rows))

    def test_35_arp_controlled_test_reset_and_rbac(self):
        self._reset_ip_failure_counter()
        c = login(self.client(), "admin1")
        c.post("/security/arp-test",
               data={"action": "changed", "csrf_token": csrf(c, "/security")})
        resp = c.post("/security/arp-test",
                      data={"action": "reset", "csrf_token": csrf(c, "/security")})
        self.assertEqual(resp.status_code, 302)
        page = c.get("/security").get_data(as_text=True)
        self.assertIn("No test run yet", page)
        # Customers have no view_security permission.
        cust = login(self.client(), "customer1")
        resp = cust.post("/security/arp-test",
                         data={"action": "normal", "csrf_token": csrf(cust, "/dashboard")})
        self.assertEqual(resp.status_code, 403)


if __name__ == "__main__":
    unittest.main()
