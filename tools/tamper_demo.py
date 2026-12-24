"""Adverse-condition demo: REALLY edit a loan row in SQLite.

Usage: python tools/tamper_demo.py [loan_id] [--restore]
Adds PKR 100,000 to the loan amount directly in the database, bypassing
the app. Then open the Integrity page (Auditor/Admin): the HMAC seal no
longer matches and the record is flagged TAMPERING DETECTED.
--restore puts the original amount back (stored in a side file).
Only run this on your own demo database.
"""
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from database import DB_PATH, init_db  # noqa: E402

BACKUP = DB_PATH.parent / ".tamper_backup.txt"


def main():
    init_db()
    loan_id = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 1
    conn = sqlite3.connect(DB_PATH)
    if "--restore" in sys.argv:
        original = int(BACKUP.read_text().strip())
        conn.execute("UPDATE loans SET amount=? WHERE id=?", (original, loan_id))
        conn.commit()
        print(f"Restored loan #{loan_id} amount to PKR {original:,}. "
              "Integrity page should show VALID again.")
        return
    row = conn.execute("SELECT amount FROM loans WHERE id=?", (loan_id,)).fetchone()
    if not row:
        print(f"No loan #{loan_id}"); raise SystemExit(1)
    BACKUP.write_text(str(row[0]))
    conn.execute("UPDATE loans SET amount=amount+100000 WHERE id=?", (loan_id,))
    conn.commit()
    print(f"Tampered loan #{loan_id}: PKR {row[0]:,} -> PKR {row[0]+100000:,} "
          "directly in SQLite.\nNow log in as auditor1 and open /integrity — "
          "it must show TAMPERING DETECTED.\nRestore with: "
          f"python tools/tamper_demo.py {loan_id} --restore")


if __name__ == "__main__":
    main()
