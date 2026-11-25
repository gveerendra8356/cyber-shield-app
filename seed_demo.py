"""Seed the CyberShield database with realistic example data for demos.

Run from the project folder:
    .venv/Scripts/python.exe seed_demo.py

It inserts example email scans, desktop activity alerts, an online agent
heartbeat, and awareness (risk + quiz) history so the dashboard is populated.
Safe to re-run: pass --reset to clear previous demo rows first. This only
touches the local SQLite database; it sends nothing anywhere.
"""
import argparse
import json
import sys
from datetime import datetime, timedelta, timezone

from config import Settings
from storage import Store
from detection import Detector


def ts(days_ago=0, hours_ago=0):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago, hours=hours_ago)).isoformat()


# (text, source, subject, sender, extra_links, review_status, days_ago, hours_ago)
EMAILS = [
    ("Your account will be SUSPENDED within 24 hours. Verify your password immediately at "
     "http://185.220.101.4/verify-login to avoid losing access.",
     "gmail", "Account verification required within 24 hours", "billing@secure-pay-verify.ru", [], "new", 0, 2),
    ("URGENT: the CEO needs you to buy gift card codes right now and send the numbers back by email. "
     "Do not tell anyone, this is confidential.",
     "manual", "Quick favour - urgent", "ceo@company-support.co", [], "new", 0, 6),
    ("Please login to update your payment details here: http://account-update.example/login?user=38210",
     "eml", "Payment update required", "no-reply@account-update.example", [], "reviewed", 1, 3),
    ("Confirm your bank details now at https://xn--pple-43d.com/secure or your card will be blocked.",
     "gmail", "Bank verification needed", "alerts@xn--pple-43d.com", [], "new", 2, 1),
    ("To restore your wallet, send your one-time password and your 12 word seed phrase to our support team.",
     "gmail", "Wallet recovery assistance", "support@wallet-recover.io", [], "new", 2, 9),
    ("Access the staff portal here: http://admin:pass@198.51.100.7/portal to review this month's payroll.",
     "eml", "Payroll portal access", "it@corp-helpdesk.net", [], "false_positive", 4, 4),
    ("Hi team, our weekly project meeting is scheduled for 10 AM tomorrow in room 3. Agenda attached.",
     "gmail", "Weekly team meeting", "manager@company.com", [], "reviewed", 3, 5),
    ("Here is your weekly newsletter with the latest product changelog and release notes.",
     "gmail", "Weekly product update", "updates@project.dev", [], "new", 5, 2),
    ("Immediate action: verify your login and payment method within 24 hours or your account is locked.",
     "manual", "Immediate action required", "security@account-check.help", [], "new", 6, 7),
    ("Your parcel could not be delivered. Reschedule here: http://203.0.113.55/track?id=XZ91",
     "gmail", "Delivery failed - action needed", "tracking@parcel-notice.info", [], "new", 1, 11),
]

# (action, path, reason, severity, agent_id, days_ago, hours_ago)
EVENTS = [
    ("File created", r"C:\Users\Veerendra G\Downloads\invoice.pdf.exe",
     "A document or image extension is followed by an executable/script extension.", "high", "VEEREN-PC", 0, 1),
    ("File modified", r"C:\Users\Veerendra G\Desktop\payroll.xlsx.bat",
     "A document or image extension is followed by an executable/script extension.", "high", "VEEREN-PC", 1, 2),
    ("File created", r"C:\Users\Veerendra G\Downloads\setup_tool.ps1",
     "An executable or script file extension.", "medium", "VEEREN-PC", 1, 8),
    ("File moved", r"C:\Users\Veerendra G\Downloads\update.scr",
     "An executable or script file extension.", "medium", "VEEREN-PC", 2, 5),
    ("File created", r"C:\Users\Veerendra G\Documents\report.docx",
     "Routine file activity.", "info", "VEEREN-PC", 2, 12),
    ("File created", r"C:\Users\Veerendra G\Downloads\photos_backup.zip",
     "Routine file activity.", "info", "VEEREN-PC", 3, 4),
    ("File created", r"C:\Users\Veerendra G\Downloads\driver_update.exe",
     "An executable or script file extension.", "medium", "VEEREN-PC", 5, 6),
]

DEMO_TAG = "[demo]"


def reset(store):
    with store.connect() as db:
        a = db.execute("DELETE FROM scan_logs WHERE notes=?", (DEMO_TAG,)).rowcount
        b = db.execute("DELETE FROM threat_logs WHERE notes=?", (DEMO_TAG,)).rowcount
        c = db.execute("DELETE FROM history").rowcount
        d = db.execute("DELETE FROM agents").rowcount
    print(f"Cleared demo rows: {a} email, {b} desktop, {c} history, {d} agents")


def seed(store, detector):
    emails = desktop = 0
    with store.connect() as db:
        for text, source, subject, sender, links, status, d, h in EMAILS:
            r = detector.scan(text, extra_links=links)
            db.execute(
                """INSERT INTO scan_logs
                   (timestamp, scanned_text, prediction, source, severity, subject, sender,
                    reasons, links, model_score, review_status, notes)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (ts(d, h), text[:10000], r["prediction"], source, r["severity"], subject, sender,
                 json.dumps(r["reasons"]), json.dumps(r["links"]), r["model_score"], status, DEMO_TAG))
            emails += 1
        for i, (action, path, reason, severity, agent, d, h) in enumerate(EVENTS):
            db.execute(
                """INSERT OR IGNORE INTO threat_logs
                   (timestamp, threat_type, details, severity, event_id, agent_id, source, review_status, notes)
                   VALUES (?, ?, ?, ?, ?, ?, 'desktop', 'new', ?)""",
                (ts(d, h), action, f"{path}: {reason}", severity, f"demo-{i}", agent, DEMO_TAG))
            desktop += 1
    # agent heartbeat (shows the agent as online)
    store.heartbeat("VEEREN-PC", 0)
    # awareness history: two risk assessments and two quiz attempts
    from awareness import risk_score, QUIZ
    a1 = {"q1": "No", "q2": "No", "q3": "Yes", "q4": "No", "q5": "No"}
    a2 = {"q1": "Yes", "q2": "Yes", "q3": "Yes", "q4": "No", "q5": "Yes"}
    store.save_history("risk", risk_score(a1))
    store.save_history("risk", risk_score(a2))
    for picks in ([1, 2, 1, 0, 2], [1, 0, 1, 0, 2]):
        answers = {q["id"]: picks[i] for i, q in enumerate(QUIZ)}
        result = {"score": sum(answers[q["id"]] == q["answer"] for q in QUIZ), "total": len(QUIZ),
                  "feedback": [{"question": q["question"], "correct": answers[q["id"]] == q["answer"],
                                "explanation": q["explanation"]} for q in QUIZ]}
        store.save_history("quiz", result)
    return emails, desktop


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reset", action="store_true", help="clear previous demo rows first")
    args = ap.parse_args()

    settings = Settings()
    store = Store(settings.db_path)
    detector = Detector(settings.model_path, enabled=settings.model_enabled)

    if args.reset:
        reset(store)
    emails, desktop = seed(store, detector)
    s = store.summary()
    print(f"Database: {settings.db_path}")
    print(f"Seeded {emails} email scans and {desktop} desktop alerts, 1 agent, 4 awareness records.")
    print(f"Totals now -> email scans: {s['email_scans']}, flagged: {s['flagged_emails']}, "
          f"desktop events: {s['desktop_events']}, unreviewed high: {s['unreviewed_high']}")
    print("Refresh the dashboard (Rerun / press R in Streamlit) to see the data.")


if __name__ == "__main__":
    sys.exit(main())
