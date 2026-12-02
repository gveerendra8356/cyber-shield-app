"""Generate a representative (synthetic) phishing/legitimate email dataset.

Writes a CSV with `text,label` columns (labels: spam / ham) for training the
email classifier with model_trainer.py. The data is synthetic and for
demonstration and pipeline validation; real-world accuracy requires a
licensed, consented corpus of actual email.

    python make_sample_dataset.py            # -> data/labeled_emails.csv
"""
import csv
import random
from pathlib import Path

random.seed(42)
OUT = Path('data/labeled_emails.csv')

BRANDS = ['PayPal', 'Netflix', 'Amazon', 'Microsoft', 'Apple', 'your bank', 'ICICI', 'HDFC',
          'Google', 'DHL', 'FedEx', 'the IT team', 'Instagram', 'WhatsApp', 'Coinbase']
NAMES = ['Priya', 'Arjun', 'Sam', 'Ravi', 'Meera', 'the team', 'Alex', 'Divya', 'John', 'Sara']
BAD_URLS = ['http://185.220.101.4/verify', 'http://secure-login-update.ru/account',
            'https://xn--paypl-9za.com/signin', 'http://192.0.2.9/reset', 'http://bit.ly/3xT9k',
            'http://account-verify.help/login', 'http://198.51.100.7/portal', 'http://tiny.cc/win99']
GOOD_URLS = ['https://intranet.company.com/docs', 'https://github.com/team/repo',
             'https://calendar.company.com', 'https://drive.company.com/report']

SPAM_TEMPLATES = [
    "URGENT: your {brand} account will be suspended within 24 hours. Verify your password now at {url}",
    "Your {brand} payment failed. Update your card details immediately at {url} to avoid service interruption.",
    "Security alert: unusual login to your {brand} account. Confirm your identity here: {url}",
    "Congratulations! You have won a prize from {brand}. Claim your reward now at {url}",
    "Final notice: verify your account {url} or it will be permanently locked within 24 hours.",
    "{brand} invoice attached. Your account is overdue. Pay immediately via {url} to avoid penalty.",
    "Dear customer, we detected suspicious activity. Reset your password urgently: {url}",
    "Your parcel could not be delivered. Reschedule and pay the fee here: {url}",
    "ACTION REQUIRED: confirm your banking details at {url} within 24 hours or lose access.",
    "You have a pending refund of $450. Submit your account information at {url} to receive it.",
    "Urgent: the CEO needs you to buy gift card codes and send the numbers back by email today. Keep it confidential.",
    "Please wire transfer the pending amount today; send your one-time password to confirm the transaction.",
    "Your mailbox is full and will be deactivated. Verify your login credentials here: {url}",
    "Crypto wallet alert: verify your 12 word seed phrase at {url} to restore access to your funds.",
    "We could not verify your identity. Click {url} and enter your password and OTP to continue.",
    "Tax refund approved. Provide your bank account and card number at {url} to claim immediately.",
    "Your subscription payment is declining. Re-enter your credit card at {url} now.",
    "Immediate action needed: your account was compromised, reset it at {url} using your current password.",
    "Win a free iPhone! Limited offer, claim now by verifying your details at {url}.",
    "Reminder: unpaid invoice. Avoid legal action by paying through {url} within 24 hours.",
]
HAM_TEMPLATES = [
    "Hi {name}, our team meeting is scheduled for 10 AM tomorrow in room 3. Agenda attached.",
    "Please review the quarterly report before Friday and share your comments.",
    "Thanks {name}, I have pushed the changes to the repository: {url}",
    "Reminder: the project demo is on Thursday. Let me know if the timing works for you.",
    "Hi {name}, attached is the invoice for last month's consulting services. Thank you.",
    "The server maintenance is complete. All systems are back online as of this morning.",
    "Here is the weekly newsletter with the latest product updates and release notes.",
    "Can we reschedule our 1:1 to next week? Something came up on my end.",
    "Great job on the presentation today, {name}. The client was impressed.",
    "Please find the meeting notes and action items from today's standup attached.",
    "The documents you requested are available on the shared drive: {url}",
    "Hi {name}, your leave request for next Monday has been approved by HR.",
    "Lunch plan for Friday? Thinking of the new place near the office.",
    "The design review is moved to 2 PM. Calendar invite updated: {url}",
    "Attached is the signed contract. Let me know if anything else is needed.",
    "Monthly expense report is due by the 5th. Please submit your receipts.",
    "Welcome to the team, {name}! Here is the onboarding guide and your schedule.",
    "The bug you reported is fixed in the latest build. Please verify when you can.",
    "Thanks for your help last week. The report was submitted on time.",
    "Our book club meets this Saturday at 4 PM. Reading chapter five this week.",
]


# Neutral wrappers add natural variety without leaking the label.
GREET = ['', '', 'Hi, ', 'Hello, ', 'Dear customer, ', 'Good morning, ']
CLOSE = ['', '', ' Thank you.', ' Regards.', ' Best, support team.', ' Ref: {ref}.', ' Ticket #{ref}.']


def expand(templates, label, target=150):
    rows = set()
    guard = 0
    while len(rows) < target and guard < target * 60:
        guard += 1
        t = random.choice(GREET) + random.choice(templates) + random.choice(CLOSE)
        text = t.format(brand=random.choice(BRANDS), name=random.choice(NAMES),
                        url=random.choice(BAD_URLS if label == 'spam' else GOOD_URLS),
                        ref=random.randint(10000, 99999))
        rows.add(text.strip())
    return [(text, label) for text in rows]


def main():
    rows = expand(SPAM_TEMPLATES, 'spam', 150) + expand(HAM_TEMPLATES, 'ham', 150)
    random.shuffle(rows)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, 'w', newline='', encoding='utf-8') as fh:
        writer = csv.writer(fh)
        writer.writerow(['text', 'label'])
        writer.writerows(rows)
    spam = sum(1 for _, l in rows if l == 'spam')
    print(f'Wrote {OUT} with {len(rows)} rows ({spam} spam, {len(rows) - spam} ham).')


if __name__ == '__main__':
    main()
