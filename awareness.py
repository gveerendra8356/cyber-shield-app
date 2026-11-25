"""Shared questionnaire content and deterministic scoring."""
RISK_QUESTIONS = {
    'q1': ('Do you use MFA on all critical accounts?', 30, 'Enable MFA on email, administrator, banking, and other critical accounts.'),
    'q2': ('Do you use unique passwords and a password manager?', 20, 'Use a password manager to create and store a unique long password for every account.'),
    'q3': ('Do you have a policy for using untrusted networks?', 10, 'Define approved remote-access methods and require encrypted connections on untrusted networks.'),
    'q4': ('Are important backups automated and restoration tested?', 25, 'Automate backups, keep an isolated copy, and regularly test restoring important data.'),
    'q5': ('Has everyone completed recent phishing-awareness training?', 15, 'Schedule awareness training and practice verifying unusual requests through a trusted channel.')}

QUIZ = [
    {'id': 'q1', 'question': 'An urgent email asks for your password. What should you do?',
     'options': ['Reply quickly', 'Verify through a known contact or official app', 'Forward your password to a colleague'],
     'answer': 1, 'explanation': 'Use an independently known contact or official app. Do not send passwords by email.'},
    {'id': 'q2', 'question': 'Which password practice best limits damage from one breached website?',
     'options': ['Reuse a complex password', 'Change one digit for each site', 'Use unique passwords stored in a password manager'],
     'answer': 2, 'explanation': 'Unique passwords prevent a stolen password from unlocking other accounts.'},
    {'id': 'q3', 'question': 'A scanner finds no suspicious indicators. What does that mean?',
     'options': ['The message is guaranteed safe', 'No indicators were found; still verify unusual requests', 'All attachments were executed safely'],
     'answer': 1, 'explanation': 'Detection is limited. A clean result does not prove content or attachments are safe.'},
    {'id': 'q4', 'question': 'What proves a backup is useful?',
     'options': ['A successful restore test', 'Its filename includes backup', 'It is on the same disk'],
     'answer': 0, 'explanation': 'Test restoration and maintain an isolated copy.'},
    {'id': 'q5', 'question': 'A colleague asks for an MFA code through chat. What should you do?',
     'options': ['Share it if the photo looks familiar', 'Share half the code', 'Do not share it; verify independently'],
     'answer': 2, 'explanation': 'MFA codes are secrets. An attacker may control a familiar account.'}]


def risk_score(answers):
    score = sum(value[1] for key, value in RISK_QUESTIONS.items() if answers[key] == 'Yes')
    return {'score': score, 'total_possible_score': 100,
            'risk_level': 'Low' if score >= 80 else 'Medium' if score >= 50 else 'High',
            'recommendations': [v[2] for k, v in RISK_QUESTIONS.items() if answers[k] == 'No'], 'answers': answers}
