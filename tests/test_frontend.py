from types import SimpleNamespace
from urllib.parse import urlsplit

from streamlit.testing.v1 import AppTest

RISK_LABELS = ['Do you use MFA on all critical accounts?',
               'Do you use unique passwords and a password manager?',
               'Do you have a policy for using untrusted networks?',
               'Are important backups automated and restoration tested?',
               'Has everyone completed recent phishing-awareness training?']


def button(app, label):
    return next(b for b in app.button if b.label == label)


def markdown_text(app):
    return ' '.join((m.value or '') for m in app.markdown)


def test_dashboard_login_navigation_scan_and_quiz(client, settings, monkeypatch):
    calls = []

    def request(method, url, headers, timeout, **kwargs):
        calls.append((method, url))
        response = client.request(method, urlsplit(url).path, headers=headers, **kwargs)
        return SimpleNamespace(status_code=response.status_code, ok=response.is_success,
                               content=response.content, json=response.json)

    monkeypatch.setattr('requests.request', request)
    app = AppTest.from_file('frontend.py', default_timeout=30).run()
    assert not app.exception
    assert not calls, 'Anonymous dashboard must not fetch owner data using a server-side key'

    # Wrong key is rejected.
    app.text_input[0].set_value('wrong')
    button(app, 'Sign in').click().run()
    assert app.error

    # Correct owner key signs in and renders the themed dashboard (no st.metric now).
    app.text_input[0].set_value(settings.api_key)
    button(app, 'Sign in').click().run()
    assert not app.exception
    assert 'Security Overview' in markdown_text(app)
    assert not app.metric

    # Email scan flags a phishing message with explainable indicators.
    app.sidebar.radio[0].set_value('Email Scan').run()
    app.text_area[0].set_value('Urgent verify account http://127.0.0.1/login')
    button(app, 'Scan email').click().run()
    assert not app.exception
    assert 'indicators' in markdown_text(app).lower()

    # Every other page renders without error (Risk Assessment last, so its tabs stay open).
    for page in ['Desktop Alerts', 'Logs & Reports', 'Settings', 'Risk Assessment']:
        app.sidebar.radio[0].set_value(page).run()
        assert not app.exception, page

    # Risk assessment: all "Yes" -> score 100/100 shown in the score card.
    for radio in app.radio:
        if radio.label in RISK_LABELS:
            radio.set_value('Yes')
    button(app, 'Calculate score').click().run()
    assert not app.exception
    assert any('CYBER-HYGIENE SCORE' in (m.value or '') and '100' in (m.value or '')
               for m in app.markdown)

    # Awareness quiz: all correct -> 5 / 5.
    for qid, answer in dict(q1=1, q2=2, q3=1, q4=0, q5=2).items():
        app.radio(key='quiz_' + qid).set_value(answer)
    button(app, 'Grade quiz').click().run()
    assert not app.exception
    assert '5 / 5' in markdown_text(app)

    # Sign out returns to the owner sign-in screen.
    button(app, 'Sign out').click().run()
    assert not app.exception
    assert not app.metric
    assert app.text_input[0].label == 'Owner access key'
