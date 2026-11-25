from types import SimpleNamespace
from urllib.parse import urlsplit

from streamlit.testing.v1 import AppTest


def button(app, label):
    return next(b for b in app.button if b.label == label)


def test_dashboard_login_navigation_scan_and_quiz(client, settings, monkeypatch):
    calls = []

    def request(method, url, headers, timeout, **kwargs):
        calls.append((method, url))
        response = client.request(method, urlsplit(url).path, headers=headers, **kwargs)
        return SimpleNamespace(status_code=response.status_code, ok=response.is_success,
                               content=response.content, json=response.json)

    monkeypatch.setattr('requests.request', request)
    app = AppTest.from_file('frontend.py', default_timeout=20).run()
    assert not app.exception
    assert not calls, 'Anonymous dashboard must not fetch owner data using a server-side key'
    app.text_input[0].set_value('wrong')
    button(app, 'Sign in').click().run()
    assert app.error
    app.text_input[0].set_value(settings.api_key)
    button(app, 'Sign in').click().run()
    assert not app.exception
    assert len(app.metric) == 4
    app.sidebar.radio[0].set_value('Scan email').run()
    app.text_area[0].set_value('Urgent verify account http://127.0.0.1/login')
    button(app, 'Scan email').click().run()
    assert not app.exception and app.warning
    for page in ['Gmail', 'Activity & logs', 'Settings', 'Awareness & risk']:
        app.sidebar.radio[0].set_value(page).run()
        assert not app.exception, page
    for radio in app.radio:
        if radio.label in ['Do you use MFA on all critical accounts?', 'Do you use unique passwords and a password manager?',
                           'Do you have a policy for using untrusted networks?', 'Are important backups automated and restoration tested?',
                           'Has everyone completed recent phishing-awareness training?']:
            radio.set_value('Yes')
    button(app, 'Calculate score').click().run()
    assert not app.exception
    assert app.metric[0].value == '100/100'
    next(r for r in app.radio if r.label == 'Choose activity').set_value('Awareness quiz').run()
    for qid, answer in dict(q1=1, q2=2, q3=1, q4=0, q5=2).items():
        app.radio(key='quiz_' + qid).set_value(answer)
    button(app, 'Grade quiz').click().run()
    assert not app.exception and app.metric[0].value == '5/5'
    next(r for r in app.radio if r.label == 'Choose activity').set_value('Progress history').run()
    assert not app.exception
    button(app, 'Sign out').click().run()
    assert not app.exception
    assert not app.metric
    assert app.text_input[0].label == 'Owner access key'
