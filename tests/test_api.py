import csv
import io
import sqlite3
import threading
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from main import create_app
from storage import Store


@pytest.mark.parametrize('path', ['/status', '/get-logs', '/get-threat-logs', '/logs/email', '/logs/desktop/export', '/history/risk', '/quiz', '/risk/questions'])
def test_private_reads_require_owner(client, owner, agent_headers, path):
    assert client.get(path).status_code == 401
    assert client.get(path, headers=agent_headers).status_code == 401
    assert client.get(path, headers=owner).status_code == 200


def test_auth_rejects_writes_without_side_effects(client, owner, agent_headers):
    alert = {'event_id': str(uuid4()), 'agent_id': 'test', 'threat_type': 'Created', 'details': 'test'}
    assert client.post('/scan-email', json={'text': 'hello'}).status_code == 401
    assert client.post('/scan-email', headers=agent_headers, json={'text': 'hello'}).status_code == 401
    assert client.post('/log-threat', headers=owner, json=alert).status_code == 401
    assert client.post('/log-threat', json=alert).status_code == 401
    for headers in ({}, agent_headers):
        assert client.post('/auth/gmail/start', headers=headers).status_code == 401
        assert client.delete('/auth/gmail', headers=headers).status_code == 401
        assert client.post('/calculate-risk', headers=headers, json={'answers': {}}).status_code == 401
    summary = client.get('/status', headers=owner).json()
    assert summary['email_scans'] == summary['desktop_events'] == 0


def test_scan_review_export_delete(client, owner, settings):
    settings.store_content = True
    response = client.post('/scan-email', headers=owner, json={'text': '=urgent verify account http://127.0.0.1/pay'})
    assert response.status_code == 200
    result = response.json()
    assert result['severity'] == 'high' and result['reasons']
    entry_id = result['id']
    assert client.patch(f'/logs/email/{entry_id}', headers=owner, json={'status': 'false_positive', 'notes': 'verified'}).status_code == 200
    logs = client.get('/logs/email', headers=owner, params={'search': 'verified', 'review_status': 'false_positive'}).json()
    assert logs['total'] == 1
    assert logs['items'][0]['id'] == entry_id
    csv_response = client.get('/logs/email/export', headers=owner)
    row = next(csv.DictReader(io.StringIO(csv_response.text)))
    assert row['scanned_text'].startswith("'=")
    assert client.delete(f'/logs/email/{entry_id}', headers=owner).status_code == 200
    assert client.delete(f'/logs/email/{entry_id}', headers=owner).status_code == 404


def test_input_validation_and_no_raw_content(client, owner):
    for text in ('', '   ', 'a' * 100001):
        assert client.post('/scan-email', headers=owner, json={'text': text}).status_code == 422
    assert client.post('/scan-email', headers=owner, json={'text': 'Team meeting tomorrow'}).status_code == 200
    assert client.get('/get-logs', headers=owner).json()[0]['scanned_text'] == ''
    assert client.get('/logs/email?limit=201', headers=owner).status_code == 422
    assert client.get('/logs/email?since=2026-10-12&until=2026-10-01', headers=owner).status_code == 422


def test_risk_and_quiz_history(client, owner):
    for answers in ({}, {'q6': 'Yes'}, {f'q{i}': 'Maybe' for i in range(1, 6)}):
        assert client.post('/calculate-risk', headers=owner, json={'answers': answers}).status_code == 422
    for answer, expected in [('Yes', 100), ('No', 0)]:
        result = client.post('/calculate-risk', headers=owner, json={'answers': {f'q{i}': answer for i in range(1, 6)}}).json()
        assert result['score'] == expected
        assert len(result['recommendations']) == (0 if answer == 'Yes' else 5)
    assert len(client.get('/history/risk', headers=owner).json()) == 2
    assert 'answer' not in client.get('/quiz', headers=owner).json()[0]
    result = client.post('/quiz', headers=owner, json={'answers': dict(q1=1, q2=2, q3=1, q4=0, q5=2)}).json()
    assert result['score'] == 5
    assert len(client.get('/history/quiz', headers=owner).json()) == 1


def test_agent_idempotency_heartbeat(client, owner, agent_headers):
    alert = {'event_id': str(uuid4()), 'agent_id': 'desktop', 'threat_type': 'Script', 'details': 'example.ps1', 'severity': 'medium'}
    first = client.post('/log-threat', headers=agent_headers, json=alert)
    second = client.post('/log-threat', headers=agent_headers, json=alert)
    assert first.status_code == 200 and first.json()['id'] == second.json()['id']
    assert client.get('/logs/desktop', headers=owner).json()['total'] == 1
    assert client.post('/agent/heartbeat', headers=agent_headers, json={'agent_id': 'desktop', 'pending': 2}).status_code == 200
    assert client.get('/status', headers=owner).json()['agents'][0]['online']


def test_retention_and_legacy_migration(tmp_path):
    path = tmp_path / 'legacy.db'
    with sqlite3.connect(path) as db:
        db.execute('CREATE TABLE scan_logs(id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, scanned_text TEXT NOT NULL, prediction TEXT NOT NULL)')
        db.execute("INSERT INTO scan_logs VALUES(1, '2000-01-01T00:00:00', 'existing text', 'ham')")
    store = Store(path)
    assert store.logs('email')['items'][0]['scanned_text'] == 'existing text'
    assert store.cleanup(30) == 1
    assert store.logs('email')['total'] == 0


def test_missing_secrets_fail_closed(settings):
    settings.api_key = ''
    with pytest.raises(ValueError, match='distinct'):
        with TestClient(create_app(settings)):
            pass


def test_single_worker_lock(client, settings):
    with pytest.raises(RuntimeError, match='one worker'):
        with TestClient(create_app(settings)):
            pass


def test_public_health_contains_no_private_status(client):
    response = client.get('/health')
    assert response.json() == {'status': 'ok', 'service': 'CyberShield'}
    assert response.headers['cache-control'] == 'no-store'
    assert client.get('/docs').status_code == 404


def test_large_chunked_body_rejected(client, owner):
    response = client.post('/scan-email', headers=owner, content=iter([b'x' * 600000, b'y' * 600000]))
    assert response.status_code == 413


def test_manual_gmail_scan_uses_background_worker(client, owner, monkeypatch):
    assert client.post('/gmail/scan', headers=owner).status_code == 409
    service = client.app.state.gmail
    service.creds = SimpleNamespace(valid=True, refresh_token='test')
    called = threading.Event()
    monkeypatch.setattr(service, 'scan', lambda: called.set())
    assert client.post('/gmail/scan', headers=owner).json()['status'] == 'queued'
    assert called.wait(2)
