import base64
import json
import time
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest

import gmail_service


@pytest.fixture
def flow(client, settings, monkeypatch):
    settings.credentials_path.write_text('{}')
    flow = Mock()
    flow.authorization_url.return_value = ('https://accounts.google.com/authorize?state=test-state', 'test-state')
    flow.credentials.to_json.return_value = '{"token": "test-only"}'
    monkeypatch.setattr(gmail_service.Flow, 'from_client_secrets_file', Mock(return_value=flow))
    return flow


def begin(client, owner):
    url = client.post('/auth/gmail/start', headers=owner).json()['url']
    response = client.get(url, follow_redirects=False)
    return url, response


def test_oauth_requires_browser_state_and_is_single_use(client, owner, flow, settings):
    # TestClient host must match the configured backend so cookies bind correctly.
    client.base_url = 'http://127.0.0.1:8000'
    url, response = begin(client, owner)
    assert response.status_code == 303
    assert 'HttpOnly' in response.headers['set-cookie']
    assert client.get(url, follow_redirects=False).status_code == 400
    assert client.get('/callback?code=evil&state=wrong').status_code == 400
    saved = client.cookies.get('cybershield_oauth')
    client.cookies.clear()
    assert client.get('/callback?code=evil&state=test-state').status_code == 400
    flow.fetch_token.assert_not_called()
    client.cookies.set('cybershield_oauth', saved, domain='127.0.0.1', path='/callback')
    response = client.get('/callback?code=valid&state=test-state', follow_redirects=False)
    assert response.status_code == 303
    assert settings.token_path.exists()
    assert response.headers['location'] == settings.frontend_url
    assert client.get('/callback?code=valid&state=test-state').status_code == 400
    flow.fetch_token.assert_called_once_with(code='valid', timeout=20)
    assert gmail_service.Flow.from_client_secrets_file.call_args.kwargs['redirect_uri'] == settings.redirect_uri


def test_expiration_and_exchange_failure_preserve_credentials(client, owner, flow, settings):
    client.base_url = 'http://127.0.0.1:8000'
    service = client.app.state.gmail
    url = client.post('/auth/gmail/start', headers=owner).json()['url']
    ticket = parse_qs(urlsplit(url).query)['ticket'][0]
    service.tickets[ticket] = time.monotonic() - 1
    assert client.get(url, follow_redirects=False).status_code == 400
    begin(client, owner)
    service.transactions['test-state']['expires'] = time.monotonic() - 1
    assert client.get('/callback?state=test-state&code=valid').status_code == 400
    begin(client, owner)
    sentinel = object()
    service.creds = sentinel
    settings.token_path.write_text('existing-token')
    flow.fetch_token.side_effect = RuntimeError('provider failed')
    assert client.get('/callback?state=test-state&code=valid').status_code == 502
    assert service.creds is sentinel
    assert settings.token_path.read_text() == 'existing-token'
    assert client.delete('/auth/gmail', headers=owner).status_code == 200
    assert service.creds is None and not settings.token_path.exists()


def test_provider_denial_and_forged_ticket(client, owner, flow):
    client.base_url = 'http://127.0.0.1:8000'
    assert client.get('/login?ticket=' + 'x' * 40).status_code == 400
    begin(client, owner)
    assert client.get('/callback?state=test-state&error=access_denied').status_code == 400
    flow.fetch_token.assert_not_called()


def test_real_google_flow_uses_readonly_scope_and_pkce(client, owner, settings):
    settings.credentials_path.write_text(json.dumps({'web': {
        'client_id': 'test.apps.googleusercontent.com', 'client_secret': 'not-a-real-secret',
        'auth_uri': 'https://accounts.google.com/o/oauth2/auth',
        'token_uri': 'https://oauth2.googleapis.com/token', 'redirect_uris': [settings.redirect_uri]}}))
    _, response = begin(client, owner)
    assert response.status_code == 303
    parameters = parse_qs(urlsplit(response.headers['location']).query)
    assert parameters['redirect_uri'] == [settings.redirect_uri]
    assert parameters['scope'] == ['https://www.googleapis.com/auth/gmail.readonly']
    assert parameters['code_challenge_method'] == ['S256']
    assert parameters['code_challenge'][0]


def test_disconnect_invalidates_pending_callback(client, owner, flow):
    client.base_url = 'http://127.0.0.1:8000'
    begin(client, owner)
    assert client.delete('/auth/gmail', headers=owner).status_code == 200
    assert client.get('/callback?state=test-state&code=valid').status_code == 400
    flow.fetch_token.assert_not_called()


def encode(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip('=')


def test_nested_mime_and_html_links():
    message = {'payload': {'headers': [{'name': 'Subject', 'value': 'Test'}], 'parts': [
        {'mimeType': 'multipart/alternative', 'parts': [
            {'mimeType': 'text/plain', 'body': {'data': encode('Hello team')}},
            {'mimeType': 'text/html', 'body': {'data': encode('<a href="http://127.0.0.1/login">Visit</a>')}}]},
        {'filename': 'ignore.txt', 'mimeType': 'text/plain', 'body': {'data': encode('attachment')}}]}}
    body, subject, _, links = gmail_service.extract_message(message)
    assert body == 'Hello team' and subject == 'Test'
    assert links == ['http://127.0.0.1/login']
    assert gmail_service.extract_message({'payload': {'mimeType': 'text/plain', 'body': {'data': encode('Top level')}}})[0] == 'Top level'


def test_polling_deduplicates_and_never_changes_mailbox(client, monkeypatch):
    service = client.app.state.gmail
    service.creds = SimpleNamespace(valid=True, refresh_token='test')
    gmail = Mock()
    messages = gmail.users.return_value.messages.return_value
    gmail.users.return_value.getProfile.return_value.execute.return_value = {'emailAddress': 'test@example.com'}
    messages.list.return_value.execute.side_effect = [
        {'messages': [{'id': 'one'}], 'nextPageToken': 'page2'}, {'messages': [{'id': 'two'}]},
        {'messages': [{'id': 'one'}, {'id': 'two'}]}]
    messages.get.return_value.execute.return_value = {'internalDate': str(int(time.time() * 1000)),
                                                      'payload': {'mimeType': 'text/plain', 'body': {'data': encode('Hello team')}}}
    monkeypatch.setattr(service, '_client', lambda: gmail)
    assert service.scan()['scanned'] == 2
    assert service.scan()['scanned'] == 0
    assert client.app.state.store.logs('email')['total'] == 2
    messages.modify.assert_not_called()
    assert service.last_success and service.error is None
    messages.list.return_value.execute.side_effect = RuntimeError('offline')
    assert service.scan()['status'] == 'error'
    assert service.error


def test_malformed_message_does_not_block_following_mail(client, monkeypatch):
    service = client.app.state.gmail
    service.creds = SimpleNamespace(valid=True, refresh_token='test')
    gmail = Mock()
    messages = gmail.users.return_value.messages.return_value
    gmail.users.return_value.getProfile.return_value.execute.return_value = {'emailAddress': 'test@example.com'}
    messages.list.return_value.execute.return_value = {'messages': [{'id': 'bad'}, {'id': 'good'}]}
    stamp = str(int(time.time() * 1000))
    messages.get.return_value.execute.side_effect = [
        {'internalDate': stamp, 'payload': {'mimeType': 'text/plain', 'body': {'data': 'a'}}},
        {'internalDate': stamp, 'payload': {'mimeType': 'text/plain', 'body': {'data': encode('Hello')}}}]
    monkeypatch.setattr(service, '_client', lambda: gmail)
    result = service.scan()
    assert result['status'] == 'partial' and result['scanned'] == result['failed'] == 1
    assert not service.store.processed('test@example.com', 'bad')
    assert service.store.processed('test@example.com', 'good')
