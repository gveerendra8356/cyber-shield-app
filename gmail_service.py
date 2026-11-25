"""Single-owner Gmail OAuth and read-only polling."""
import base64
import hashlib
import os
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import Message

import httplib2
from fastapi import HTTPException
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow
from google_auth_httplib2 import AuthorizedHttp
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from detection import html_content
from storage import now

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']


class BoundedRequest(Request):
    def __call__(self, *args, **kwargs):
        kwargs.setdefault('timeout', 20)
        return super().__call__(*args, **kwargs)


def extract_message(message):
    """Read nested inline MIME bodies without downloading attachments."""
    plain, html, links = [], [], []

    def walk(part):
        if part.get('filename'):
            return
        data = part.get('body', {}).get('data')
        mime = part.get('mimeType', '')
        if data and mime in {'text/plain', 'text/html'}:
            headers = {h['name'].lower(): h['value'] for h in part.get('headers', [])}
            metadata = Message()
            metadata['content-type'] = headers.get('content-type', mime)
            raw = base64.urlsafe_b64decode(data + '=' * (-len(data) % 4))
            try:
                body = raw.decode(metadata.get_content_charset() or 'utf-8', errors='replace')
            except LookupError:
                body = raw.decode('utf-8', errors='replace')
            if mime == 'text/html':
                visible, hrefs = html_content(body)
                html.append(visible)
                links.extend(hrefs)
            else:
                plain.append(body)
        for child in part.get('parts', []):
            walk(child)

    payload = message.get('payload', {})
    walk(payload)
    headers = {h['name'].lower(): h['value'] for h in payload.get('headers', [])}
    body = '\n'.join(plain or html) or message.get('snippet', '')
    return body[:100000], headers.get('subject', '')[:500], headers.get('from', '')[:500], links[:100]


class GmailService:
    def __init__(self, settings, store, detector):
        self.settings, self.store, self.detector = settings, store, detector
        self.lock = threading.RLock()
        self.oauth_lock = threading.Lock()
        self.creds = self.account = self.last_success = self.error = None
        self.tickets, self.transactions = {}, {}
        self.next_page = None
        self.running = False
        self.last_result = None
        self.stop_requested = threading.Event()
        if settings.token_path.exists():
            try:
                self.creds = Credentials.from_authorized_user_file(settings.token_path, SCOPES)
            except (ValueError, OSError):
                self.error = 'Saved Gmail credentials could not be loaded. Reconnect Gmail.'

    def status(self):
        credentials = self.creds
        return {'connected': bool(credentials and (credentials.valid or credentials.refresh_token)),
                'account': self.account, 'last_success': self.last_success, 'error': self.error,
                'configured': self.settings.credentials_path.exists(), 'scanning': self.running,
                'last_result': self.last_result}

    def _prune(self):
        current = time.monotonic()
        self.tickets = {k: v for k, v in self.tickets.items() if v > current}
        self.transactions = {k: v for k, v in self.transactions.items() if v['expires'] > current}

    def ticket(self):
        if not self.settings.credentials_path.exists():
            raise HTTPException(503, 'Configure the Google OAuth client credentials file first.')
        with self.oauth_lock:
            self._prune()
            if len(self.tickets) + len(self.transactions) >= 100:
                raise HTTPException(429, 'Too many pending connection attempts. Try again later.')
            ticket = secrets.token_urlsafe(32)
            self.tickets[ticket] = time.monotonic() + 120
        return self.settings.backend_url + '/login?ticket=' + ticket

    def begin(self, ticket):
        with self.oauth_lock:
            self._prune()
            if self.tickets.pop(ticket, 0) <= time.monotonic():
                raise HTTPException(400, 'Connection link expired or was already used. Start again from the dashboard.')
            flow = Flow.from_client_secrets_file(str(self.settings.credentials_path), scopes=SCOPES,
                                                redirect_uri=self.settings.redirect_uri, autogenerate_code_verifier=True)
            url, state = flow.authorization_url(access_type='offline', prompt='consent')
            browser = secrets.token_urlsafe(32)
            self.transactions[state] = {'flow': flow, 'browser': hashlib.sha256(browser.encode()).hexdigest(),
                                        'expires': time.monotonic() + 600}
        return url, browser

    def complete(self, state, browser, code, denied=False):
        with self.lock:
            # Use the same lock order as disconnect so a cancelled transaction cannot reconnect later.
            with self.oauth_lock:
                self._prune()
                transaction = self.transactions.get(state)
                digest = hashlib.sha256(browser.encode()).hexdigest()
                if not transaction or not secrets.compare_digest(transaction['browser'], digest):
                    raise HTTPException(400, 'Invalid or expired OAuth transaction. Start again from the dashboard.')
                del self.transactions[state]
            if denied or not code:
                raise HTTPException(400, 'Gmail authorization was not completed.')
            try:
                transaction['flow'].fetch_token(code=code, timeout=20)
                candidate = transaction['flow'].credentials
                self._save(candidate)
            except Exception:
                raise HTTPException(502, 'Google authorization failed. Existing connection was preserved.') from None
            self.creds, self.account, self.error = candidate, None, None
            self.next_page = None
            self.last_success = self.last_result = None

    def _save(self, credentials):
        path = self.settings.token_path
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix('.tmp')
        try:
            with open(temporary, 'w', encoding='utf-8') as output:
                os.chmod(temporary, 0o600)
                output.write(credentials.to_json())
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)

    def disconnect(self):
        with self.lock:
            self.settings.token_path.unlink(missing_ok=True)
            self.creds, self.account, self.error = None, None, None
            self.next_page = None
            self.last_success = self.last_result = None
            with self.oauth_lock:
                self.tickets.clear()
                self.transactions.clear()

    def _client(self):
        http = AuthorizedHttp(self.creds, http=httplib2.Http(timeout=20))
        return build('gmail', 'v1', http=http, cache_discovery=False)

    def scan(self):
        if not self.lock.acquire(blocking=False):
            return {'status': 'busy', 'scanned': 0}
        client = None
        scanned = 0
        failed = 0
        self.running = True
        deadline = time.monotonic() + 45
        try:
            if not self.creds:
                return {'status': 'disconnected', 'scanned': 0}
            if not self.creds.valid:
                if not self.creds.refresh_token:
                    raise ValueError('Reconnect required')
                self.creds.refresh(BoundedRequest())
                self._save(self.creds)
            client = self._client()
            self.account = client.users().getProfile(userId='me').execute()['emailAddress']
            messages = client.users().messages()
            page_token, scanned, pages = self.next_page, 0, 0
            cutoff = datetime.now(timezone.utc) - timedelta(days=self.settings.retention_days)
            while True:
                page = messages.list(userId='me', q=f'in:inbox newer_than:{self.settings.retention_days}d',
                                     pageToken=page_token, maxResults=100).execute()
                for item in page.get('messages', []):
                    if self.stop_requested.is_set():
                        return {'status': 'stopping', 'scanned': scanned}
                    if time.monotonic() >= deadline:
                        # Resume this page; already committed message IDs will be skipped.
                        self.next_page = page_token
                        self.last_success = now() if not failed else self.last_success
                        self.error = f'{failed} messages could not be parsed and will be retried.' if failed else None
                        self.last_result = {'status': 'partial' if failed else 'scanned', 'scanned': scanned, 'failed': failed, 'limited': True}
                        return self.last_result
                    if self.store.processed(self.account, item['id']):
                        continue
                    try:
                        message = messages.get(userId='me', id=item['id'], format='full').execute()
                    except HttpError as error:
                        if error.resp.status == 404:
                            continue  # Message was removed between listing and fetching.
                        raise
                    if int(message.get('internalDate', '0')) / 1000 < cutoff.timestamp():
                        continue
                    try:
                        body, subject, sender, links = extract_message(message)
                    except (ValueError, UnicodeError, RecursionError):
                        failed += 1
                        continue
                    result = self.detector.scan(subject + '\n' + body, links)
                    self.store.add_scan(body if self.settings.store_content else '', result, 'gmail', subject, sender,
                                        self.account, item['id'])
                    scanned += 1
                pages += 1
                page_token = page.get('nextPageToken')
                if not page_token or pages >= 10:
                    break
            self.next_page = page_token
            self.last_success = now() if not failed else self.last_success
            self.error = f'{failed} messages could not be parsed and will be retried.' if failed else None
            self.last_result = {'status': 'partial' if failed else 'scanned', 'scanned': scanned, 'failed': failed, 'limited': bool(page_token)}
            return self.last_result
        except Exception:
            self.next_page = None
            self.error = 'Gmail scan failed. Check the connection, network, and Google API configuration; reconnect if needed.'
            self.last_result = {'status': 'error', 'scanned': scanned}
            return self.last_result
        finally:
            try:
                if client is not None:
                    client.close()
            finally:
                self.running = False
                self.lock.release()

