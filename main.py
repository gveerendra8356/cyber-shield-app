"""CyberShield single-owner API. Start with one Uvicorn worker."""
import csv
import base64
import binascii
import io
import json
import secrets
import threading
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from typing import Literal
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.security import APIKeyHeader
from filelock import FileLock, Timeout
from pydantic import BaseModel, ConfigDict, Field, field_validator

from awareness import QUIZ, RISK_QUESTIONS, risk_score
from config import Settings
from detection import Detector
from email_inspector import inspect_email
from gmail_service import GmailService
from middleware import RequestSizeLimit
from storage import Store

LogKind = Literal['email', 'desktop']
Severity = Literal['info', 'medium', 'high']
ReviewStatus = Literal['new', 'reviewed', 'false_positive']


class Input(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)


class ScanRequest(Input):
    text: str = Field(min_length=1, max_length=100000)


class EmailFileRequest(Input):
    content_base64: str = Field(min_length=1, max_length=950000)


class RiskRequest(Input):
    answers: dict[str, Literal['Yes', 'No']]

    @field_validator('answers')
    @classmethod
    def complete(cls, value):
        if set(value) != set(RISK_QUESTIONS):
            raise ValueError('Answer exactly q1 through q5')
        return value


class ThreatAlert(Input):
    threat_type: str = Field(min_length=1, max_length=100)
    details: str = Field(min_length=1, max_length=2000)
    severity: Severity = 'info'
    event_id: UUID
    agent_id: str = Field(min_length=1, max_length=100, pattern=r'^[\w.-]+$')


class Heartbeat(Input):
    agent_id: str = Field(min_length=1, max_length=100, pattern=r'^[\w.-]+$')
    pending: int = Field(ge=0, le=1000000)


class Review(Input):
    status: ReviewStatus
    notes: str = Field(default='', max_length=2000)


class QuizRequest(Input):
    answers: dict[str, int]

    @field_validator('answers')
    @classmethod
    def complete(cls, value):
        if set(value) != {q['id'] for q in QUIZ} or any(v not in (0, 1, 2) for v in value.values()):
            raise ValueError('Answer each quiz question with an option index from 0 to 2')
        return value


def create_app(settings=None):
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app):
        settings.validate()
        settings.db_path.parent.mkdir(parents=True, exist_ok=True)
        process_lock = FileLock(str(settings.db_path) + '.lock')
        try:
            process_lock.acquire(timeout=0)
        except Timeout:
            raise RuntimeError('Another backend owns this database. Run exactly one worker.') from None
        stopped = threading.Event()
        scan_requested = threading.Event()
        app.state.scan_requested = scan_requested
        worker = None
        try:
            app.state.store = Store(settings.db_path)
            app.state.detector = Detector(settings.model_path, settings.model_enabled)
            app.state.gmail = GmailService(settings, app.state.store, app.state.detector)
            app.state.store.cleanup(settings.retention_days)

            def poll():
                while True:
                    requested = scan_requested.wait(min(settings.scan_interval, 3600))
                    scan_requested.clear()
                    if stopped.is_set():
                        break
                    try:
                        if requested or settings.scheduler_enabled:
                            app.state.gmail.scan()
                        app.state.store.cleanup(settings.retention_days)
                    except Exception:
                        app.state.gmail.error = 'Background job failed. Check storage and connection configuration.'

            worker = threading.Thread(target=poll, name='gmail-scanner', daemon=True)
            worker.start()
            yield
        finally:
            stopped.set()
            scan_requested.set()
            if hasattr(app.state, 'gmail'):
                app.state.gmail.stop_requested.set()
            if worker:
                worker.join()
            process_lock.release()

    app = FastAPI(title='CyberShield', version='3.0.0', lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    header = APIKeyHeader(name='X-API-Key', auto_error=False)

    def admin(key: str | None = Depends(header)):
        if not settings.api_key or not key or not secrets.compare_digest(key.encode(), settings.api_key.encode()):
            raise HTTPException(401, 'Owner authentication required')

    def agent(key: str | None = Depends(header)):
        if not settings.agent_key or not key or not secrets.compare_digest(key.encode(), settings.agent_key.encode()):
            raise HTTPException(401, 'Agent authentication required')

    @app.middleware('http')
    async def response_headers(request, call_next):
        length = request.headers.get('content-length')
        if length:
            try:
                if int(length) > 1048576:
                    return Response('Request too large', status_code=413)
            except ValueError:
                return Response('Invalid content length', status_code=400)
        response = await call_next(request)
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    app.add_middleware(RequestSizeLimit)

    @app.get('/')
    @app.get('/health')
    def health():
        with app.state.store.connect() as db:
            db.execute('SELECT COUNT(*) FROM scan_logs')
        return {'status': 'ok', 'service': 'CyberShield'}

    @app.get('/status', dependencies=[Depends(admin)])
    def status():
        summary = app.state.store.summary()
        for item in summary['agents']:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(item['timestamp'])).total_seconds()
            item['online'] = age < 120
        return {**summary, 'gmail': app.state.gmail.status(), 'model': app.state.detector.model_status,
                'scheduler_enabled': settings.scheduler_enabled, 'scan_interval_seconds': settings.scan_interval,
                'retention_days': settings.retention_days, 'store_email_content': settings.store_content}

    @app.post('/auth/gmail/start', dependencies=[Depends(admin)])
    def start():
        return {'url': app.state.gmail.ticket()}

    @app.get('/login')
    def login(ticket: str = Query(min_length=20, max_length=200)):
        try:
            url, browser = app.state.gmail.begin(ticket)
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(503, 'Google OAuth configuration could not be loaded.') from None
        response = RedirectResponse(url, status_code=303)
        response.set_cookie('cybershield_oauth', browser, max_age=600, httponly=True,
                            secure=settings.redirect_uri.startswith('https://'), samesite='lax', path='/callback')
        return response

    @app.get('/callback')
    def callback(request: Request, state: str = '', code: str = '', error: str = ''):
        app.state.gmail.complete(state, request.cookies.get('cybershield_oauth', ''), code, bool(error))
        response = RedirectResponse(settings.frontend_url, status_code=303)
        response.delete_cookie('cybershield_oauth', path='/callback')
        return response

    @app.delete('/auth/gmail', dependencies=[Depends(admin)])
    def disconnect():
        app.state.gmail.disconnect()
        return {'status': 'disconnected', 'message': 'Local credentials removed. You can also revoke access in your Google account.'}

    @app.post('/gmail/scan', dependencies=[Depends(admin)])
    def scan_gmail():
        if not app.state.gmail.status()['connected']:
            raise HTTPException(409, 'Connect Gmail before requesting a scan')
        app.state.scan_requested.set()
        return {'status': 'queued', 'message': 'Scan requested. Refresh the status panel to see completion or errors.'}

    @app.post('/scan-email', dependencies=[Depends(admin)])
    def scan_email(request: ScanRequest):
        result = app.state.detector.scan(request.text)
        entry_id = app.state.store.add_scan(request.text if settings.store_content else '', result)
        return {'id': entry_id, **result}

    @app.post('/inspect-email-file', dependencies=[Depends(admin)])
    def inspect_file(request: EmailFileRequest):
        try:
            raw = base64.b64decode(request.content_base64, validate=True)
            if len(raw) > 700000:
                raise ValueError('Email files must be at most 700 KB.')
            result = inspect_email(raw, app.state.detector)
        except (ValueError, binascii.Error, RecursionError):
            raise HTTPException(422, 'Invalid or unsupported email file. Use a .eml file up to 700 KB with at most 200 MIME parts.') from None
        body = result.pop('body')
        entry_id = app.state.store.add_scan(body if settings.store_content else '', result,
                                           'manual', result['subject'], result['sender'])
        return {'id': entry_id, **result}

    @app.post('/log-threat', dependencies=[Depends(agent)])
    def log_threat(alert: ThreatAlert):
        return {'status': 'success', 'id': app.state.store.add_threat(alert)}

    @app.post('/agent/heartbeat', dependencies=[Depends(agent)])
    def heartbeat(body: Heartbeat):
        app.state.store.heartbeat(body.agent_id, body.pending)
        return {'status': 'success'}

    def filters(search: str = Query('', max_length=200), severity: Literal['', 'info', 'medium', 'high'] = '',
                source: Literal['', 'manual', 'gmail', 'desktop'] = '',
                review_status: Literal['', 'new', 'reviewed', 'false_positive'] = '', since: date | None = None, until: date | None = None):
        if since and until and since > until:
            raise HTTPException(422, 'Start date must not be after end date')
        return dict(search=search, severity=severity, source=source, review_status=review_status, since=since, until=until)

    @app.get('/logs/{kind}', dependencies=[Depends(admin)])
    def logs(kind: LogKind, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), query=Depends(filters)):
        return app.state.store.logs(kind, limit, offset, **query)

    @app.get('/get-logs', dependencies=[Depends(admin)])
    def legacy_logs():
        return app.state.store.logs('email')['items']

    @app.get('/get-threat-logs', dependencies=[Depends(admin)])
    def legacy_threats():
        return app.state.store.logs('desktop')['items']

    @app.get('/logs/{kind}/export', dependencies=[Depends(admin)])
    def export(kind: LogKind, query=Depends(filters)):
        rows = app.state.store.logs(kind, 10001, **query)['items']
        if len(rows) > 10000:
            raise HTTPException(422, 'Narrow the filters to export at most 10,000 records')
        output = io.StringIO(newline='')
        if rows:
            writer = csv.DictWriter(output, fieldnames=list(rows[0]))
            writer.writeheader()
            for row in rows:
                safe = {}
                for key, value in row.items():
                    value = json.dumps(value) if isinstance(value, list) else str(value if value is not None else '')
                    safe[key] = "'" + value if value.lstrip().startswith(('=', '+', '-', '@')) or value.startswith(('\t', '\r', '\n')) else value
                writer.writerow(safe)
        return Response(output.getvalue(), media_type='text/csv', headers={'Content-Disposition': f'attachment; filename="{kind}-logs.csv"'})

    @app.patch('/logs/{kind}/{entry_id}', dependencies=[Depends(admin)])
    def review(kind: LogKind, entry_id: int, body: Review):
        if not app.state.store.review(kind, entry_id, body.status, body.notes):
            raise HTTPException(404, 'Record not found')
        return {'status': 'saved'}

    @app.delete('/logs/{kind}/{entry_id}', dependencies=[Depends(admin)])
    def delete(kind: LogKind, entry_id: int):
        if not app.state.store.delete(kind, entry_id):
            raise HTTPException(404, 'Record not found')
        return {'status': 'deleted'}

    @app.post('/maintenance/retention', dependencies=[Depends(admin)])
    def retention():
        return {'deleted': app.state.store.cleanup(settings.retention_days)}

    @app.get('/risk/questions', dependencies=[Depends(admin)])
    def questions():
        return {key: value[0] for key, value in RISK_QUESTIONS.items()}

    @app.post('/calculate-risk', dependencies=[Depends(admin)])
    def calculate_risk(body: RiskRequest):
        result = risk_score(body.answers)
        app.state.store.save_history('risk', result)
        return result

    @app.get('/history/{kind}', dependencies=[Depends(admin)])
    def history(kind: Literal['risk', 'quiz']):
        return app.state.store.history(kind)

    @app.get('/quiz', dependencies=[Depends(admin)])
    def quiz():
        return [{k: v for k, v in q.items() if k not in {'answer', 'explanation'}} for q in QUIZ]

    @app.post('/quiz', dependencies=[Depends(admin)])
    def grade(body: QuizRequest):
        result = {'score': sum(body.answers[q['id']] == q['answer'] for q in QUIZ), 'total': len(QUIZ),
                  'feedback': [{'question': q['question'], 'correct': body.answers[q['id']] == q['answer'],
                                'explanation': q['explanation']} for q in QUIZ]}
        app.state.store.save_history('quiz', result)
        return result

    return app


app = create_app()
