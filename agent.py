"""Desktop activity agent with local rules and a durable delivery queue."""
import fnmatch
import json
import logging
import os
import re
import socket
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import requests
from filelock import FileLock
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from config import env_path, validate_url
from file_inspector import inspect_file, worst_severity

LOG = logging.getLogger('cybershield.agent')
RISKY_EXTENSIONS = {'.exe', '.scr', '.com', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.msi', '.hta', '.lnk', '.py', '.sh', '.jar', '.dll', '.wsf'}


def classify_path(path, is_directory=False, action='created'):
    name = Path(path).name.lower()
    severity = 'info'
    reason = 'Ordinary filesystem activity; no suspicious filename indicator.'
    if not is_directory and Path(name).suffix in RISKY_EXTENSIONS:
        severity = 'medium'
        reason = 'Executable, script, installer, or shortcut appeared; verify its origin before opening.'
        if re.search(r'\.(pdf|docx?|xlsx?|jpg|png|txt)\.[^.]+$', name):
            severity = 'high'
            reason = 'A document or image extension is followed by an executable/script extension.'
    return {'threat_type': ('Folder ' if is_directory else 'File ') + action,
            'details': (f'{path}: {reason}')[:2000], 'severity': severity}


class DeliveryQueue:
    def __init__(self, path, maximum=10000):
        self.path, self.maximum = Path(path), maximum
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS queue(id INTEGER PRIMARY KEY, payload TEXT NOT NULL)')

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            with db:
                yield db
        finally:
            db.close()

    def add(self, payload):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT COUNT(*) FROM queue').fetchone()[0] >= self.maximum:
                raise RuntimeError('Agent queue is full. Restore backend connectivity before more events can be recorded.')
            db.execute('INSERT INTO queue(payload) VALUES (?)', (json.dumps(payload),))

    def count(self):
        with self.connect() as db:
            return db.execute('SELECT COUNT(*) FROM queue').fetchone()[0]

    def drain(self, session, backend, key, limit=50, stop_event=None):
        with self.connect() as db:
            batch = db.execute('SELECT id, payload FROM queue ORDER BY id LIMIT ?', (limit,)).fetchall()
        for entry_id, payload in batch:
            if stop_event and stop_event.is_set():
                break
            response = session.post(backend + '/log-threat', json=json.loads(payload), headers={'X-API-Key': key}, timeout=(5, 15))
            response.raise_for_status()
            with self.connect() as db:
                db.execute('DELETE FROM queue WHERE id=?', (entry_id,))
        return len(batch)


class ThreatDetectionEventHandler(FileSystemEventHandler):
    def __init__(self, queue, agent_id, exclusions=(), ignored_directory=None):
        super().__init__()
        self.queue, self.agent_id = queue, agent_id
        self.exclusions = exclusions
        self.ignored_directory = Path(ignored_directory).resolve() if ignored_directory else None
        self.recent_events = {}

    def record(self, path, is_directory, action):
        resolved = Path(path).resolve()
        if self.ignored_directory and (resolved == self.ignored_directory or self.ignored_directory in resolved.parents):
            return
        normalized = str(resolved).replace('\\', '/')
        if any(fnmatch.fnmatch(normalized, pattern) or any(fnmatch.fnmatch(part, pattern) for part in resolved.parts)
               for pattern in self.exclusions):
            return
        current = time.monotonic()
        self.recent_events = {k: v for k, v in self.recent_events.items() if current - v < 2}
        key = (normalized, action)
        if key in self.recent_events:
            return
        self.recent_events[key] = current
        payload = {**self.inspect(path, is_directory, action), 'event_id': str(uuid4()), 'agent_id': self.agent_id}
        try:
            self.queue.add(payload)
            LOG.info('Queued %s event', payload['severity'])
        except (RuntimeError, sqlite3.Error) as error:
            LOG.error('Could not queue activity: %s', error)

    def inspect(self, path, is_directory, action):
        """Filename rule plus content inspection, merged into one report."""
        base = classify_path(path, is_directory, action)
        if is_directory:
            return base
        meta = inspect_file(path)
        if not meta['readable']:
            return base
        findings, severities = [], [base['severity'], meta['severity']]
        if base['severity'] != 'info':
            findings.append('filename: ' + base['details'].split(': ', 1)[-1])
        findings.extend(meta['findings'])
        lines = [str(path),
                 f"Type: {meta['type']} | Ext: {Path(path).suffix or 'none'} | "
                 f"Size: {meta['size']} B | SHA-256: {meta['sha256'][:16]}"]
        if findings:
            lines.append('Findings:')
            lines.extend('- ' + item for item in findings)
        else:
            lines.append('Findings: none - no suspicious content or filename indicators.')
        return {'threat_type': base['threat_type'], 'severity': worst_severity(severities),
                'details': '\n'.join(lines)[:2000]}

    def on_created(self, event):
        self.record(event.src_path, event.is_directory, 'created')

    def on_moved(self, event):
        self.record(event.dest_path, event.is_directory, 'moved')

    def on_modified(self, event):
        if not event.is_directory and Path(event.src_path).suffix.lower() in RISKY_EXTENSIONS:
            self.record(event.src_path, False, 'modified')


def run():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    backend = validate_url(os.getenv('BACKEND_URL', 'http://127.0.0.1:8000').strip())
    key = os.getenv('CYBERSHIELD_AGENT_KEY', '')
    if len(key) < 32:
        raise SystemExit('Configure CYBERSHIELD_AGENT_KEY (at least 32 characters).')
    agent_id = os.getenv('AGENT_ID', socket.gethostname())
    if not re.fullmatch(r'[\w.-]{1,100}', agent_id):
        raise SystemExit('AGENT_ID must contain 1–100 letters, digits, dots, underscores, or hyphens.')
    default = Path.home() / 'Desktop'
    if not default.exists():
        default = Path.home() / 'OneDrive' / 'Desktop'
    paths = [Path(p.strip()).expanduser().resolve() for p in os.getenv('WATCH_PATHS', str(default)).split(';') if p.strip()]
    if not paths or any(not p.is_dir() for p in paths):
        raise SystemExit('WATCH_PATHS must list existing directories separated by semicolons.')
    queue_path = env_path('AGENT_QUEUE_PATH', 'data/agent-queue.db')
    queue = DeliveryQueue(queue_path)
    exclusions = [p.strip() for p in os.getenv('WATCH_EXCLUDES', '.git;.venv;__pycache__;*.tmp;*.db*;*.lock;credentials.json;token.json;.env').split(';') if p.strip()]
    handler = ThreatDetectionEventHandler(queue, agent_id, exclusions, queue_path.parent)
    stopped = threading.Event()
    observer = Observer()
    for path in paths:
        observer.schedule(handler, str(path), recursive=True)

    def deliver():
        delay, last_heartbeat = 1, 0
        with requests.Session() as session:
            while not stopped.is_set():
                try:
                    queue.drain(session, backend, key, stop_event=stopped)
                    if time.monotonic() - last_heartbeat >= 30:
                        response = session.post(backend + '/agent/heartbeat', json={'agent_id': agent_id, 'pending': queue.count()},
                                                headers={'X-API-Key': key}, timeout=(5, 15))
                        response.raise_for_status()
                        last_heartbeat = time.monotonic()
                    delay = 1
                except (requests.RequestException, sqlite3.Error):
                    LOG.warning('Delivery failed; events remain queued. Retrying in %s seconds.', delay)
                    delay = min(delay * 2, 60)
                stopped.wait(delay)

    with FileLock(str(queue_path) + '.lock', timeout=0):
        worker = threading.Thread(target=deliver, name='alert-delivery', daemon=True)
        observer.start()
        worker.start()
        LOG.info('Monitoring %s folder(s). Press Ctrl+C to stop.', len(paths))
        try:
            while not stopped.wait(1):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            stopped.set()
            observer.stop()
            observer.join()
            worker.join()


if __name__ == '__main__':
    run()
