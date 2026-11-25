"""SQLite persistence with bounded queries and additive legacy migrations."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone


def now():
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript('''
                CREATE TABLE IF NOT EXISTS scan_logs (
                    id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL,
                    scanned_text TEXT NOT NULL, prediction TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS threat_logs (
                    id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL,
                    threat_type TEXT NOT NULL, details TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS processed_messages (
                    account TEXT NOT NULL, message_id TEXT NOT NULL, timestamp TEXT NOT NULL,
                    PRIMARY KEY(account, message_id));
                CREATE TABLE IF NOT EXISTS history (
                    id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, kind TEXT NOT NULL, result TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, pending INTEGER NOT NULL);
            ''')
            additions = {
                'scan_logs': {'source': "TEXT NOT NULL DEFAULT 'manual'", 'severity': "TEXT NOT NULL DEFAULT 'info'",
                              'subject': "TEXT NOT NULL DEFAULT ''", 'sender': "TEXT NOT NULL DEFAULT ''",
                              'reasons': "TEXT NOT NULL DEFAULT '[]'", 'links': "TEXT NOT NULL DEFAULT '[]'",
                              'model_score': 'REAL', 'review_status': "TEXT NOT NULL DEFAULT 'new'",
                              'notes': "TEXT NOT NULL DEFAULT ''"},
                'threat_logs': {'source': "TEXT NOT NULL DEFAULT 'desktop'", 'severity': "TEXT NOT NULL DEFAULT 'info'",
                                'event_id': 'TEXT', 'agent_id': "TEXT NOT NULL DEFAULT 'legacy'",
                                'review_status': "TEXT NOT NULL DEFAULT 'new'", 'notes': "TEXT NOT NULL DEFAULT ''"}}
            for table, columns in additions.items():
                existing = {r['name'] for r in db.execute(f'PRAGMA table_info({table})')}
                for name, definition in columns.items():
                    if name not in existing:
                        db.execute(f'ALTER TABLE {table} ADD COLUMN {name} {definition}')
                if table == 'scan_logs' and 'severity' not in existing:
                    db.execute("UPDATE scan_logs SET severity='medium' WHERE prediction LIKE 'spam%'")
                    db.execute("UPDATE scan_logs SET source='gmail' WHERE prediction LIKE '%auto-detected%'")
                db.execute(f'CREATE INDEX IF NOT EXISTS idx_{table}_time ON {table}(timestamp)')
            db.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_event ON threat_logs(agent_id, event_id)')

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def add_scan(self, text, result, source='manual', subject='', sender='', account=None, message_id=None):
        with self.connect() as db:
            if message_id:
                inserted = db.execute('INSERT OR IGNORE INTO processed_messages VALUES (?, ?, ?)',
                                      (account, message_id, now())).rowcount
                if not inserted:
                    return None
            cursor = db.execute('''INSERT INTO scan_logs
                (timestamp, scanned_text, prediction, source, severity, subject, sender, reasons, links, model_score)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                (now(), text[:10000], result['prediction'], source, result['severity'], subject[:500], sender[:500],
                 json.dumps(result['reasons']), json.dumps(result['links']), result['model_score']))
            return cursor.lastrowid

    def processed(self, account, message_id):
        with self.connect() as db:
            return db.execute('SELECT 1 FROM processed_messages WHERE account=? AND message_id=?',
                              (account, message_id)).fetchone() is not None

    def add_threat(self, alert):
        with self.connect() as db:
            db.execute('''INSERT OR IGNORE INTO threat_logs
                (timestamp, threat_type, details, severity, event_id, agent_id) VALUES (?, ?, ?, ?, ?, ?)''',
                (now(), alert.threat_type, alert.details, alert.severity, str(alert.event_id), alert.agent_id))
            return db.execute('SELECT id FROM threat_logs WHERE agent_id=? AND event_id=?',
                              (alert.agent_id, str(alert.event_id))).fetchone()['id']

    @staticmethod
    def table(kind):
        if kind not in {'email', 'desktop'}:
            raise ValueError('Unknown log kind')
        return 'scan_logs' if kind == 'email' else 'threat_logs'

    def logs(self, kind, limit=50, offset=0, search='', severity='', source='', review_status='', since=None, until=None):
        table = self.table(kind)
        clauses, values = [], []
        if search:
            columns = ('scanned_text', 'subject', 'sender', 'notes') if kind == 'email' else ('details', 'threat_type', 'notes')
            clauses.append('(' + ' OR '.join(f'{c} LIKE ?' for c in columns) + ')')
            values.extend(['%' + search + '%'] * len(columns))
        for column, value in [('severity', severity), ('source', source), ('review_status', review_status)]:
            if value:
                clauses.append(f'{column}=?')
                values.append(value)
        if since:
            clauses.append('timestamp>=?')
            values.append(since.isoformat())
        if until and until != date.max:
            clauses.append('timestamp<?')
            values.append((until + timedelta(days=1)).isoformat())
        where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
        with self.connect() as db:
            total = db.execute(f'SELECT COUNT(*) FROM {table}{where}', values).fetchone()[0]
            rows = [dict(r) for r in db.execute(f'SELECT * FROM {table}{where} ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?',
                                              [*values, limit, offset])]
        for row in rows:
            for field in ('reasons', 'links'):
                if field in row:
                    row[field] = json.loads(row[field])
        return {'items': rows, 'total': total, 'limit': limit, 'offset': offset}

    def review(self, kind, entry_id, status, notes):
        with self.connect() as db:
            return db.execute(f'UPDATE {self.table(kind)} SET review_status=?, notes=? WHERE id=?',
                              (status, notes, entry_id)).rowcount

    def delete(self, kind, entry_id):
        with self.connect() as db:
            return db.execute(f'DELETE FROM {self.table(kind)} WHERE id=?', (entry_id,)).rowcount

    def save_history(self, kind, result):
        with self.connect() as db:
            db.execute('INSERT INTO history(timestamp, kind, result) VALUES (?, ?, ?)', (now(), kind, json.dumps(result)))

    def history(self, kind):
        with self.connect() as db:
            return [{'id': r['id'], 'timestamp': r['timestamp'], **json.loads(r['result'])}
                    for r in db.execute('SELECT * FROM history WHERE kind=? ORDER BY id DESC LIMIT 100', (kind,))]

    def heartbeat(self, agent_id, pending):
        with self.connect() as db:
            db.execute('INSERT INTO agents VALUES (?, ?, ?) ON CONFLICT(agent_id) DO UPDATE SET timestamp=excluded.timestamp, pending=excluded.pending',
                       (agent_id, now(), pending))

    def summary(self):
        with self.connect() as db:
            return {'email_scans': db.execute('SELECT COUNT(*) FROM scan_logs').fetchone()[0],
                    'flagged_emails': db.execute("SELECT COUNT(*) FROM scan_logs WHERE severity != 'info'").fetchone()[0],
                    'desktop_events': db.execute('SELECT COUNT(*) FROM threat_logs').fetchone()[0],
                    'unreviewed_high': sum(db.execute(f"SELECT COUNT(*) FROM {t} WHERE severity='high' AND review_status='new'").fetchone()[0]
                                           for t in ('scan_logs', 'threat_logs')),
                    'agents': [dict(r) for r in db.execute('SELECT * FROM agents ORDER BY timestamp DESC')]}

    def cleanup(self, days):
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        with self.connect() as db:
            removed = 0
            for table in ('scan_logs', 'threat_logs', 'history', 'processed_messages', 'agents'):
                removed += db.execute(f'DELETE FROM {table} WHERE timestamp<?', (cutoff,)).rowcount
            return removed

