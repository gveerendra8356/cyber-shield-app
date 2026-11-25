"""Local subprocess smoke test: real HTTP and real filesystem notifications."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import requests


def wait_until(check, processes, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        assert all(process.poll() is None for process in processes), 'A test service exited unexpectedly'
        try:
            result = check()
            if result:
                return result
        except requests.RequestException:
            pass
        time.sleep(0.2)
    raise AssertionError('Timed out waiting for the local service workflow')


def test_real_agent_delivers_file_event(tmp_path):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    backend = f'http://127.0.0.1:{port}'
    watch = tmp_path / 'watch'
    watch.mkdir()
    env = {**os.environ, 'CYBERSHIELD_API_KEY': 'owner-test-' * 6, 'CYBERSHIELD_AGENT_KEY': 'agent-test-' * 6,
           'BACKEND_URL': backend, 'GOOGLE_REDIRECT_URI': backend + '/callback',
           'FRONTEND_URL': 'http://127.0.0.1:8501', 'DB_PATH': str(tmp_path / 'server' / 'logs.db'),
           'GOOGLE_CREDENTIALS_PATH': str(tmp_path / 'missing-google.json'),
           'TOKEN_PATH': str(tmp_path / 'missing-token.json'), 'MODEL_ENABLED': 'false',
           'SCHEDULER_ENABLED': 'false', 'AGENT_ID': 'integration-test',
           'AGENT_QUEUE_PATH': str(tmp_path / 'queue' / 'events.db'), 'WATCH_PATHS': str(watch)}
    root = Path(__file__).resolve().parents[1]
    processes = []
    headers = {'X-API-Key': env['CYBERSHIELD_API_KEY']}
    flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
    with open(tmp_path / 'processes.log', 'w') as log:
        try:
            processes.append(subprocess.Popen([sys.executable, '-m', 'uvicorn', 'main:app', '--host', '127.0.0.1',
                                                '--port', str(port), '--no-access-log'], cwd=root, env=env,
                                               stdout=log, stderr=log, creationflags=flags))
            wait_until(lambda: requests.get(backend + '/health', timeout=2).ok, processes)
            assert requests.get(backend + '/get-logs', timeout=2).status_code == 401
            processes.append(subprocess.Popen([sys.executable, 'agent.py'], cwd=root, env=env,
                                               stdout=log, stderr=log, creationflags=flags))
            wait_until(lambda: requests.get(backend + '/status', headers=headers, timeout=2).json()['agents'], processes)
            (watch / 'invoice.pdf.exe').write_text('Harmless test fixture; not executable content.')
            result = wait_until(lambda: requests.get(backend + '/logs/desktop', headers=headers,
                                                      params={'severity': 'high'}, timeout=2).json()['items'], processes)
            assert result[0]['agent_id'] == 'integration-test'
            assert 'invoice.pdf.exe' in result[0]['details']
        finally:
            for process in reversed(processes):
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
