from pathlib import Path
import yaml
import pytest
from config import dashboard_backend_url


def test_compose_keeps_secrets_and_data_out_of_dashboard():
    config = yaml.safe_load(Path('compose.yaml').read_text())
    services = config['services']
    assert 'CYBERSHIELD_API_KEY' not in services['dashboard']['environment']
    assert services['backend']['volumes'] == ['backend-data:/app/data']
    assert services['dashboard']['depends_on']['backend']['condition'] == 'service_healthy'
    assert all(s['ports'][0].startswith('127.0.0.1:') for s in services.values())


def test_internal_backend_override(monkeypatch):
    monkeypatch.setenv('BACKEND_INTERNAL_URL', 'http://backend:8000')
    assert dashboard_backend_url() == 'http://backend:8000'
    monkeypatch.setenv('BACKEND_INTERNAL_URL', 'http://arbitrary-host')
    with pytest.raises(ValueError):
        dashboard_backend_url()
