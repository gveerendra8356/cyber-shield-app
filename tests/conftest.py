import pytest
from fastapi.testclient import TestClient

from config import Settings
from main import create_app


@pytest.fixture
def settings(tmp_path):
    return Settings(api_key='a' * 48, agent_key='b' * 48,
                    db_path=tmp_path / 'test.db', token_path=tmp_path / 'token.json',
                    credentials_path=tmp_path / 'credentials.json', model_path=tmp_path / 'missing.pkl',
                    model_enabled=False, scheduler_enabled=False, store_content=False,
                    backend_url='http://127.0.0.1:8000', frontend_url='http://127.0.0.1:8501',
                    redirect_uri='http://127.0.0.1:8000/callback')


@pytest.fixture
def client(settings):
    with TestClient(create_app(settings)) as client:
        yield client


@pytest.fixture
def owner(settings):
    return {'X-API-Key': settings.api_key}


@pytest.fixture
def agent_headers(settings):
    return {'X-API-Key': settings.agent_key}
