import pytest

from config import validate_url


@pytest.mark.parametrize('url', ['http://example.com', 'https://user:pass@example.com', 'file:///tmp/test', 'https://example.com?secret=x', 'http://127.0.0.1:bad', 'https://example.com/has space'])
def test_unsafe_service_urls_rejected(url):
    with pytest.raises(ValueError):
        validate_url(url)


def test_callback_must_share_backend_origin(settings):
    settings.redirect_uri = 'http://localhost:8000/callback'
    with pytest.raises(ValueError, match='share an origin'):
        settings.validate()


def test_same_owner_and_agent_key_rejected(settings):
    settings.agent_key = settings.api_key
    with pytest.raises(ValueError, match='distinct'):
        settings.validate()
