"""Shared configuration. Relative paths are anchored to the project, not the shell."""
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')


def env_path(name, default):
    path = Path(os.getenv(name, default)).expanduser()
    return path if path.is_absolute() else ROOT / path


def validate_url(value):
    if any(character.isspace() for character in value):
        raise ValueError('Service URLs must not contain whitespace')
    parsed = urlsplit(value)
    _ = parsed.port  # Validate malformed or out-of-range ports at startup.
    if parsed.scheme not in {'http', 'https'} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Service URLs must be absolute HTTP(S) URLs without credentials')
    if parsed.scheme != 'https' and parsed.hostname not in {'localhost', '127.0.0.1', '::1'}:
        raise ValueError('Non-local service URLs must use HTTPS')
    if parsed.query or parsed.fragment:
        raise ValueError('Service URLs must not contain query strings or fragments')
    return value.rstrip('/')


def env_bool(name, default):
    value = os.getenv(name, default).strip().lower()
    if value not in {'true', 'false'}:
        raise ValueError(f'{name} must be true or false')
    return value == 'true'


def dashboard_backend_url():
    """Allow only the explicit Compose service address as an internal HTTP target."""
    internal = os.getenv('BACKEND_INTERNAL_URL', '').strip()
    if internal:
        if internal != 'http://backend:8000':
            raise ValueError('BACKEND_INTERNAL_URL must be http://backend:8000')
        return internal
    return validate_url(os.getenv('BACKEND_URL', 'http://127.0.0.1:8000').strip())


@dataclass
class Settings:
    api_key: str = field(default_factory=lambda: os.getenv('CYBERSHIELD_API_KEY', ''))
    agent_key: str = field(default_factory=lambda: os.getenv('CYBERSHIELD_AGENT_KEY', ''))
    backend_url: str = field(default_factory=lambda: os.getenv('BACKEND_URL', 'http://127.0.0.1:8000').strip())
    frontend_url: str = field(default_factory=lambda: os.getenv('FRONTEND_URL', 'http://127.0.0.1:8501').strip())
    redirect_uri: str = field(default_factory=lambda: os.getenv('GOOGLE_REDIRECT_URI', 'http://127.0.0.1:8000/callback').strip())
    db_path: Path = field(default_factory=lambda: env_path('DB_PATH', 'data/cybershield.db'))
    token_path: Path = field(default_factory=lambda: env_path('TOKEN_PATH', 'data/token.json'))
    credentials_path: Path = field(default_factory=lambda: env_path('GOOGLE_CREDENTIALS_PATH', 'credentials.json'))
    model_path: Path = field(default_factory=lambda: env_path('MODEL_PATH', 'data/email_model.pkl'))
    model_enabled: bool = field(default_factory=lambda: env_bool('MODEL_ENABLED', 'false'))
    scan_interval: int = field(default_factory=lambda: int(os.getenv('SCAN_INTERVAL_SECONDS', '60')))
    retention_days: int = field(default_factory=lambda: int(os.getenv('RETENTION_DAYS', '30')))
    store_content: bool = field(default_factory=lambda: env_bool('STORE_EMAIL_CONTENT', 'false'))
    scheduler_enabled: bool = field(default_factory=lambda: env_bool('SCHEDULER_ENABLED', 'true'))

    def validate(self):
        if min(len(self.api_key), len(self.agent_key)) < 32 or self.api_key == self.agent_key:
            raise ValueError('Set distinct API and agent keys of at least 32 characters. Run python setup_local.py.')
        self.backend_url = validate_url(self.backend_url)
        self.frontend_url = validate_url(self.frontend_url)
        self.redirect_uri = validate_url(self.redirect_uri)
        if urlsplit(self.redirect_uri).path != '/callback':
            raise ValueError('GOOGLE_REDIRECT_URI must end with /callback')
        backend, callback = urlsplit(self.backend_url), urlsplit(self.redirect_uri)
        if (backend.scheme, backend.netloc) != (callback.scheme, callback.netloc) or backend.path:
            raise ValueError('BACKEND_URL and GOOGLE_REDIRECT_URI must share an origin; serve the API at the host root')
        if not 10 <= self.scan_interval <= 86400 or not 1 <= self.retention_days <= 3650:
            raise ValueError('Scan interval must be 10–86400 seconds; retention 1–3650 days')

