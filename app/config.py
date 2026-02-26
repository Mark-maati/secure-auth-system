import logging

from pydantic import model_validator
from pydantic_settings import BaseSettings
from functools import lru_cache

logger = logging.getLogger(__name__)

_INSECURE_DEFAULT_KEY = "your-super-secret-key-change-in-production"


class Settings(BaseSettings):
    # Database
    database_url: str = "postgresql+asyncpg://postgres:password@localhost:5432/auth_db"

    # JWT Settings
    secret_key: str = _INSECURE_DEFAULT_KEY
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    max_session_lifetime_days: int = 30

    # Encryption key for secrets at rest (Fernet key, 32-byte base64)
    encryption_key: str = ""

    # Redis
    redis_url: str = "redis://localhost:6379"

    # Email
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    from_email: str = "noreply@example.com"

    # App
    app_name: str = "Auth System"
    frontend_url: str = "http://localhost:3000"
    debug: bool = False

    # OAuth - Google
    google_client_id: str = ""
    google_client_secret: str = ""

    # OAuth - GitHub
    github_client_id: str = ""
    github_client_secret: str = ""

    # Audit log retention
    audit_log_retention_days: int = 90

    @model_validator(mode="after")
    def _validate_security(self):
        if self.secret_key == _INSECURE_DEFAULT_KEY:
            raise ValueError(
                "FATAL: SECRET_KEY is still set to the insecure default. "
                "Set a strong, random SECRET_KEY in your .env file. "
                "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(64))\""
            )
        if not self.encryption_key:
            raise ValueError(
                "FATAL: ENCRYPTION_KEY is not set. Required for encrypting secrets at rest. "
                "Generate one with: python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\""
            )
        return self

    class Config:
        env_file = ".env"


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
