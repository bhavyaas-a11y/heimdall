"""Environment-based application settings."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    environment: str = "development"
    issuer: str = "http://localhost:8080"
    database_url: str = "sqlite:///./aegis_gate.db"
    signing_key_file: str = "./private/aegis-private.pem"
    key_id: str = "aegis-local-2026-01"
    session_cookie: str = "aegis_session"
    access_token_ttl_seconds: int = 600
    auth_code_ttl_seconds: int = 60
    log_level: str = "INFO"

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        extra="ignore",
    )


settings = Settings()
