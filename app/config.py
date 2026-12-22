from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "Heimdall"
    APP_ENV: str = "development"

    ISSUER: str = "http://localhost:8000"
    DATABASE_URL: str = "sqlite:///./heimdall.db"
    ADMIN_API_KEY: str = ""
    SECURE_COOKIES: bool = False

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
