from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    app_name: str = "DigiPay API Security Agent"
    app_version: str = "1.0.0"
    database_url: str = f"sqlite:///{(BASE_DIR / 'digipay_security.db').as_posix()}"
    secret_key: str = "digipay-dev-secret-key-change-in-production-32b"
    ai_api_key: str | None = None
    ai_base_url: str = "https://api.openai.com/v1"
    ai_model: str = "gpt-4o-mini"
    ai_allow_external: bool = False
    zap_base_url: str | None = "http://127.0.0.1:8081"
    zap_api_key: str | None = None
    default_scan_timeout: float = 10.0
    recording_capture_base_url: str = "http://127.0.0.1:8082"
    cors_origins: list[str] = [
        "http://localhost:8082",
        "http://127.0.0.1:8082",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    model_config = SettingsConfigDict(env_prefix="DIGIPAY_", env_file=".env", extra="ignore")


settings = Settings()
