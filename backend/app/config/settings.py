from functools import lru_cache
import json
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import field_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict


BACKEND_DIRECTORY = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    APP_NAME: str = "PromptShield AI"
    ENV: str = "development"

    HOST: str = "0.0.0.0"
    PORT: int = 8000

    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    MONGODB_URI: str
    DATABASE_NAME: str
    MONGODB_SERVER_SELECTION_TIMEOUT_MS: int = 5000
    MONGODB_CONNECT_TIMEOUT_MS: int = 5000
    MONGODB_SOCKET_TIMEOUT_MS: int = 5000
    MONGODB_OPERATION_TIMEOUT_MS: int = 5000

    REDIS_URL: str

    MAX_PROMPT_LENGTH: int = 10000
    CORS_ALLOWED_ORIGINS: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    OPENAI_API_KEY: str = ""
    GEMINI_API_KEY: str = ""

    LOG_LEVEL: str = "INFO"

    model_config = SettingsConfigDict(
        # Resolve this relative to this file, rather than the command's working
        # directory.  `uvicorn app.main` is commonly run from the repository root.
        env_file=BACKEND_DIRECTORY / ".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        # Avoid including a connection URI (and its credentials) in startup errors.
        hide_input_in_errors=True,
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # A stale shell-exported MONGODB_URI (often localhost) must not silently
        # replace the Atlas URI deliberately stored in backend/.env. Explicit
        # constructor values still take precedence for tests and deployments.
        return init_settings, dotenv_settings, env_settings, file_secret_settings

    @field_validator("MONGODB_URI")
    @classmethod
    def validate_mongodb_uri(cls, value: str) -> str:
        value = value.strip()
        if not value.startswith(("mongodb://", "mongodb+srv://")):
            raise ValueError("MONGODB_URI must use mongodb:// or mongodb+srv://")
        return value

    @field_validator("DATABASE_NAME")
    @classmethod
    def validate_database_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("DATABASE_NAME must not be empty")
        return value

    @field_validator("CORS_ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, value):
        if isinstance(value, str):
            value = value.strip()
            if value.startswith("["):
                try:
                    value = json.loads(value)
                except json.JSONDecodeError as error:
                    raise ValueError("CORS_ALLOWED_ORIGINS must be a valid list") from error
            else:
                value = value.split(",")

        if not isinstance(value, (list, tuple)):
            raise ValueError("CORS_ALLOWED_ORIGINS must be a list")

        return [str(origin).strip() for origin in value if str(origin).strip()]

    @field_validator("CORS_ALLOWED_ORIGINS")
    @classmethod
    def validate_cors_origins(cls, value: list[str]) -> list[str]:
        for origin in value:
            try:
                parsed = urlsplit(origin)
            except ValueError as error:
                raise ValueError("CORS origins must be valid HTTP or HTTPS origins") from error

            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path not in {"", "/"}
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError("CORS origins must be valid HTTP or HTTPS origins")

        return value


@lru_cache
def get_settings():
    return Settings()


settings = get_settings()
