from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from pymongo.errors import ServerSelectionTimeoutError

from app.auth.router import router as auth_router
from app.config.settings import Settings
from app.database.mongodb import DatabaseUnavailableError
from app.services.auth_service import AuthService


def write_settings_file(path: Path, mongodb_uri: str, database_name: str = "promptshield") -> None:
    path.write_text(
        "\n".join(
            [
                "SECRET_KEY=test-secret",
                f"MONGODB_URI={mongodb_uri}",
                f"DATABASE_NAME={database_name}",
                "REDIS_URL=redis://localhost:6379",
            ]
        ),
        encoding="utf-8",
    )


def test_settings_reads_mongodb_values_from_explicit_env_file(tmp_path):
    env_file = tmp_path / ".env"
    write_settings_file(env_file, "mongodb+srv://cluster.example.mongodb.net/")

    settings = Settings(_env_file=env_file)

    assert settings.MONGODB_URI == "mongodb+srv://cluster.example.mongodb.net/"
    assert settings.DATABASE_NAME == "promptshield"


def test_env_file_mongodb_uri_wins_over_stale_process_value(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    atlas_uri = "mongodb+srv://cluster.example.mongodb.net/"
    write_settings_file(env_file, atlas_uri)
    monkeypatch.setenv("MONGODB_URI", "mongodb://localhost:27017")

    settings = Settings(_env_file=env_file)

    assert settings.MONGODB_URI == atlas_uri


def test_settings_rejects_invalid_mongodb_uri_without_echoing_it(tmp_path):
    env_file = tmp_path / ".env"
    invalid_uri = "not-a-mongodb-uri-with-a-secret"
    write_settings_file(env_file, invalid_uri)

    with pytest.raises(ValidationError) as error:
        Settings(_env_file=env_file)

    assert "MONGODB_URI must use mongodb:// or mongodb+srv://" in str(error.value)
    assert invalid_uri not in str(error.value)


@pytest.mark.anyio
async def test_register_translates_mongodb_timeout_to_safe_service_error(monkeypatch):
    class UnavailableUsers:
        async def find_one(self, query):
            raise ServerSelectionTimeoutError("database host unavailable")

    monkeypatch.setattr(AuthService, "_users", staticmethod(lambda: UnavailableUsers()))

    with pytest.raises(DatabaseUnavailableError):
        await AuthService.register_user("Test User", "test@example.com", "password123")


@pytest.mark.anyio
async def test_login_translates_mongodb_timeout_to_safe_service_error(monkeypatch):
    class UnavailableUsers:
        async def find_one(self, query):
            raise ServerSelectionTimeoutError("database host unavailable")

    monkeypatch.setattr(AuthService, "_users", staticmethod(lambda: UnavailableUsers()))

    with pytest.raises(DatabaseUnavailableError):
        await AuthService.authenticate_user("test@example.com", "password123")


def test_auth_routes_return_503_when_database_is_unavailable(monkeypatch):
    from fastapi import FastAPI

    app = FastAPI()
    app.include_router(auth_router)
    client = TestClient(app)

    async def unavailable_register(*args, **kwargs):
        raise DatabaseUnavailableError("MongoDB is unavailable")

    async def unavailable_login(*args, **kwargs):
        raise DatabaseUnavailableError("MongoDB is unavailable")

    monkeypatch.setattr(AuthService, "register_user", unavailable_register)
    monkeypatch.setattr(AuthService, "authenticate_user", unavailable_login)

    register_response = client.post(
        "/auth/register",
        json={"name": "Test User", "email": "test@example.com", "password": "password123"},
    )
    login_response = client.post(
        "/auth/login",
        json={"email": "test@example.com", "password": "password123"},
    )

    assert register_response.status_code == 503
    assert register_response.json() == {"detail": "Authentication service is temporarily unavailable"}
    assert login_response.status_code == 503
    assert login_response.json() == {"detail": "Authentication service is temporarily unavailable"}
