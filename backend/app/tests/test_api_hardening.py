from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from jose import jwt
from pymongo.errors import ServerSelectionTimeoutError

from app.auth.jwt_handler import create_access_token
from app.auth.password import hash_password
from app.config.settings import settings
from app.database import mongodb
from app.database.mongodb import DatabaseUnavailableError
from app.main import app
from app.schemas.firewall_schema import AnalyzePromptRequest
from app.services import log_service
from app.services.auth_service import AuthService


client = TestClient(app)


def token_for(payload: dict | None = None) -> str:
    return create_access_token(
        payload
        or {"sub": "user_123", "email": "test@example.com", "role": "guest"}
    )


def auth_headers(token: str | None = None) -> dict[str, str]:
    return {"Authorization": f"Bearer {token or token_for()}"}


@pytest.mark.parametrize(
    "token",
    [
        "not-a-jwt",
        jwt.encode(
            {
                "sub": "user_123",
                "email": "test@example.com",
                "role": "guest",
                "exp": datetime.now(timezone.utc) - timedelta(minutes=1),
            },
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM,
        ),
        jwt.encode(
            {
                "sub": "user_123",
                "email": "test@example.com",
                "role": "guest",
            },
            "wrong-test-secret",
            algorithm=settings.ALGORITHM,
        ),
        token_for({"email": "test@example.com", "role": "guest"}),
        token_for({"sub": 123, "email": "test@example.com", "role": "guest"}),
    ],
    ids=["malformed", "expired", "bad_signature", "missing_subject", "non_string_subject"],
)
def test_invalid_or_incomplete_tokens_return_401(token):
    response = client.get(
        "/api/v1/firewall/protected",
        headers=auth_headers(token),
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid or expired authentication token"}
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_missing_bearer_credentials_return_401():
    response = client.get("/api/v1/firewall/protected")

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid or expired authentication token"}
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_valid_token_behavior_is_preserved():
    response = client.get(
        "/api/v1/firewall/protected",
        headers=auth_headers(),
    )

    assert response.status_code == 200
    assert response.json()["user"]["sub"] == "user_123"


def test_login_success_returns_bearer_token_without_live_database(monkeypatch):
    class FakeUsers:
        async def find_one(self, query):
            return {
                "_id": "user-id",
                "email": query["email"],
                "role": "guest",
                "password": hash_password("password123"),
            }

    monkeypatch.setattr(AuthService, "_users", staticmethod(lambda: FakeUsers()))

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "test@example.com", "password": "password123"},
    )

    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"
    assert response.json()["access_token"]


def test_login_invalid_credentials_return_401(monkeypatch):
    class MissingUser:
        async def find_one(self, query):
            return None

    monkeypatch.setattr(AuthService, "_users", staticmethod(lambda: MissingUser()))

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "missing@example.com", "password": "password123"},
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid email or password"}
    assert response.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.anyio
async def test_registration_always_assigns_guest_role(monkeypatch):
    class FakeUsers:
        inserted = None

        async def find_one(self, query):
            return None

        async def insert_one(self, document):
            self.inserted = document

            class Result:
                inserted_id = "user-id"

            return Result()

    users = FakeUsers()
    monkeypatch.setattr(AuthService, "_users", staticmethod(lambda: users))

    result = await AuthService.register_user(
        "Test User",
        "test@example.com",
        "password123",
    )

    assert users.inserted["role"] == "guest"
    assert result["role"] == "guest"


def test_ready_returns_200_when_mongodb_is_available(monkeypatch):
    async def healthy_ping():
        return "configured-database"

    monkeypatch.setattr(mongodb, "ping_database", healthy_ping)

    response = client.get("/ready")

    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_ready_returns_sanitized_503_when_mongodb_is_unavailable(monkeypatch):
    async def unavailable_ping():
        raise DatabaseUnavailableError("driver details must not be exposed")

    monkeypatch.setattr(mongodb, "ping_database", unavailable_ping)

    response = client.get("/ready")

    assert response.status_code == 503
    assert response.json() == {"detail": "Required services are unavailable"}


def test_cors_preflight_allows_configured_development_origin():
    response = client.options(
        "/api/v1/firewall/analyze",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Authorization, Content-Type",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "Authorization" in response.headers["access-control-allow-headers"]


def test_cors_does_not_allow_unconfigured_origin():
    response = client.options(
        "/api/v1/firewall/analyze",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "POST",
        },
    )

    assert "access-control-allow-origin" not in response.headers


@pytest.mark.parametrize(
    "payload",
    [
        {"prompt": ""},
        {"prompt": "   \t\n"},
        {},
        {"prompt": "a" * (settings.MAX_PROMPT_LENGTH + 1)},
    ],
)
def test_invalid_prompt_bodies_return_standardized_422(payload):
    response = client.post(
        "/api/v1/firewall/analyze",
        json=payload,
        headers=auth_headers(),
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "Request validation failed"
    assert response.json()["errors"]


def test_prompt_length_boundary_and_original_text_are_preserved():
    original = "  safe prompt  "
    request = AnalyzePromptRequest(prompt=original)
    boundary = AnalyzePromptRequest(prompt="a" * settings.MAX_PROMPT_LENGTH)

    assert request.prompt == original
    assert len(boundary.prompt) == settings.MAX_PROMPT_LENGTH


def test_audit_failure_is_observable_without_claiming_persistence(monkeypatch):
    async def failed_audit(*args, **kwargs):
        return False

    monkeypatch.setattr("app.api.firewall.record_audit_event", failed_audit)

    response = client.post(
        "/api/v1/firewall/analyze",
        json={"prompt": "What is the capital of France?"},
        headers=auth_headers(),
    )

    assert response.status_code == 200
    assert response.headers["X-Audit-Log-Status"] == "unavailable"


@pytest.mark.anyio
async def test_audit_pagination_is_stable_and_user_isolated(monkeypatch):
    class FakeCursor:
        def __init__(self):
            self.sort_spec = None
            self.offset = None
            self.limit_value = None

        def sort(self, sort_spec):
            self.sort_spec = sort_spec
            return self

        def skip(self, offset):
            self.offset = offset
            return self

        def limit(self, limit):
            self.limit_value = limit
            return self

        async def to_list(self, length):
            assert length == self.limit_value
            return [{
                "_id": "audit-1",
                "timestamp": datetime.now(timezone.utc),
                "detected": False,
                "risk_score": 0,
                "severity": "SAFE",
                "categories": [],
                "action": "ALLOW",
                "policy_reason": "Safe request",
            }]

    class FakeCollection:
        def __init__(self):
            self.cursor = FakeCursor()
            self.query = None
            self.projection = None

        def find(self, query, projection):
            self.query = query
            self.projection = projection
            return self.cursor

    class FakeDatabase:
        def __init__(self):
            self.collection = FakeCollection()

        def __getitem__(self, name):
            assert name == "audit_logs"
            return self.collection

    database = FakeDatabase()
    monkeypatch.setattr(log_service, "get_database", lambda: database)

    events = await log_service.get_recent_audit_events(
        "user-123",
        limit=20,
        offset=40,
    )

    assert database.collection.query == {"user_id": "user-123"}
    assert database.collection.projection == {"user_id": 0}
    assert database.collection.cursor.sort_spec == [
        ("timestamp", -1),
        ("_id", -1),
    ]
    assert database.collection.cursor.offset == 40
    assert database.collection.cursor.limit_value == 20
    assert events[0]["id"] == "audit-1"


def test_audit_log_database_failure_returns_sanitized_503(monkeypatch):
    async def unavailable_logs(*args, **kwargs):
        raise DatabaseUnavailableError("database details must not be exposed")

    monkeypatch.setattr("app.api.logs.get_recent_audit_events", unavailable_logs)

    response = client.get("/api/v1/logs?limit=20&offset=40", headers=auth_headers())

    assert response.status_code == 503
    assert response.json() == {"detail": "Audit logs are temporarily unavailable"}


@pytest.mark.anyio
async def test_audit_cursor_failure_is_translated(monkeypatch):
    class FakeCursor:
        def sort(self, sort_spec):
            return self

        def skip(self, offset):
            return self

        def limit(self, limit):
            return self

        async def to_list(self, length):
            raise ServerSelectionTimeoutError("database details must not be exposed")

    class FakeCollection:
        def find(self, query, projection):
            return FakeCursor()

    class FakeDatabase:
        def __getitem__(self, name):
            return FakeCollection()

    monkeypatch.setattr(log_service, "get_database", lambda: FakeDatabase())

    with pytest.raises(DatabaseUnavailableError):
        await log_service.get_recent_audit_events("user-123")
