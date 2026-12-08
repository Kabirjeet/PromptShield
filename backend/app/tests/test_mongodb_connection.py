from types import SimpleNamespace

import pytest
from pymongo.errors import ConfigurationError

from app.database import mongodb


@pytest.mark.anyio
async def test_ping_database_uses_admin_ping_and_returns_selected_database(monkeypatch):
    class FakeAdmin:
        async def command(self, command, **kwargs):
            assert command == {"ping": 1}
            assert kwargs["maxTimeMS"] > 0
            return {"ok": 1}

    monkeypatch.setattr(mongodb, "client", SimpleNamespace(admin=FakeAdmin()))
    monkeypatch.setattr(mongodb, "db", SimpleNamespace(name="promptshield"))

    assert await mongodb.ping_database() == "promptshield"


def test_atlas_client_options_keep_tls_verification_enabled():
    options = mongodb._client_options()

    assert options["tls"] is True
    assert options["tlsCAFile"].endswith("cacert.pem")


@pytest.mark.anyio
async def test_ping_database_hides_driver_failure(monkeypatch):
    class FakeAdmin:
        async def command(self, command, **kwargs):
            raise ConfigurationError("connection details must not be exposed")

    monkeypatch.setattr(mongodb, "client", SimpleNamespace(admin=FakeAdmin()))

    with pytest.raises(mongodb.DatabaseUnavailableError) as error:
        await mongodb.ping_database()

    assert isinstance(error.value.__cause__, ConfigurationError)
    assert str(error.value) == "MongoDB ping failed"


def test_close_database_connection_closes_shared_client(monkeypatch):
    class FakeClient:
        closed = False

        def close(self):
            self.closed = True

    client = FakeClient()
    monkeypatch.setattr(mongodb, "client", client)

    mongodb.close_database_connection()

    assert client.closed is True
