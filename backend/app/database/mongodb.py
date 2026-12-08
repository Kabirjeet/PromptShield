import asyncio
from urllib.parse import urlsplit

import certifi
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo.errors import (
    ConnectionFailure,
    NetworkTimeout,
    OperationFailure,
    PyMongoError,
    ServerSelectionTimeoutError,
)

from app.config.settings import settings
from app.utils.logger import logger


class DatabaseUnavailableError(RuntimeError):
    """A database operation could not be completed because MongoDB is unavailable."""


def _client_options() -> dict:
    options = {
        "serverSelectionTimeoutMS": settings.MONGODB_SERVER_SELECTION_TIMEOUT_MS,
        "connectTimeoutMS": settings.MONGODB_CONNECT_TIMEOUT_MS,
        "socketTimeoutMS": settings.MONGODB_SOCKET_TIMEOUT_MS,
    }

    # PyMongo's default CA discovery is not reliable for this Python/macOS
    # runtime.  Atlas SRV connections must keep certificate verification on,
    # but use the installed Mozilla CA bundle explicitly.
    if urlsplit(settings.MONGODB_URI).scheme == "mongodb+srv":
        options.update(tls=True, tlsCAFile=certifi.where())

    return options


client = AsyncIOMotorClient(settings.MONGODB_URI, **_client_options())

db = client[settings.DATABASE_NAME]


def get_database():
    return db


def _failure_category(error: BaseException) -> str:
    if isinstance(error, ServerSelectionTimeoutError):
        return "server_selection_timeout"
    if isinstance(error, OperationFailure):
        return "authentication_or_authorization"
    if isinstance(error, (ConnectionFailure, NetworkTimeout)):
        return "network_or_tls"
    if isinstance(error, (asyncio.TimeoutError, TimeoutError)):
        return "operation_timeout"
    return "driver_error"


async def ping_database() -> str:
    """Ping MongoDB through the configured Motor client and return the selected DB."""
    try:
        # The driver's server-selection, connect and socket timeouts already
        # bound this operation.  An equal outer asyncio timeout can cancel the
        # Motor future first and hide the useful PyMongo failure category.
        await client.admin.command(
            {"ping": 1},
            maxTimeMS=settings.MONGODB_OPERATION_TIMEOUT_MS,
        )
    except (PyMongoError, asyncio.TimeoutError) as error:
        if settings.ENV == "development":
            logger.warning(
                "MongoDB readiness ping failed: exception={} category={}",
                type(error).__name__,
                _failure_category(error),
            )
        raise DatabaseUnavailableError("MongoDB ping failed") from error

    return db.name


def close_database_connection() -> None:
    """Close the shared Motor client during application shutdown."""
    client.close()
