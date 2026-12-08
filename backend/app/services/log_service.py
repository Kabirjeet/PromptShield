from typing import Any

from pymongo.errors import PyMongoError

from app.database.mongodb import DatabaseUnavailableError, get_database
from app.models.log import build_audit_event
from app.utils.logger import logger


async def record_audit_event(
    analysis: dict[str, Any],
    user_id: str,
) -> bool:
    """
    Save an audit event to MongoDB.

    Returns False and logs an error if persistence fails.
    Raw prompts and normalized text are never stored.
    """
    try:
        event = build_audit_event(analysis, user_id)
        db = get_database()
        await db["audit_logs"].insert_one(event)
        return True
    except PyMongoError:
        # Keep connection details out of logs while allowing analysis to finish.
        logger.warning("MongoDB is unavailable; audit event was not persisted")
        return False
    except Exception:
        logger.exception("Failed to persist PromptShield audit event")
        return False


async def get_recent_audit_events(
    user_id: str,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Retrieve one stable, user-isolated page of audit events.

    Audit persistence is best effort: callers receive an explicit boolean from
    ``record_audit_event`` and the analyze endpoint exposes the outcome through
    the ``X-Audit-Log-Status`` response header.
    """
    db = get_database()

    cursor = (
        db["audit_logs"]
        .find({"user_id": user_id}, {"user_id": 0})
        .sort([("timestamp", -1), ("_id", -1)])
        .skip(offset)
        .limit(limit)
    )

    try:
        events = await cursor.to_list(length=limit)
    except PyMongoError as error:
        logger.warning("MongoDB is unavailable while retrieving audit logs")
        raise DatabaseUnavailableError("MongoDB is unavailable") from error

    for event in events:
        event["id"] = str(event.pop("_id"))

    return events
