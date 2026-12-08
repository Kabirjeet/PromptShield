from typing import Any

from pydantic import BaseModel, Field


class ValidationErrorItem(BaseModel):
    loc: list[str | int]
    msg: str
    type: str


class APIError(BaseModel):
    """Stable error envelope used by application-level HTTP errors."""

    detail: str
    errors: list[ValidationErrorItem] | None = Field(default=None)


STANDARD_ERROR_RESPONSES: dict[int, dict[str, Any]] = {
    400: {"model": APIError, "description": "Invalid request"},
    401: {"model": APIError, "description": "Authentication failure"},
    403: {"model": APIError, "description": "Forbidden"},
    409: {"model": APIError, "description": "Conflict"},
    422: {"model": APIError, "description": "Validation failure"},
    429: {"model": APIError, "description": "Rate limit exceeded"},
    503: {"model": APIError, "description": "Required service unavailable"},
}
