"""一覧の共通処理: limit 1〜100、不透明なカーソル（created_at, id）。"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Query

from .db.types import UTC_FORMAT as _FMT
from .errors import ApiError

Limit = Annotated[int, Query(ge=1, le=100)]
Cursor = Annotated[str | None, Query(max_length=200)]


def encode_cursor(created_at: datetime, id_: uuid.UUID) -> str:
    raw = json.dumps([created_at.strftime(_FMT), id_.hex]).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        ts, hid = json.loads(raw)
        if not isinstance(ts, str) or not isinstance(hid, str):
            raise TypeError("cursor fields must be strings")
        return datetime.strptime(ts, _FMT).replace(tzinfo=UTC), uuid.UUID(hex=hid)
    except (ValueError, TypeError) as e:
        raise ApiError(422, "invalid_cursor", "invalid cursor") from e
