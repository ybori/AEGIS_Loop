"""DB 列型。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import String
from sqlalchemy.engine import Dialect
from sqlalchemy.types import TypeDecorator

UTC_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


class UTCDateTime(TypeDecorator[datetime]):
    """UTC の日時のみ受け付け、固定長の ISO 8601 文字列で保存する。

    naive・UTC 以外のオフセットは保存時に拒否する（02-design §5: 日時 UTC）。
    固定長 `YYYY-MM-DDTHH:MM:SS.ffffffZ` のため文字列比較で時刻順になる。
    """

    impl = String(27)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> str | None:
        if value is None:
            return None
        if not isinstance(value, datetime) or value.utcoffset() != timedelta(0):
            raise ValueError("datetime must be timezone-aware UTC")
        return value.astimezone(UTC).strftime(UTC_FORMAT)

    def process_result_value(self, value: str | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return datetime.strptime(value, UTC_FORMAT).replace(tzinfo=UTC)
