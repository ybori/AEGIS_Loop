"""AL-023 / T13: 定期実行の次回時刻・二重実行防止キー。"""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from aegis_core.scheduling import execution_key, next_run_at
from aegis_core.states import Cadence

pytestmark = pytest.mark.safety


def test_daily_next_is_same_day_if_before_hour() -> None:
    now = datetime(2026, 11, 30, 1, 0, tzinfo=UTC)  # 01:00, 実行 03:00
    nxt = next_run_at(Cadence.DAILY, now, hour=3)
    assert nxt == datetime(2026, 11, 30, 3, 0, tzinfo=UTC)


def test_daily_next_is_next_day_if_after_hour() -> None:
    now = datetime(2026, 11, 30, 5, 0, tzinfo=UTC)
    nxt = next_run_at(Cadence.DAILY, now, hour=3)
    assert nxt == datetime(2026, 12, 1, 3, 0, tzinfo=UTC)


def test_weekly_next_is_monday() -> None:
    now = datetime(2026, 11, 30, 5, 0, tzinfo=UTC)  # 2026-11-30 は月曜
    nxt = next_run_at(Cadence.WEEKLY, now, hour=3)
    assert nxt.weekday() == 0 and nxt > now


def test_non_utc_rejected() -> None:
    now = datetime(2026, 11, 30, 1, 0, tzinfo=timezone(timedelta(hours=9)))
    with pytest.raises(ValueError, match="UTC"):
        next_run_at(Cadence.DAILY, now)


def test_execution_key_same_for_same_day() -> None:
    a = execution_key("p1", Cadence.DAILY, datetime(2026, 11, 30, 3, 0, tzinfo=UTC))
    b = execution_key("p1", Cadence.DAILY, datetime(2026, 11, 30, 3, 0, 30, tzinfo=UTC))
    assert a == b and len(a) == 32


def test_execution_key_differs_by_day_project_cadence() -> None:
    base = execution_key("p1", Cadence.DAILY, datetime(2026, 11, 30, 3, 0, tzinfo=UTC))
    assert base != execution_key("p1", Cadence.DAILY, datetime(2026, 12, 1, 3, 0, tzinfo=UTC))
    assert base != execution_key("p2", Cadence.DAILY, datetime(2026, 11, 30, 3, 0, tzinfo=UTC))
    assert base != execution_key("p1", Cadence.WEEKLY, datetime(2026, 11, 30, 3, 0, tzinfo=UTC))


def test_weekly_key_same_within_week() -> None:
    mon = execution_key("p1", Cadence.WEEKLY, datetime(2026, 11, 30, 3, 0, tzinfo=UTC))
    wed = execution_key("p1", Cadence.WEEKLY, datetime(2026, 12, 2, 3, 0, tzinfo=UTC))
    assert mon == wed
