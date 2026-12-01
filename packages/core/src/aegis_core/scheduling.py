"""定期実行の判定（AL-023 / FR13, T13, T17）。

- 日次・週次のスケジュール。次回実行時刻の計算（UTC）。
- 二重実行の防止: 実行キー（project + スケジュール種別 + 予定時刻のバケット）で重複を排除。
- 停止（enabled=false）で次回実行を止める。
- 実際の起動・排他は worker/API が行う。ここは次回時刻と実行キーの計算のみ。
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta

from .states import Cadence


def _as_utc(now: datetime) -> datetime:
    if now.utcoffset() != timedelta(0):
        raise ValueError("now must be UTC")
    return now


def next_run_at(cadence: Cadence, after: datetime, *, hour: int = 3) -> datetime:
    """after より後の、次の実行予定時刻（UTC）。日次は毎日 hour 時、週次は月曜 hour 時。"""

    base = _as_utc(after).replace(minute=0, second=0, microsecond=0)
    candidate = base.replace(hour=hour)
    if candidate <= after:
        candidate += timedelta(days=1)
    if cadence is Cadence.WEEKLY:
        # 次の月曜（weekday()==0）まで進める
        while candidate.weekday() != 0:
            candidate += timedelta(days=1)
    return candidate


def execution_key(project_id: str, cadence: Cadence, scheduled_for: datetime) -> str:
    """同じ予定時刻の重複実行を防ぐためのキー（二重実行防止）。

    予定時刻を日（日次）・週（週次）のバケットに丸め、同一バケットでは 1 回だけ実行する。
    """

    t = _as_utc(scheduled_for)
    if cadence is Cadence.WEEKLY:
        bucket = (t - timedelta(days=t.weekday())).strftime("%G-W%V")
    else:
        bucket = t.strftime("%Y-%m-%d")
    material = f"{project_id}\x1f{cadence.value}\x1f{bucket}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def due_schedules_cutoff(now: datetime) -> datetime:
    """この時刻以前が next_run_at のスケジュールは実行対象。"""

    return _as_utc(now)


def utc_floor_hour(now: datetime) -> datetime:
    return _as_utc(now).replace(minute=0, second=0, microsecond=0)


__all__ = ["due_schedules_cutoff", "execution_key", "next_run_at", "utc_floor_hour"]
