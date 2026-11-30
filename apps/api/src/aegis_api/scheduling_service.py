"""スケジュール設定と定期実行の起動（AL-023 / FR13, T13, T17）。

- PUT /schedule: 日次/週次、タイムゾーン、有効/無効を設定し next_run_at を計算。
- 定期実行の起動は execution_key で二重実行を防ぐ（runs.idempotency_key に使う）。
- 停止（enabled=false）で次回以降を止める。実行中ジョブの停止は AL-008 の cancel。
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_core.scheduling import execution_key, next_run_at
from aegis_core.states import AuditOutcome, Cadence

from .db.audit import record_audit
from .db.models import Schedule


def set_schedule(
    db: Session,
    *,
    project_id: uuid.UUID,
    cadence: Cadence,
    timezone: str,
    enabled: bool,
    actor: str,
    now: datetime,
) -> Schedule:
    row = db.scalar(select(Schedule).where(Schedule.project_id == project_id))
    nxt = next_run_at(cadence, now) if enabled else None
    if row is None:
        row = Schedule(
            project_id=project_id,
            cadence=cadence.value,
            timezone=timezone,
            enabled=enabled,
            next_run_at=nxt,
        )
        db.add(row)
    else:
        row.cadence = cadence.value
        row.timezone = timezone
        row.enabled = enabled
        row.next_run_at = nxt
    db.flush()
    record_audit(
        db,
        actor=actor,
        action="schedule.set",
        entity_type="schedule",
        entity_id=str(project_id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
        metadata={"cadence": cadence.value, "enabled": enabled},
    )
    return row


def due_schedules(db: Session, now: datetime) -> list[Schedule]:
    return list(
        db.scalars(
            select(Schedule).where(
                Schedule.enabled.is_(True),
                Schedule.next_run_at.is_not(None),
                Schedule.next_run_at <= now,
            )
        )
    )


def schedule_execution_key(schedule: Schedule) -> str:
    nxt = schedule.next_run_at
    if nxt is None:
        raise ValueError("schedule has no next_run_at")
    return "sched-" + execution_key(str(schedule.project_id), Cadence(schedule.cadence), nxt)


def advance_schedule(schedule: Schedule, now: datetime) -> None:
    """起動後、次回時刻を進める。"""

    schedule.next_run_at = next_run_at(Cadence(schedule.cadence), now)
