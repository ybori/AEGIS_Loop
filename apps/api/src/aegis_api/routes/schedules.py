"""スケジュール設定（AL-023 / FR13）。PUT /projects/{id}/schedule。"""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict

from aegis_core.states import Cadence

from ..db.models import Project, Schedule
from ..deps import DB, CurrentSession, Now
from ..errors import ApiError
from ..scheduling_service import set_schedule

router = APIRouter(prefix="/api/v1/projects/{project_id}", tags=["schedules"])


class ScheduleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cadence: Cadence
    timezone: str = "UTC"
    enabled: bool


class ScheduleOut(BaseModel):
    cadence: str
    timezone: str
    enabled: bool
    next_run_at: datetime | None

    @classmethod
    def of(cls, s: Schedule) -> ScheduleOut:
        return cls(
            cadence=s.cadence, timezone=s.timezone, enabled=s.enabled, next_run_at=s.next_run_at
        )


@router.put("/schedule", response_model=ScheduleOut)
def put_schedule(
    project_id: uuid.UUID,
    body: ScheduleIn,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> ScheduleOut:
    if db.get(Project, project_id) is None:
        raise ApiError(404, "not_found", "project not found")
    row = set_schedule(
        db,
        project_id=project_id,
        cadence=body.cadence,
        timezone=body.timezone,
        enabled=body.enabled,
        actor=session.actor,
        now=now,
    )
    db.commit()
    return ScheduleOut.of(row)
