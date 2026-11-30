"""監査ログ閲覧（AL-026 / FR14, NFR07）。GET /audit。"""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import and_, or_, select

from ..db.models import AuditEvent
from ..deps import DB, CurrentSession
from ..pagination import Cursor, Limit, decode_cursor, encode_cursor

router = APIRouter(prefix="/api/v1", tags=["audit"])


class AuditOut(BaseModel):
    id: uuid.UUID
    actor: str
    action: str
    entity_type: str
    entity_id: str | None
    outcome: str
    timestamp: datetime


class AuditList(BaseModel):
    items: list[AuditOut]
    next_cursor: str | None


@router.get("/audit", response_model=AuditList)
def list_audit(
    session: CurrentSession, db: DB, limit: Limit = 50, cursor: Cursor = None
) -> AuditList:
    q = select(AuditEvent).order_by(AuditEvent.timestamp.desc(), AuditEvent.id).limit(limit + 1)
    if cursor:
        ts, aid = decode_cursor(cursor)
        q = q.where(
            or_(
                AuditEvent.timestamp < ts,
                and_(AuditEvent.timestamp == ts, AuditEvent.id > aid),
            )
        )
    rows = list(db.scalars(q))
    nxt = (
        encode_cursor(rows[limit - 1].timestamp, rows[limit - 1].id) if len(rows) > limit else None
    )
    items = [
        AuditOut(
            id=e.id,
            actor=e.actor,
            action=e.action,
            entity_type=e.entity_type,
            entity_id=e.entity_id,
            outcome=e.outcome,
            timestamp=e.timestamp,
        )
        for e in rows[:limit]
    ]
    return AuditList(items=items, next_cursor=nxt)
