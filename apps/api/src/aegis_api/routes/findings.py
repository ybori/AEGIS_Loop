"""指摘の一覧・判定（AL-017 / FR09, T09）。"""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, or_, select

from aegis_core.explanations import ExplanationLibrary
from aegis_core.states import FindingStatus, Severity

from ..db.models import Finding
from ..deps import DB, CurrentSession, Now
from ..errors import ApiError
from ..explanation_service import finding_source, render_for_finding
from ..pagination import Cursor, Limit, decode_cursor, encode_cursor
from ..review import ReviewError, decide

router = APIRouter(prefix="/api/v1", tags=["findings"])


class FindingOut(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    category: str
    severity: str
    confidence: str
    status: str
    first_seen: datetime
    last_seen: datetime
    decision_reason: str | None
    risk_expires_at: datetime | None
    headline: str
    category_label: str
    # 指摘の出どころ（AL-046 / ADR-020 §2）: aegis（固定検査）か external（SARIF 取り込み）
    source: str
    source_name: str | None

    @classmethod
    def of(cls, f: Finding, lib: ExplanationLibrary) -> FindingOut:
        exp = render_for_finding(f, lib)
        source, source_name = finding_source(f)
        return cls(
            id=f.id,
            project_id=f.project_id,
            category=f.category,
            severity=f.severity,
            confidence=f.confidence,
            status=f.status,
            first_seen=f.first_seen,
            last_seen=f.last_seen,
            decision_reason=f.decision_reason,
            risk_expires_at=f.risk_expires_at,
            headline=exp.headline,
            category_label=exp.category_label,
            source=source,
            source_name=source_name,
        )


class FindingList(BaseModel):
    items: list[FindingOut]
    next_cursor: str | None


class DecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: FindingStatus
    reason: str = Field(min_length=1, max_length=1000)
    expiry: datetime | None = None


def _lib(request: Request) -> ExplanationLibrary:
    lib: ExplanationLibrary = request.app.state.explanations
    return lib


@router.get("/projects/{project_id}/findings", response_model=FindingList)
def list_findings(
    project_id: uuid.UUID,
    request: Request,
    session: CurrentSession,
    db: DB,
    severity: Severity | None = None,
    status: FindingStatus | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> FindingList:
    q = (
        select(Finding)
        .where(Finding.project_id == project_id)
        .order_by(Finding.last_seen.desc(), Finding.id)
        .limit(limit + 1)
    )
    if severity is not None:
        q = q.where(Finding.severity == severity.value)
    if status is not None:
        q = q.where(Finding.status == status.value)
    if cursor:
        ts, fid = decode_cursor(cursor)
        q = q.where(or_(Finding.last_seen < ts, and_(Finding.last_seen == ts, Finding.id > fid)))
    rows = list(db.scalars(q))
    lib = _lib(request)
    nxt = (
        encode_cursor(rows[limit - 1].last_seen, rows[limit - 1].id) if len(rows) > limit else None
    )
    return FindingList(items=[FindingOut.of(f, lib) for f in rows[:limit]], next_cursor=nxt)


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def decide_finding(
    finding_id: uuid.UUID,
    body: DecisionIn,
    request: Request,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> FindingOut:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise ApiError(404, "not_found", "finding not found")
    try:
        decide(
            db,
            finding,
            decision=body.decision,
            reason=body.reason,
            actor=session.actor,
            now=now,
            expiry=body.expiry,
        )
    except ReviewError as e:
        db.rollback()
        raise ApiError(422, e.code, e.message) from e
    db.commit()
    return FindingOut.of(finding, _lib(request))
