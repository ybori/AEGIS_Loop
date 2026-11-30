"""プロジェクト登録・一覧（AL-006 / FR01, T01）。"""

from __future__ import annotations

import unicodedata
import uuid
from datetime import datetime

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import and_, or_, select
from sqlalchemy.exc import IntegrityError

from aegis_core.states import AuditOutcome, ProjectStatus

from ..db.audit import record_audit
from ..db.models import Project
from ..deps import DB, CurrentSession, Now
from ..errors import ApiError
from ..pagination import Cursor, Limit, decode_cursor, encode_cursor
from ..registration import RegistrationRejected, verify_target
from ..settings import Settings

router = APIRouter(prefix="/api/v1/projects", tags=["projects"])


# 名前に入れさせない文字種: 制御・書式（双方向上書き等）・サロゲート・私用・未割当・行/段落区切り
_FORBIDDEN_NAME_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    local_root_ref: str = Field(min_length=1, max_length=4096)
    owner_attestation: bool

    @field_validator("name")
    @classmethod
    def _single_line_name(cls, v: str) -> str:
        # レポート（Markdown）・監査画面で見出しや行を偽装できないよう、1 行の表示用文字のみ
        if any(unicodedata.category(c) in _FORBIDDEN_NAME_CATEGORIES for c in v):
            raise ValueError("name must not contain control or formatting characters")
        return v


class ProjectOut(BaseModel):
    id: uuid.UUID
    name: str
    display_path: str | None
    registered_commit_sha: str | None
    owner_attested_at: datetime | None
    status: str
    created_at: datetime

    @classmethod
    def of(cls, p: Project) -> ProjectOut:
        return cls(
            id=p.id,
            name=p.name,
            display_path=p.display_path,
            registered_commit_sha=p.registered_commit_sha,
            owner_attested_at=p.owner_attested_at,
            status=p.status,
            created_at=p.created_at,
        )


class ProjectList(BaseModel):
    items: list[ProjectOut]
    next_cursor: str | None


def _deny(db: DB, session: CurrentSession, now: Now, code: str) -> None:
    record_audit(
        db,
        actor=session.actor,
        action="project.create",
        entity_type="project",
        entity_id=None,
        outcome=AuditOutcome.DENIED,
        at=now,
        metadata={"reason": code},
    )
    db.commit()


@router.post("", status_code=201, response_model=ProjectOut)
def create_project(
    body: ProjectCreate, request: Request, session: CurrentSession, db: DB, now: Now
) -> ProjectOut:
    settings: Settings = request.app.state.settings
    if not body.owner_attestation:
        _deny(db, session, now, "owner_attestation_required")
        raise ApiError(
            422, "owner_attestation_required", "ownership or permission must be attested"
        )
    try:
        target = verify_target(body.local_root_ref, settings.allowed_roots)
    except RegistrationRejected as e:
        _deny(db, session, now, e.code.value)
        raise ApiError(422, e.code.value, "target is not an allowed local git repository") from e
    project = Project(
        name=body.name,
        root_ref=str(target.real_path),
        display_path=target.display_path,
        registered_commit_sha=target.head_sha,
        owner_attested_at=now,
        status=ProjectStatus.ACTIVE.value,
        created_at=now,
    )
    db.add(project)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        _deny(db, session, now, "already_registered")
        raise ApiError(409, "already_registered", "this repository is already registered") from e
    record_audit(
        db,
        actor=session.actor,
        action="project.create",
        entity_type="project",
        entity_id=str(project.id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
        metadata={"commit_sha": target.head_sha, "display_path": target.display_path},
    )
    db.commit()
    return ProjectOut.of(project)


@router.get("", response_model=ProjectList)
def list_projects(
    session: CurrentSession, db: DB, limit: Limit = 50, cursor: Cursor = None
) -> ProjectList:
    q = select(Project).order_by(Project.created_at, Project.id).limit(limit + 1)
    if cursor:
        ts, pid = decode_cursor(cursor)
        q = q.where(or_(Project.created_at > ts, and_(Project.created_at == ts, Project.id > pid)))
    rows = list(db.scalars(q))
    nxt = (
        encode_cursor(rows[limit - 1].created_at, rows[limit - 1].id) if len(rows) > limit else None
    )
    return ProjectList(items=[ProjectOut.of(p) for p in rows[:limit]], next_cursor=nxt)


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: uuid.UUID, session: CurrentSession, db: DB) -> ProjectOut:
    p = db.get(Project, project_id)
    if p is None:
        raise ApiError(404, "not_found", "project not found")
    return ProjectOut.of(p)
