"""Run の生成・取得・停止（AL-008 / NFR03, NFR04, T13, T17）。

生成は preflight と同じ既定拒否判定を通す（未許可は 403）。実際の検査実行（worker）は
AL-011 以降。ここでは状態機械・重複防止・停止までを提供する。
"""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from aegis_core.safety import Operation, SafetyContext, evaluate
from aegis_core.states import AuditOutcome, RunTrigger

from ..boundaries import current_boundaries
from ..db.audit import record_audit
from ..db.models import Project, Run
from ..deps import DB, CurrentSession, Now
from ..errors import ApiError
from ..policy import latest_policy, to_snapshot
from ..registration import registered_root_intact
from ..runs import IdempotencyConflict, RunConflict, cancel, create_run

router = APIRouter(prefix="/api/v1", tags=["runs"])


class RunCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    commit_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    profile: str = Field(min_length=1, max_length=100)
    idempotency_key: str = Field(min_length=8, max_length=200)


class RunOut(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    status: str
    commit_sha: str
    trigger: str
    created_at: datetime
    started_at: datetime | None
    ended_at: datetime | None
    error_code: str | None

    @classmethod
    def of(cls, r: Run) -> RunOut:
        return cls(
            id=r.id,
            project_id=r.project_id,
            status=r.status,
            commit_sha=r.commit_sha,
            trigger=r.trigger,
            created_at=r.created_at,
            started_at=r.started_at,
            ended_at=r.ended_at,
            error_code=r.error_code,
        )


class CancelIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=1, max_length=200)


@router.post("/projects/{project_id}/runs", status_code=202, response_model=RunOut)
def start_run(
    project_id: uuid.UUID,
    body: RunCreate,
    request: Request,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> RunOut:
    project = db.get(Project, project_id)
    if project is None:
        raise ApiError(404, "not_found", "project not found")
    policy = latest_policy(db, project_id)
    ctx = SafetyContext(
        target_registered=project.registered_commit_sha is not None,
        owner_attested=project.owner_attested_at is not None,
        policy=to_snapshot(policy),
        requested_profile=body.profile,
        boundaries=current_boundaries(
            request.app.state.settings, request.app.state.static_boundary
        ),
        human_approved=False,
        now=now,
    )
    decision = evaluate(Operation.START_STATIC_SCAN, ctx)
    reasons = [r.value for r in decision.reasons]
    if (not decision.allowed or policy is None) and not reasons:
        reasons = ["policy_missing"]
    # AL-114 再レビュー R1-N3: 許可ルートから外した・すり替えたプロジェクトは、ワーカーの手前でも
    # run を作らない（ワーカーも実行時に同じ理由で止める。多重防御）
    if not registered_root_intact(project.root_ref, request.app.state.settings.allowed_roots):
        reasons.append("target_path_changed")
    if reasons or not decision.allowed or policy is None:
        record_audit(
            db,
            actor=session.actor,
            action="run.create",
            entity_type="project",
            entity_id=str(project_id),
            outcome=AuditOutcome.DENIED,
            at=now,
            metadata={"reasons": list(reasons)},
        )
        db.commit()
        raise ApiError(403, "not_allowed", "run not permitted: " + ", ".join(reasons))
    try:
        run, _created = create_run(
            db,
            project_id=project_id,
            policy_id=policy.id,
            commit_sha=body.commit_sha,
            trigger=RunTrigger.MANUAL,
            idempotency_key=body.idempotency_key,
            actor=session.actor,
            now=now,
        )
    except IdempotencyConflict as e:
        db.rollback()
        raise ApiError(409, "idempotency_conflict", "idempotency key reused") from e
    db.commit()
    return RunOut.of(run)


@router.get("/runs/{run_id}", response_model=RunOut)
def get_run(run_id: uuid.UUID, session: CurrentSession, db: DB) -> RunOut:
    run = db.get(Run, run_id)
    if run is None:
        raise ApiError(404, "not_found", "run not found")
    return RunOut.of(run)


@router.post("/runs/{run_id}/cancel", status_code=202, response_model=RunOut)
def cancel_run(
    run_id: uuid.UUID, body: CancelIn, session: CurrentSession, db: DB, now: Now
) -> RunOut:
    run = db.get(Run, run_id)
    if run is None:
        raise ApiError(404, "not_found", "run not found")
    try:
        cancel(db, run, actor=session.actor, now=now, reason=body.reason)
    except RunConflict as e:
        db.rollback()
        raise ApiError(409, "run_terminal", "run is already finished") from e
    db.commit()
    return RunOut.of(run)
