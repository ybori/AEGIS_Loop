"""ポリシー設定（AL-007 / FR02, NFR12, T02）。

PUT  /projects/{id}/policy  新バージョンを作成（実行中の制限は AL-008 で判定）
GET  /projects/{id}/policy  最新バージョン
POST /projects/{id}/preflight  指定操作が開始可能かを既定拒否判定で返す（run 実体は AL-008）
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from aegis_core.safety import Operation, SafetyContext, evaluate
from aegis_core.states import AuditOutcome

from ..boundaries import current_boundaries
from ..db.audit import record_audit
from ..db.models import Policy, Project
from ..deps import DB, CurrentSession, Now
from ..errors import ApiError
from ..policy import canonical_digest, latest_policy, to_snapshot
from ..registration import registered_root_intact

router = APIRouter(prefix="/api/v1/projects/{project_id}", tags=["policy"])

MAX_RUNTIME_CEIL = 86400


class PolicyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    allowed_profile: str = Field(min_length=1, max_length=100)
    allowed_operations: list[Operation] = Field(default_factory=list)
    expires_at: datetime
    ai_enabled: bool = False
    max_ai_cost_micros: int | None = Field(default=None, ge=0)
    max_runtime_sec: int = Field(default=1800, ge=1, le=MAX_RUNTIME_CEIL)


class PolicyOut(BaseModel):
    version: int
    allowed_profile: str
    allowed_operations: list[str]
    expires_at: datetime
    ai_enabled: bool
    max_ai_cost_micros: int | None
    max_runtime_sec: int
    digest: str
    revoked_at: datetime | None

    @classmethod
    def of(cls, p: Policy) -> PolicyOut:
        return cls(
            version=p.version,
            allowed_profile=p.allowed_profile,
            allowed_operations=json.loads(p.allowed_operations),
            expires_at=p.expires_at,
            ai_enabled=p.ai_enabled,
            max_ai_cost_micros=p.max_ai_cost_micros,
            max_runtime_sec=p.max_runtime_sec,
            digest=p.digest,
            revoked_at=p.revoked_at,
        )


class PreflightIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: Operation
    profile: str


class PreflightOut(BaseModel):
    allowed: bool
    reasons: list[str]
    policy_version: int | None
    policy_digest: str | None


def _project(db: DB, project_id: uuid.UUID) -> Project:
    p = db.get(Project, project_id)
    if p is None:
        raise ApiError(404, "not_found", "project not found")
    return p


@router.put("/policy", response_model=PolicyOut)
def put_policy(
    project_id: uuid.UUID, body: PolicyIn, session: CurrentSession, db: DB, now: Now
) -> PolicyOut:
    _project(db, project_id)
    if body.expires_at.utcoffset() is None:
        raise ApiError(422, "naive_datetime", "expires_at must be timezone-aware")
    # DB は UTC のみ保存する。+09:00 等は同じ時刻の UTC に正規化（以前は保存時に 500）
    body = body.model_copy(update={"expires_at": body.expires_at.astimezone(UTC)})
    current = latest_policy(db, project_id)
    version = (current.version + 1) if current else 1
    ops = [o.value for o in body.allowed_operations]
    digest = canonical_digest(
        allowed_profile=body.allowed_profile,
        allowed_operations=ops,
        expires_at=body.expires_at,
        ai_enabled=body.ai_enabled,
        max_ai_cost_micros=body.max_ai_cost_micros,
        max_runtime_sec=body.max_runtime_sec,
    )
    policy = Policy(
        project_id=project_id,
        version=version,
        allowed_profile=body.allowed_profile,
        allowed_operations=json.dumps(sorted(set(ops))),
        expires_at=body.expires_at,
        ai_enabled=body.ai_enabled,
        max_ai_cost_micros=body.max_ai_cost_micros,
        max_runtime_sec=body.max_runtime_sec,
        digest=digest,
        created_at=now,
    )
    db.add(policy)
    record_audit(
        db,
        actor=session.actor,
        action="policy.update",
        entity_type="policy",
        entity_id=str(project_id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
        metadata={"version": version, "digest": digest},
    )
    db.commit()
    return PolicyOut.of(policy)


@router.get("/policy", response_model=PolicyOut)
def get_policy(project_id: uuid.UUID, session: CurrentSession, db: DB) -> PolicyOut:
    _project(db, project_id)
    p = latest_policy(db, project_id)
    if p is None:
        raise ApiError(404, "no_policy", "project has no policy")
    return PolicyOut.of(p)


@router.post("/preflight", response_model=PreflightOut)
def preflight(
    project_id: uuid.UUID,
    body: PreflightIn,
    request: Request,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> PreflightOut:
    project = _project(db, project_id)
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
    decision = evaluate(body.operation, ctx)
    reasons = [r.value for r in decision.reasons]
    # AL-114 再レビュー R1-N3: 許可ルートから外した・すり替えたプロジェクトは開始できない
    # （POST /runs・ワーカーと同じ判定。事前確認だけが「許可」と答えないようにする）
    if not registered_root_intact(project.root_ref, request.app.state.settings.allowed_roots):
        reasons.append("target_path_changed")
    allowed = decision.allowed and not reasons
    record_audit(
        db,
        actor=session.actor,
        action="run.preflight",
        entity_type="project",
        entity_id=str(project_id),
        outcome=AuditOutcome.SUCCESS if allowed else AuditOutcome.DENIED,
        at=now,
        metadata={
            "operation": body.operation.value,
            "reasons": list(reasons),
        },
    )
    db.commit()
    return PreflightOut(
        allowed=allowed,
        reasons=reasons,
        policy_version=policy.version if policy else None,
        policy_digest=policy.digest if policy else None,
    )
