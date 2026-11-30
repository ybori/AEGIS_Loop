"""修正案の下書き・送信（AL-019 / FR10, NFR05, NFR06）。

POST /findings/{id}/repairs       下書き作成。送信プレビューと承認ダイジェストを返す（AI無効は403）
POST /repairs/{id}/send           送信承認を付けて AI へ送信（承認不一致・予算なしは拒否）
GET  /repairs/{id}                マスク済みの提案・状態
"""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from aegis_adapters.base import ScannerAdapter
from aegis_adapters.model import MockModel
from aegis_core.verification import SideResult, TestOutcome, VerificationInput

from ..db.models import Finding, Policy, Repair
from ..deps import DB, CurrentSession, Now
from ..errors import ApiError
from ..policy import latest_policy, to_snapshot
from ..repairs import (
    RepairError,
    approve_patch,
    build_model_input,
    create_draft,
    record_publish,
    record_verification,
    send_to_model,
)
from ..test_runner import select_test_runner
from ..verify_worker import run_repair_verification

router = APIRouter(prefix="/api/v1", tags=["repairs"])


class RepairRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    base_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    code_excerpt: str = Field(max_length=4000)
    summary: str = Field(max_length=1000)


class DraftOut(BaseModel):
    repair_id: uuid.UUID
    status: str
    send_preview: str
    send_digest: str


class ApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    diff_text: str = Field(min_length=1, max_length=200000)
    base_sha: str = Field(pattern=r"^[0-9a-f]{40}$")


class SendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approved_digest: str = Field(min_length=64, max_length=64)


class RepairOut(BaseModel):
    id: uuid.UUID
    status: str
    rationale: str | None
    candidate_diff: str | None = None


def _policy_snapshot(db: DB, project_id: uuid.UUID):  # type: ignore[no-untyped-def]
    pol: Policy | None = latest_policy(db, project_id)
    return pol, to_snapshot(pol)


@router.post("/findings/{finding_id}/repairs", status_code=202, response_model=DraftOut)
def request_repair(
    finding_id: uuid.UUID,
    body: RepairRequest,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> DraftOut:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise ApiError(404, "not_found", "finding not found")
    _, snap = _policy_snapshot(db, finding.project_id)
    if snap is None or not snap.ai_enabled:
        raise ApiError(403, "ai_disabled", "AI is not enabled by policy")
    model_input = build_model_input(finding, body.code_excerpt, body.summary)
    try:
        repair = create_draft(
            db,
            finding,
            base_sha=body.base_sha,
            model_input=model_input,
            actor=session.actor,
            now=now,
        )
    except RepairError as e:
        db.rollback()
        raise ApiError(422, e.code, e.message) from e
    db.commit()
    return DraftOut(
        repair_id=repair.id,
        status=repair.status,
        send_preview=model_input.preview(),
        send_digest=model_input.digest(),
    )


@router.post("/repairs/{repair_id}/send", status_code=202, response_model=RepairOut)
def send_repair(
    repair_id: uuid.UUID,
    body: SendRequest,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> RepairOut:
    repair = db.get(Repair, repair_id)
    if repair is None:
        raise ApiError(404, "not_found", "repair not found")
    finding = db.get(Finding, repair.finding_id)
    if finding is None:
        raise ApiError(404, "not_found", "finding not found")
    _pol, snap = _policy_snapshot(db, finding.project_id)
    if snap is None:
        raise ApiError(403, "no_policy", "no policy")
    # 承認は draft 時に保存した send_digest と照合する（内容が変われば承認失効）。
    # mock モデルは rule_id/path のみ使うため、送信入力は finding から再構築する。
    model_input = build_model_input(finding, "", "")
    try:
        repair, proposal = send_to_model(
            db,
            repair,
            model=MockModel(),
            model_input=model_input,
            approved_digest=body.approved_digest,
            ai_enabled=snap.ai_enabled,
            budget_remaining=snap.ai_budget_remaining,
            actor=session.actor,
            now=now,
        )
    except RepairError as e:
        db.rollback()
        raise ApiError(403, e.code, e.message) from e
    db.commit()
    return RepairOut(
        id=repair.id,
        status=repair.status,
        rationale=repair.rationale,
        candidate_diff=proposal.candidate_diff,
    )


@router.get("/repairs/{repair_id}", response_model=RepairOut)
def get_repair(repair_id: uuid.UUID, session: CurrentSession, db: DB) -> RepairOut:
    repair = db.get(Repair, repair_id)
    if repair is None:
        raise ApiError(404, "not_found", "repair not found")
    return RepairOut(id=repair.id, status=repair.status, rationale=repair.rationale)


@router.post("/repairs/{repair_id}/approve", status_code=200, response_model=RepairOut)
def approve_repair(
    repair_id: uuid.UUID,
    body: ApproveRequest,
    request: Request,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> RepairOut:
    repair = db.get(Repair, repair_id)
    if repair is None:
        raise ApiError(404, "not_found", "repair not found")
    finding = db.get(Finding, repair.finding_id)
    if finding is None:
        raise ApiError(404, "not_found", "finding not found")
    pol, _snap = _policy_snapshot(db, finding.project_id)
    if pol is None:
        raise ApiError(403, "no_policy", "no policy")
    try:
        approve_patch(
            db,
            repair,
            diff_text=body.diff_text,
            base_sha=body.base_sha,
            policy_digest=pol.digest,
            actor=session.actor,
            now=now,
            artifacts_dir=request.app.state.settings.artifacts_dir,
        )
    except RepairError as e:
        db.rollback()
        code = 409 if e.code == "sha_mismatch" else 422
        raise ApiError(code, e.code, e.message) from e
    db.commit()
    return RepairOut(id=repair.id, status=repair.status, rationale=repair.rationale)


class VerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    baseline_run_id: uuid.UUID
    candidate_run_id: uuid.UUID
    target_fingerprint: str = Field(min_length=64, max_length=64)
    baseline_scan_succeeded: bool
    candidate_scan_succeeded: bool
    baseline_tests: Literal["passed", "failed", "unknown"]
    candidate_tests: Literal["passed", "failed", "unknown"]
    test_manifest_digest: str = Field(min_length=64, max_length=64)
    candidate_severe_fingerprints: list[str] = Field(default_factory=list)
    baseline_severe_fingerprints: list[str] = Field(default_factory=list)


class VerifyOut(BaseModel):
    id: uuid.UUID
    status: str
    result: str
    reasons: list[str]


@router.post("/repairs/{repair_id}/verify", status_code=200, response_model=VerifyOut)
def verify_repair(
    repair_id: uuid.UUID,
    body: VerifyRequest,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> VerifyOut:
    if body.baseline_run_id == body.candidate_run_id:
        raise ApiError(422, "same_run", "baseline and candidate must be different runs")
    repair = db.get(Repair, repair_id)
    if repair is None:
        raise ApiError(404, "not_found", "repair not found")
    vin = VerificationInput(
        baseline=SideResult(
            scan_succeeded=body.baseline_scan_succeeded,
            tests=TestOutcome(body.baseline_tests),
            test_manifest_digest=body.test_manifest_digest,
            severe_fingerprints=frozenset(body.baseline_severe_fingerprints),
        ),
        candidate=SideResult(
            scan_succeeded=body.candidate_scan_succeeded,
            tests=TestOutcome(body.candidate_tests),
            test_manifest_digest=body.test_manifest_digest,
            severe_fingerprints=frozenset(body.candidate_severe_fingerprints),
        ),
        target_fingerprint=body.target_fingerprint,
        patch_approved=True,
    )
    try:
        repair, verdict = record_verification(
            db,
            repair,
            baseline_run_id=body.baseline_run_id,
            candidate_run_id=body.candidate_run_id,
            vin=vin,
            actor=session.actor,
            now=now,
        )
    except RepairError as e:
        db.rollback()
        raise ApiError(422, e.code, e.message) from e
    db.commit()
    return VerifyOut(
        id=repair.id,
        status=repair.status,
        result=verdict.result.value,
        reasons=[r.value for r in verdict.reasons],
    )


def _default_verify_scanners() -> list[ScannerAdapter]:
    from aegis_adapters.gitleaks import GitleaksScanner
    from aegis_adapters.semgrep import SemgrepScanner

    return [SemgrepScanner(), GitleaksScanner()]


@router.post("/repairs/{repair_id}/verify-run", status_code=200, response_model=VerifyOut)
def run_verify_repair(
    repair_id: uuid.UUID,
    request: Request,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> VerifyOut:
    """承認済み差分を隔離コピーへ適用し、元と候補を独立に再検査して判定する（AL-038）。"""

    state = request.app.state
    settings = state.settings
    scanners = state.verify_scanners or _default_verify_scanners()
    runner = select_test_runner(
        static_boundary=state.static_boundary,
        accepted=settings.accept_container_test_boundary,
        runner=getattr(state, "verify_test_runner", None),
        install_dependencies=settings.accept_test_dependency_install,
    )
    try:
        repair, verdict = run_repair_verification(
            db,
            repair_id=repair_id,
            artifacts_dir=settings.artifacts_dir,
            work_dir=settings.work_dir,
            static_boundary=state.static_boundary,
            scanners=scanners,
            test_runner=runner,
            actor=session.actor,
            now=now,
        )
    except RepairError as e:
        db.rollback()
        status = {"not_found": 404, "verify_not_allowed": 403, "not_approved": 409}.get(e.code, 422)
        raise ApiError(status, e.code, e.message) from e
    return VerifyOut(
        id=repair.id,
        status=repair.status,
        result=verdict.result.value,
        reasons=[r.value for r in verdict.reasons],
    )


class PublishRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_branch: str = Field(min_length=1, max_length=100)
    head_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    publish_approved: bool


@router.post("/repairs/{repair_id}/publish", status_code=202, response_model=RepairOut)
def publish_repair(
    repair_id: uuid.UUID,
    body: PublishRequestBody,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> RepairOut:
    repair = db.get(Repair, repair_id)
    if repair is None:
        raise ApiError(404, "not_found", "repair not found")
    try:
        record_publish(
            db,
            repair,
            target_branch=body.target_branch,
            head_sha=body.head_sha,
            publish_approved=body.publish_approved,
            actor=session.actor,
            now=now,
        )
    except RepairError as e:
        db.rollback()
        code = 422 if e.code in ("publish_denied", "not_verified") else 409
        raise ApiError(code, e.code, e.message) from e
    db.commit()
    return RepairOut(id=repair.id, status=repair.status, rationale=repair.rationale)
