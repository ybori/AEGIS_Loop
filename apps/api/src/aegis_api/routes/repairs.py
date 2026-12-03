"""修正案の下書き・送信（AL-019 / FR10, NFR05, NFR06）。

POST /findings/{id}/repairs       下書き作成。送信プレビューと承認ダイジェストを返す（AI無効は403）
POST /repairs/{id}/send           送信承認を付けて AI へ送信（承認不一致・予算なしは拒否）
GET  /repairs/{id}                マスク済みの提案・状態
GET  /repairs/{id}/verification   最新の確認結果と平易な説明（AL-046）
GET  /projects/{id}/repairs       修正の一覧（AL-046）

モデルの接続先は運用者設定（Settings.model / ADR-015）だけで決まり、要求本文からは選べない。
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, or_, select

from aegis_adapters.base import ScannerAdapter
from aegis_adapters.model import BudgetExceeded
from aegis_adapters.model_factory import build_model_adapter, send_digest, send_preview
from aegis_adapters.model_remote import CLI_PROVIDERS, PRICE_UNKNOWN, ModelConfig
from aegis_core.safety import Operation, Reason, SafetyContext, evaluate
from aegis_core.states import AuditOutcome, RepairStatus, VerificationResult
from aegis_core.verification import ResultBasis, SideResult, TestOutcome, VerificationInput
from aegis_core.verification_texts import VerificationTexts

from ..db.audit import record_audit
from ..db.models import AuditEvent, Finding, Policy, Project, Repair, Verification
from ..deps import DB, CurrentSession, Now
from ..errors import ApiError
from ..explanation_service import finding_source, render_for_finding
from ..gitsafe import GitError, resolve_commit
from ..pagination import Cursor, Limit, decode_cursor, encode_cursor
from ..policy import latest_policy, to_snapshot
from ..registration import registered_root_intact
from ..repairs import (
    RepairError,
    SendLimits,
    ai_calls_used,
    approve_patch,
    build_model_input,
    create_draft,
    finding_path,
    record_publish,
    record_send_denial,
    record_verification,
    require_patch_approval,
    send_to_model,
    spent_ai_cost_micros,
)
from ..test_runner import select_test_runner, why_tests_not_run
from ..verify_worker import run_repair_verification

router = APIRouter(prefix="/api/v1", tags=["repairs"])


class RepairRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    base_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    code_excerpt: str = Field(max_length=4000)
    summary: str = Field(max_length=1000)


class DestinationOut(BaseModel):
    """送信先（AL-043）。data_location: none=送らない / local=この端末内 / external=端末外。"""

    provider: str
    host: str
    model: str
    data_location: str


class DraftOut(BaseModel):
    repair_id: uuid.UUID
    status: str
    send_preview: str
    send_digest: str
    destination: DestinationOut | None = None


class ApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    diff_text: str = Field(min_length=1, max_length=200000)
    base_sha: str = Field(pattern=r"^[0-9a-f]{40}$")


class SendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approved_digest: str = Field(min_length=64, max_length=64)
    # 実モデル（AL-043）では、承認したときと同じ送信内容を再提示する（サーバーは保存しない）。
    # 再計算したダイジェストが draft 時の承認と一致しなければ送らない。mock では省略可。
    code_excerpt: str | None = Field(default=None, max_length=4000)
    summary: str | None = Field(default=None, max_length=1000)


class RepairOut(BaseModel):
    id: uuid.UUID
    status: str
    rationale: str | None
    candidate_diff: str | None = None


def _call_budget(
    db: DB, project_id: uuid.UUID, policy: Policy, config: ModelConfig
) -> tuple[bool, int | None, int]:
    """AL-050 / ADR-022: サブスクリプションの AI エージェント CLI は回数予算も必須にする。

    残り = max_ai_calls − （このポリシー版以降の CLI 呼び出し回数 × 1 回あたりの単位）。
    max_ai_calls が未設定なら None（送信は拒否される）。
    """

    if config.provider not in CLI_PROVIDERS:
        return False, None, 1
    units = config.per_call_budget_units
    remaining = (
        None
        if config.max_ai_calls is None
        else config.max_ai_calls - ai_calls_used(db, project_id, policy, CLI_PROVIDERS) * units
    )
    return True, remaining, units


def _send_limits(db: DB, project_id: uuid.UUID, policy: Policy, config: ModelConfig) -> SendLimits:
    """送信の可否に使う予算を、その時点の DB から数え直す（NFR05、AL-119 / G4-F14）。

    送信時の判定（ロックの前と後）の両方で呼ぶ。判定に使ったポリシー版が最新でなくなっていたり
    取り消されていたりすれば送らない（判定から送信までの間の変更）。
    """

    current = latest_policy(db, project_id)
    if current is None or current.id != policy.id:
        raise BudgetExceeded("policy_changed")
    if current.revoked_at is not None:
        raise BudgetExceeded(Reason.POLICY_REVOKED.value)
    # 現在のポリシー版の作成以降に使った額を差し引く（NFR05、赤チーム: 予算が累積されなかった）。
    # 送信中の予約（ModelRun pending の見積もり額）も使った額に含まれる
    budget = (
        None
        if policy.max_ai_cost_micros is None
        else Decimal(
            max(0, policy.max_ai_cost_micros - spent_ai_cost_micros(db, project_id, policy))
        )
        / Decimal(1_000_000)
    )
    calls_required, calls_remaining, call_units = _call_budget(db, project_id, policy, config)
    return SendLimits(budget, calls_required, calls_remaining, call_units)


def _policy_snapshot(db: DB, project_id: uuid.UUID):  # type: ignore[no-untyped-def]
    pol: Policy | None = latest_policy(db, project_id)
    return pol, to_snapshot(pol)


# 登録したルートが使えない（すり替え・間接参照・許可ルートから外した）ときの理由（ワーカーと同じ）
TARGET_PATH_CHANGED = "target_path_changed"

# ポリシーそのものの有効性（期限・取消・欠落）と対象の登録・所有確認に関わる理由。
_STANDING_REASONS = frozenset(
    {
        Reason.TARGET_NOT_REGISTERED,
        Reason.OWNER_NOT_ATTESTED,
        Reason.POLICY_MISSING,
        Reason.POLICY_EXPIRED,
        Reason.POLICY_REVOKED,
        Reason.POLICY_UNKNOWN,
        Reason.CLOCK_NOT_UTC,
    }
)


def _require_policy(
    db: DB,
    project_id: uuid.UUID,
    now: Now,
    operation: Operation,
    *,
    full: bool,
    allowed_roots: tuple[Path, ...] | None,
) -> Policy:
    """修正の各段階で、その時点のポリシーを既定拒否で再判定する。

    レッドチーム: 送信・承認・検証・公開がポリシーの期限切れ後も通った（判定していなかった）。
    full=True は操作の許可・AI・予算まで判定（AI 送信系）。False は期限・取消・登録のみ
    （承認・手入力検証・公開。これらの操作の許可の要否は既存仕様のまま）。
    どの段階でも、登録したルートが今も現在の ``allowed_roots`` の中にあり、すり替え・間接参照が
    無いこと（``registered_root_intact``）を確かめる。外れていれば ``target_path_changed`` で
    拒否する
    （AL-114 再レビュー R1-N3: 許可ルートから外したプロジェクトの指摘を AI へ送らせない）。
    allowed_roots=None は、呼び出し側が同じ確認を自分で行う経路だけ（公開: ``_actual_head`` が
    ``registered_root_intact`` を確かめ、外れていれば実 HEAD を空として ``invalid_sha`` で
    拒否・監査する）。
    """

    project = db.get(Project, project_id)
    pol: Policy | None = latest_policy(db, project_id)
    decision = evaluate(
        operation,
        SafetyContext(
            target_registered=project is not None and project.registered_commit_sha is not None,
            owner_attested=project is not None and project.owner_attested_at is not None,
            policy=to_snapshot(pol),
            requested_profile=pol.allowed_profile if pol else None,
            boundaries={},
            human_approved=True,
            now=now,
        ),
    )
    codes = [r.value for r in decision.reasons if full or r in _STANDING_REASONS]
    if (
        allowed_roots is not None
        and project is not None
        and not registered_root_intact(project.root_ref, allowed_roots)
    ):
        codes.append(TARGET_PATH_CHANGED)
    if codes or pol is None:
        codes = codes or ["policy_missing"]
        raise ApiError(403, "not_allowed", "not permitted by policy: " + ", ".join(codes))
    return pol


@router.post("/findings/{finding_id}/repairs", status_code=202, response_model=DraftOut)
def request_repair(
    finding_id: uuid.UUID,
    body: RepairRequest,
    request: Request,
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
    settings = request.app.state.settings
    # 下書きは費用を伴わないため期限・取消・登録のみ判定（送信時に操作・予算まで判定）
    try:
        _require_policy(
            db,
            finding.project_id,
            now,
            Operation.REQUEST_AI_REPAIR,
            full=False,
            allowed_roots=settings.allowed_roots,
        )
    except ApiError as e:
        # R1-N3: 下書きの拒否も監査に残す（送信の拒否と同じく、拒否はすべて記録する）
        db.rollback()
        record_audit(
            db,
            actor=session.actor,
            action="repair.draft",
            entity_type="finding",
            entity_id=str(finding.id),
            outcome=AuditOutcome.DENIED,
            at=now,
            metadata={"reason": e.message.split(": ", 1)[-1]},
        )
        db.commit()
        raise
    # AL-119（G4-F8・F9）: 隔離が未検証の AI エージェント CLI へは下書きも作らない
    refusal = settings.agent_cli_refusal
    if refusal is not None:
        raise ApiError(403, "agent_cli_disabled", f"agent CLI provider is disabled: {refusal}")
    destination = settings.model.destination()
    model_input = build_model_input(
        finding, body.code_excerpt, body.summary, finding_path(db, finding)
    )
    try:
        repair = create_draft(
            db,
            finding,
            base_sha=body.base_sha,
            model_input=model_input,
            actor=session.actor,
            now=now,
            destination=destination,
        )
    except RepairError as e:
        db.rollback()
        raise ApiError(422, e.code, e.message) from e
    db.commit()
    return DraftOut(
        repair_id=repair.id,
        status=repair.status,
        send_preview=send_preview(model_input, destination),
        send_digest=send_digest(model_input, destination),
        destination=DestinationOut(
            provider=destination.provider,
            host=destination.host,
            model=destination.model,
            data_location=destination.data_location,
        ),
    )


@router.post("/repairs/{repair_id}/send", status_code=202, response_model=RepairOut)
def send_repair(
    repair_id: uuid.UUID,
    body: SendRequest,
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
    _pol, snap = _policy_snapshot(db, finding.project_id)
    if snap is None or _pol is None:
        raise ApiError(403, "no_policy", "no policy")
    settings = request.app.state.settings
    config = settings.model
    destination = config.destination()
    try:
        _require_policy(
            db,
            finding.project_id,
            now,
            Operation.REQUEST_AI_REPAIR,
            full=True,
            allowed_roots=settings.allowed_roots,
        )
    except ApiError as e:
        # AL-119（G4-F16）: 下書きのあとに許可が取り消された等の拒否も監査に残す
        db.rollback()
        reason = e.message.split(": ", 1)[-1]
        record_send_denial(db, repair, reason, destination, actor=session.actor, now=now)
        raise
    # AL-119（G4-F8・F9）: 隔離が未検証の AI エージェント CLI へは送らない。
    # （G4-F11）端末外の HTTP 提供元で単価 0 なら送らない（設定の読み込みで拒否済みの多重防御）
    refusal = settings.agent_cli_refusal or (PRICE_UNKNOWN if config.price_missing else None)
    if refusal is not None:
        db.rollback()
        record_send_denial(db, repair, refusal, destination, actor=session.actor, now=now)
        raise ApiError(403, "send_not_allowed", f"external send not allowed: {refusal}")
    path = finding_path(db, finding)
    # 承認は draft 時に保存した send_digest と照合する（内容・送信先が変われば承認失効）。
    if body.code_excerpt is None and body.summary is None:
        if destination.provider != "mock":
            raise ApiError(422, "send_content_required", "resend the approved excerpt and summary")
        # mock モデルは rule_id/path のみ使うため、送信入力は finding から再構築する（従来どおり）。
        model_input = build_model_input(finding, "", "", path)
        verify_content = False
    else:
        model_input = build_model_input(finding, body.code_excerpt or "", body.summary or "", path)
        verify_content = True
    policy, project_id = _pol, finding.project_id
    try:
        repair, proposal = send_to_model(
            db,
            repair,
            model=build_model_adapter(
                config,
                agent_cli_accepted=settings.accept_agent_cli_providers,
                agent_cli_isolation_verified=settings.test_only_agent_cli_isolation_verified,
            ),
            model_input=model_input,
            approved_digest=body.approved_digest,
            ai_enabled=snap.ai_enabled,
            limits=lambda: _send_limits(db, project_id, policy, config),
            policy_digest=policy.digest,
            actor=session.actor,
            now=now,
            destination=destination,
            verify_content=verify_content,
        )
    except RepairError as e:
        db.rollback()
        code = {"model_call_failed": 502, "not_draft": 409}.get(e.code, 403)
        raise ApiError(code, e.code, e.message) from e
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
    _require_policy(
        db,
        finding.project_id,
        now,
        Operation.APPLY_REPAIR,
        full=False,
        allowed_roots=request.app.state.settings.allowed_roots,
    )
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
            expires_at=pol.expires_at,  # AL-120: 承認はポリシーより長く生きない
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
    # 判定に使ったテストの結果の根拠: in_process（同じプロセスで動くテスト）/ none（AL-072）/
    # host_judged（ホスト側で判定する再現テスト、AL-073）
    test_basis: str
    # ADR-028: 対象のテストを実行しなかった理由（verify-run のみ）。実行した・手入力の
    # 検証なら None。値: static_not_accepted（静的境界の受け入れなし）/ boundary_not_verified
    # （境界の実測が VERIFIED でない）/ tests_not_accepted（対象のテスト実行の受け入れなし）。
    # テストを実行しなければ結果は unknown（verified にならない）
    tests_not_run: str | None = None


@router.post("/repairs/{repair_id}/verify", status_code=200, response_model=VerifyOut)
def verify_repair(
    repair_id: uuid.UUID,
    body: VerifyRequest,
    request: Request,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> VerifyOut:
    # ADR-016: 呼び出し側が申告した検査・テスト結果で verified にできるため製品では廃止。
    # 検証は verify-run（隔離適用と独立再検査）だけ。試験コードのみ明示的に有効化できる。
    if not request.app.state.settings.test_only_manual_verify:
        raise ApiError(
            404, "manual_verify_removed", "manual verification was removed; use verify-run"
        )
    if body.baseline_run_id == body.candidate_run_id:
        raise ApiError(422, "same_run", "baseline and candidate must be different runs")
    repair = db.get(Repair, repair_id)
    if repair is None:
        raise ApiError(404, "not_found", "repair not found")
    finding = db.get(Finding, repair.finding_id)
    if finding is None:
        raise ApiError(404, "not_found", "finding not found")
    pol = _require_policy(
        db,
        finding.project_id,
        now,
        Operation.VERIFY_REPAIR,
        full=False,
        allowed_roots=request.app.state.settings.allowed_roots,
    )
    if repair.status == RepairStatus.APPROVED.value:
        try:  # AL-120: ポリシーが変わった・期限が過ぎた承認では確認しない
            require_patch_approval(
                db,
                repair,
                policy_digest=pol.digest,
                action="repair.verify",
                actor=session.actor,
                now=now,
            )
        except RepairError as e:
            raise ApiError(409, e.code, e.message) from e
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
        test_basis=verdict.basis.value,
    )


def _default_verify_scanners(
    *, enable_bandit: bool = False, enable_opengrep: bool = False
) -> list[ScannerAdapter]:
    """再検証の既定の静的検査器。検査で Bandit を有効にしているなら再検証にも含める。

    含めないと、Bandit の指摘を対象とする修正で「対象が候補に残っているか」を確かめられず、
    差分で増えた Bandit の指摘も見えない（ADR-017）。Opengrep（ADR-019）も同じ理由で含める。
    """

    from aegis_adapters.gitleaks import GitleaksScanner
    from aegis_adapters.semgrep import SemgrepScanner

    scanners: list[ScannerAdapter] = [SemgrepScanner(), GitleaksScanner()]
    if enable_bandit:
        from aegis_adapters.bandit import BanditScanner

        scanners.append(BanditScanner())
    if enable_opengrep:
        from aegis_adapters.opengrep import OpengrepScanner

        scanners.append(OpengrepScanner())
    return scanners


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
    scanners = state.verify_scanners or _default_verify_scanners(
        enable_bandit=settings.enable_bandit, enable_opengrep=settings.enable_opengrep
    )
    runner = select_test_runner(
        static_boundary=state.static_boundary,
        static_accepted=settings.accept_static_container_boundary,
        test_execution_accepted=settings.accept_target_test_execution,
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
            allowed_roots=settings.allowed_roots,
            actor=session.actor,
            now=now,
            host_judged_repro=settings.accept_host_judged_repro,
            clock=state.clock,  # AL-117: 実行中の停止条件（時間の上限・失効）を実時刻で確かめる
        )
    except RepairError as e:
        db.rollback()
        status = {
            "not_found": 404,
            "verify_not_allowed": 403,
            "not_approved": 409,
            "approval_stale": 409,
        }.get(e.code, 422)
        raise ApiError(status, e.code, e.message) from e
    return VerifyOut(
        id=repair.id,
        status=repair.status,
        result=verdict.result.value,
        reasons=[r.value for r in verdict.reasons],
        test_basis=verdict.basis.value,
        tests_not_run=why_tests_not_run(runner),
    )


def _actual_head(project: Project, allowed_roots: tuple[Path, ...]) -> str | None:
    """登録済みリポジトリの実 HEAD。すり替え・許可ルート外・読み取り失敗は None（fail-closed）。"""

    if not registered_root_intact(project.root_ref, allowed_roots):
        return None
    try:
        return resolve_commit(Path(project.root_ref), "HEAD")
    except GitError:
        return None


class PublishRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_branch: str = Field(min_length=1, max_length=100)
    head_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    publish_approved: bool


@router.post("/repairs/{repair_id}/publish", status_code=202, response_model=RepairOut)
def publish_repair(
    repair_id: uuid.UUID,
    body: PublishRequestBody,
    request: Request,
    session: CurrentSession,
    db: DB,
    now: Now,
) -> RepairOut:
    repair = db.get(Repair, repair_id)
    if repair is None:
        raise ApiError(404, "not_found", "repair not found")
    finding = db.get(Finding, repair.finding_id)
    project = db.get(Project, finding.project_id) if finding else None
    if finding is None or project is None:
        raise ApiError(404, "not_found", "finding not found")
    pol = _require_policy(
        db,
        project.id,
        now,
        Operation.PUBLISH_BRANCH,
        full=False,
        allowed_roots=None,  # ルートの確認は _actual_head（下の record_publish に渡す）が行う
    )
    try:
        record_publish(
            db,
            repair,
            target_branch=body.target_branch,
            head_sha=body.head_sha,
            publish_approved=body.publish_approved,
            actor=session.actor,
            now=now,
            actual_head=_actual_head(project, request.app.state.settings.allowed_roots),
            policy_digest=pol.digest,
        )
    except RepairError as e:
        db.rollback()
        code = 422 if e.code in ("publish_denied", "not_verified") else 409
        raise ApiError(code, e.code, e.message) from e
    db.commit()
    return RepairOut(id=repair.id, status=repair.status, rationale=repair.rationale)


# --- 修正の一覧と確認結果の表示（AL-046 / ADR-011, ADR-020） --------------------------------


class RepairFindingOut(BaseModel):
    id: uuid.UUID
    headline: str
    category_label: str
    source: str
    source_name: str | None


class RepairSummaryOut(BaseModel):
    id: uuid.UUID
    status: str
    created_at: datetime
    finding: RepairFindingOut
    # 最新の確認結果（pass / fail / unknown）。未確認は None
    verification_result: str | None
    verified_at: datetime | None


class RepairListOut(BaseModel):
    items: list[RepairSummaryOut]
    next_cursor: str | None


class ReproOut(BaseModel):
    used: bool
    baseline: str | None
    candidate: str | None
    baseline_label: str | None
    candidate_label: str | None


class ReasonOut(BaseModel):
    code: str
    text: str
    action: str
    known: bool


class VerificationExplanationOut(BaseModel):
    headline: str
    lead: str
    next_action: str
    steps: list[str]
    reasons: list[ReasonOut]
    repro_expectation: str | None
    # 判定の根拠の注記（AL-072 / ADR-026 推奨 3）。テストの結果を使っていない・記録なしは None
    test_basis_note: str | None


class VerificationDetailOut(BaseModel):
    repair_id: uuid.UUID
    repair_status: str
    verification_id: uuid.UUID
    result: str
    reasons: list[str]
    created_at: datetime
    repair_created_at: datetime
    baseline_run_id: uuid.UUID
    candidate_run_id: uuid.UUID
    repro: ReproOut
    # 判定に使ったテストの結果の根拠（in_process / host_judged / none）。記録の無い古い確認は None
    test_basis: str | None
    finding: RepairFindingOut
    explanation: VerificationExplanationOut


def _finding_out(finding: Finding, request: Request) -> RepairFindingOut:
    exp = render_for_finding(finding, request.app.state.explanations)
    source, source_name = finding_source(finding)
    return RepairFindingOut(
        id=finding.id,
        headline=exp.headline,
        category_label=exp.category_label,
        source=source,
        source_name=source_name,
    )


def _latest_verification(db: DB, repair_id: uuid.UUID) -> Verification | None:
    return db.scalars(
        select(Verification)
        .where(Verification.repair_id == repair_id)
        .order_by(Verification.created_at.desc(), Verification.id.desc())
        .limit(1)
    ).first()


@router.get("/projects/{project_id}/repairs", response_model=RepairListOut)
def list_repairs(
    project_id: uuid.UUID,
    request: Request,
    session: CurrentSession,
    db: DB,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> RepairListOut:
    q = (
        select(Repair, Finding)
        .join(Finding, Finding.id == Repair.finding_id)
        .where(Finding.project_id == project_id)
        .order_by(Repair.created_at.desc(), Repair.id)
        .limit(limit + 1)
    )
    if cursor:
        ts, rid = decode_cursor(cursor)
        q = q.where(or_(Repair.created_at < ts, and_(Repair.created_at == ts, Repair.id > rid)))
    rows = [(row[0], row[1]) for row in db.execute(q)]
    items: list[RepairSummaryOut] = []
    for repair, finding in rows[:limit]:
        ver = _latest_verification(db, repair.id)
        items.append(
            RepairSummaryOut(
                id=repair.id,
                status=repair.status,
                created_at=repair.created_at,
                finding=_finding_out(finding, request),
                verification_result=ver.result if ver else None,
                verified_at=ver.created_at if ver else None,
            )
        )
    last = rows[limit - 1][0] if len(rows) > limit else None
    nxt = encode_cursor(last.created_at, last.id) if last is not None else None
    return RepairListOut(items=items, next_cursor=nxt)


def _repro_outcomes(db: DB, repair_id: uuid.UUID, at: datetime) -> tuple[str, str] | None:
    """同じ確認で記録した再現テストの結果（監査 ``repair.repro_tests`` の種類だけ）。

    再現テストの内容・出力は保存していない（verify_worker._audit_repro）。確認の記録と同じ時刻の
    監査だけを見る（別の回の結果を混ぜない）。値は既知の 3 種以外を unknown に丸める。
    """

    event = db.scalars(
        select(AuditEvent)
        .where(
            AuditEvent.action == "repair.repro_tests",
            AuditEvent.entity_type == "repair",
            AuditEvent.entity_id == str(repair_id),
            AuditEvent.timestamp == at,
        )
        .order_by(AuditEvent.id)
    ).first()
    if event is None:
        return None
    try:
        meta = json.loads(event.metadata_redacted)
    except ValueError:
        meta = {}
    known = {o.value for o in TestOutcome}

    def norm(v: object) -> str:
        return v if isinstance(v, str) and v in known else TestOutcome.UNKNOWN.value

    return norm(meta.get("baseline")), norm(meta.get("candidate"))


def _test_basis(db: DB, repair_id: uuid.UUID, at: datetime) -> str | None:
    """同じ確認で記録した判定の根拠（監査 ``repair.verify`` の ``test_basis``、AL-072）。

    確認の記録と同じ時刻の監査だけを見る（``_repro_outcomes`` と同じ）。記録が無い・既知の値以外は
    None（推測で埋めない）。同じ時刻に複数あれば、注記を出す側を in_process → host_judged の
    順に優先する。
    """

    events = db.scalars(
        select(AuditEvent)
        .where(
            AuditEvent.action == "repair.verify",
            AuditEvent.entity_type == "repair",
            AuditEvent.entity_id == str(repair_id),
            AuditEvent.timestamp == at,
        )
        .order_by(AuditEvent.id)
    ).all()
    known = {b.value for b in ResultBasis}
    found: set[str] = set()
    for event in events:
        try:
            meta = json.loads(event.metadata_redacted)
        except ValueError:
            continue
        value = meta.get("test_basis") if isinstance(meta, dict) else None
        if isinstance(value, str) and value in known:
            found.add(value)
    for preferred in (ResultBasis.IN_PROCESS, ResultBasis.HOST_JUDGED):
        if preferred.value in found:
            return preferred.value
    return found.pop() if found else None


@router.get("/repairs/{repair_id}/verification", response_model=VerificationDetailOut)
def get_verification(
    repair_id: uuid.UUID, request: Request, session: CurrentSession, db: DB
) -> VerificationDetailOut:
    """最新の確認結果を、平易な説明（ADR-011 の 4 層）と開発者向けの詳細つきで返す。

    差分・修正案の本文・コード片・指摘の要約・パスは返さない（表示に要らない）。
    """

    texts: VerificationTexts | None = request.app.state.verification_texts
    if texts is None:
        raise ApiError(503, "texts_unavailable", "verification texts are not installed")
    repair = db.get(Repair, repair_id)
    if repair is None:
        raise ApiError(404, "not_found", "repair not found")
    finding = db.get(Finding, repair.finding_id)
    if finding is None:
        raise ApiError(404, "not_found", "finding not found")
    ver = _latest_verification(db, repair.id)
    if ver is None:
        raise ApiError(404, "not_verified", "this repair has not been verified yet")
    codes = [c for c in (ver.reason or "").split(",") if c]
    if ver.result not in {r.value for r in VerificationResult}:
        result = VerificationResult.UNKNOWN.value  # 想定外の値は成功に見せない
    else:
        result = ver.result
    repro = _repro_outcomes(db, repair.id, ver.created_at)
    basis = _test_basis(db, repair.id, ver.created_at)
    steps = [texts.steps["isolate"], texts.steps["scan"], texts.steps["tests"]]
    if repro is not None:
        steps.append(texts.steps["repro"])
    steps.append(texts.steps["compare"])
    rt = texts.result(result)
    return VerificationDetailOut(
        repair_id=repair.id,
        repair_status=repair.status,
        verification_id=ver.id,
        result=result,
        reasons=codes,
        created_at=ver.created_at,
        repair_created_at=repair.created_at,
        baseline_run_id=ver.baseline_run_id,
        candidate_run_id=ver.candidate_run_id,
        repro=ReproOut(
            used=repro is not None,
            baseline=repro[0] if repro else None,
            candidate=repro[1] if repro else None,
            baseline_label=texts.outcome(repro[0]) if repro else None,
            candidate_label=texts.outcome(repro[1]) if repro else None,
        ),
        test_basis=basis,
        finding=_finding_out(finding, request),
        explanation=VerificationExplanationOut(
            headline=rt.headline,
            lead=rt.lead,
            next_action=rt.next_action,
            steps=steps,
            reasons=[
                ReasonOut(code=r.code, text=r.text, action=r.action, known=r.known)
                for r in (texts.reason(c) for c in codes)
            ],
            repro_expectation=texts.repro_expectation if repro is not None else None,
            test_basis_note=texts.basis_note(basis),
        ),
    )
