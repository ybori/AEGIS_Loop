"""修正案（AI）の下書き・送信承認・記録（AL-019 / FR10, NFR05, NFR06）。

- 修正案は「確認済みの指摘」に対してのみ作れる。
- AI へ送る前に送信内容プレビューを人間が承認（内容ダイジェストに紐付く）。
- 承認・予算・AI 有効を check_send_approval で判定してから model.propose を呼ぶ。
- モデル出力は未信頼データとして再マスクし、差分テキストのみを保存（実行しない）。
- 実モデル（AL-043 / ADR-015）では、承認ダイジェストに送信先を含め、送信時に送る内容を再構築して
  draft 時の承認と一致することを確かめる。予算は同一プロジェクトの累計使用額を差し引いて判定する。
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Final

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from aegis_adapters.model import (
    BudgetExceeded,
    ModelAdapter,
    ModelInput,
    ModelProposal,
    ModelUsage,
    assert_proposal_safe,
    check_send_approval,
)
from aegis_adapters.model_factory import send_digest
from aegis_adapters.model_remote import ModelCallFailed, ModelDestination
from aegis_core.patching import PatchRejected, validate_patch
from aegis_core.redaction import diff_contains_secret
from aegis_core.states import AuditOutcome, FindingStatus, ModelRunStatus, RepairStatus
from aegis_core.verification import Verdict, VerificationInput, verify

from .db.audit import Scalar, record_audit
from .db.models import (
    Artifact,
    Finding,
    ModelRun,
    Observation,
    Policy,
    Repair,
    Run,
    SendApproval,
)

# AL-119（G4-F10）: 下書き（送信プレビュー）を作ってから承認して送るまでの期限。過ぎたら
# 下書きを作り直し、プレビューを確認し直す
SEND_APPROVAL_TTL: Final = timedelta(minutes=30)
SEND_APPROVAL_USED: Final = "send_approval_used"
SEND_APPROVAL_EXPIRED: Final = "send_approval_expired"


class RepairError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def claim_status(
    db: Session, repair: Repair, src: tuple[str, ...], dst: str, *, code: str, message: str
) -> None:
    """repair の状態を src → dst へ原子的に進める（比較して交換）。

    同じ承認・検証・公開を並行して二重に送られても、遷移できるのは 1 件だけにする
    （レッドチーム: 並行二重承認で承認行が複数作られた）。
    """

    res = db.execute(
        update(Repair)
        .where(Repair.id == repair.id, Repair.status.in_(src))
        .values(status=dst)
        .execution_options(synchronize_session=False)
    )
    if res.rowcount != 1:  # type: ignore[attr-defined]
        raise RepairError(code, message)
    set_committed_value(repair, "status", dst)


def spent_ai_cost_micros(db: Session, project_id: uuid.UUID, policy: Policy) -> int:
    """現在のポリシー版の作成以降に、このプロジェクトで使った AI 費用（見積もり）の合計。

    予算は「ポリシー版ごとの上限」とし、送信のたびに使用済み分を差し引く
    （レッドチーム: 予算が累積されず、上限内の送信を無制限に繰り返せた）。
    """

    total = db.scalar(
        select(func.coalesce(func.sum(ModelRun.cost_estimate_micros), 0))
        .join(Repair, Repair.id == ModelRun.repair_id)
        .join(Finding, Finding.id == Repair.finding_id)
        .where(Finding.project_id == project_id, ModelRun.created_at >= policy.created_at)
    )
    return int(total or 0)


def ai_calls_used(
    db: Session, project_id: uuid.UUID, policy: Policy, providers: frozenset[str]
) -> int:
    """現在のポリシー版の作成以降に、このプロジェクトで providers へ行った呼び出しの回数（AL-050）。

    失敗した呼び出し（起動前の失敗も含む）も数える（回数を実際より少なく数えない方向）。
    """

    total = db.scalar(
        select(func.count(ModelRun.id))
        .join(Repair, Repair.id == ModelRun.repair_id)
        .join(Finding, Finding.id == Repair.finding_id)
        .where(
            Finding.project_id == project_id,
            ModelRun.created_at >= policy.created_at,
            ModelRun.provider.in_(sorted(providers)),
        )
    )
    return int(total or 0)


def build_model_input(
    finding: Finding, code_excerpt: str, summary: str, relative_path: str | None = None
) -> ModelInput:
    """送信入力を組み立てる。relative_path は観測（Observation）の相対パス。無ければ従来どおり。"""

    return ModelInput(
        finding_summary=summary,
        code_excerpt=code_excerpt,
        relative_path=relative_path or finding.explanation_rule_id or "",
        rule_id=finding.explanation_rule_id or "",
    )


def finding_path(db: Session, finding: Finding) -> str | None:
    """指摘の最初の観測の相対パス（DB 制約で相対パスのみ）。"""

    from sqlalchemy import select

    return db.scalar(
        select(Observation.relative_path)
        .where(Observation.finding_id == finding.id)
        .order_by(Observation.observed_at, Observation.relative_path)
        .limit(1)
    )


def create_draft(
    db: Session,
    finding: Finding,
    *,
    base_sha: str,
    model_input: ModelInput,
    actor: str,
    now: datetime,
    destination: ModelDestination | None = None,
) -> Repair:
    if finding.status != FindingStatus.CONFIRMED.value:
        raise RepairError("not_confirmed", "repair can only be requested for confirmed findings")
    digest = (
        send_digest(model_input, destination) if destination is not None else model_input.digest()
    )
    repair = Repair(
        finding_id=finding.id,
        base_sha=base_sha,
        status=RepairStatus.DRAFT.value,
        model_ref=None,
        send_digest=digest,
        created_at=now,
    )
    db.add(repair)
    db.flush()
    record_audit(
        db,
        actor=actor,
        action="repair.draft",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
        metadata=_draft_metadata(digest, destination),
    )
    return repair


def _draft_metadata(
    digest: str, destination: ModelDestination | None
) -> dict[str, Scalar | list[Scalar]]:
    meta: dict[str, Scalar | list[Scalar]] = {"send_digest": digest}
    meta.update(_destination_metadata(destination))
    return meta


def _destination_metadata(destination: ModelDestination | None) -> dict[str, Scalar]:
    """監査に残す送信先（秘密は含まない）。mock は従来どおり何も足さない。"""

    if destination is None or destination.provider == "mock":
        return {}
    meta: dict[str, Scalar] = {
        "provider": destination.provider,
        "host": destination.host,
        "model": destination.model,
        "data_location": destination.data_location,
    }
    if destination.endpoint:  # AL-119 / G4-F15: HTTP は接続先の全体
        meta["endpoint"] = destination.endpoint
    return meta


@dataclass(frozen=True)
class SendLimits:
    """送信の可否に使う予算（NFR05）。呼ぶたびに、その時点の DB から数え直した値を返す。

    budget_remaining: 金額の残り（通貨単位、None は予算なし）。
    calls_required / calls_remaining / call_units: AI エージェント CLI の回数予算（AL-050）。
    """

    budget_remaining: Decimal | None
    calls_required: bool = False
    calls_remaining: int | None = None
    call_units: int = 1


def record_send_denial(
    db: Session,
    repair: Repair,
    reason: str,
    destination: ModelDestination | None,
    *,
    actor: str,
    now: datetime,
) -> None:
    """送信の拒否を監査に残して確定する（AL-119 / G4-F16: 拒否はすべて記録する）。"""

    record_audit(
        db,
        actor=actor,
        action="repair.send",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=AuditOutcome.DENIED,
        at=now,
        metadata={"reason": reason, **_destination_metadata(destination)},
    )
    db.commit()


def _check_limits(
    limits: SendLimits,
    expected: str,
    approved_digest: str,
    *,
    ai_enabled: bool,
    estimate: int,
) -> None:
    budget = limits.budget_remaining
    check_send_approval(
        expected,
        approved_digest,
        ai_enabled=ai_enabled,
        budget_remaining_micros=int(budget * 1_000_000) if budget is not None else None,
        estimated_cost_micros=estimate,
        calls_required=limits.calls_required,
        calls_remaining=limits.calls_remaining,
        call_units=limits.call_units,
    )


def _approval_used(db: Session, repair: Repair) -> bool:
    return (
        db.scalar(select(func.count(SendApproval.id)).where(SendApproval.repair_id == repair.id))
        or 0
    ) > 0


def send_to_model(
    db: Session,
    repair: Repair,
    *,
    model: ModelAdapter,
    model_input: ModelInput,
    approved_digest: str,
    ai_enabled: bool,
    limits: Callable[[], SendLimits],
    policy_digest: str,
    actor: str,
    now: datetime,
    destination: ModelDestination | None = None,
    verify_content: bool = False,
) -> tuple[Repair, ModelProposal]:
    """送信承認を検証してから model.propose を呼び、提案を保存する。差分は戻り値で返す。

    verify_content=True のとき、送る内容（model_input）と送信先から再計算したダイジェストが
    draft 時の send_digest と一致しなければ送らない（実モデルでは必須。AL-043）。
    呼び出しが失敗したら提案なしで ModelRun(failed) を記録し、RepairError("model_call_failed")。

    AL-119（AL-101 G4-F10・F14）:
    - 承認は 1 回だけ使える。送るときに SendApproval（操作者・プレビューのダイジェスト・
      ポリシー版・期限）を記録し、同じ下書きの 2 回目の送信（失敗のあとの再送を含む）は
      ``send_approval_used`` で拒否する。再送には新しい下書き（プレビューの確認と承認）が要る。
    - 下書き（プレビュー）の作成から SEND_APPROVAL_TTL を過ぎた承認は ``send_approval_expired``。
    - 予算は書き込みロック（下書き → 承認待ちの遷移）を取ったあとに数え直し、承認の記録と同じ
      トランザクションで見積もり額の ModelRun(pending) を予約してから送る。並行して送っても、
      予約が数えられるため予算を超えない。
    """

    if repair.status != RepairStatus.DRAFT.value:
        raise RepairError("not_draft", "repair has already been sent")
    estimate = model.estimate_cost_micros(model_input)
    expected = repair.send_digest or ""
    content_ok = True
    if verify_content:
        current = (
            send_digest(model_input, destination)
            if destination is not None
            else model_input.digest()
        )
        content_ok = current == expected
    expires_at = repair.created_at + SEND_APPROVAL_TTL
    try:
        if not content_ok:
            raise BudgetExceeded("send_approval_mismatch")
        _check_limits(limits(), expected, approved_digest, ai_enabled=ai_enabled, estimate=estimate)
        if now >= expires_at:
            raise BudgetExceeded(SEND_APPROVAL_EXPIRED)
        if _approval_used(db, repair):
            raise BudgetExceeded(SEND_APPROVAL_USED)
    except BudgetExceeded as e:
        record_send_denial(db, repair, str(e), destination, actor=actor, now=now)
        raise RepairError("send_not_allowed", f"external send not allowed: {e}") from e

    # 送信は下書きからの 1 回だけ（承認済み・検証済み・公開済みの repair を送り直して
    # awaiting_approval へ巻き戻せないようにする）。この更新で書き込みロックを取る
    claim_status(
        db,
        repair,
        (RepairStatus.DRAFT.value,),
        RepairStatus.AWAITING_APPROVAL.value,
        code="not_draft",
        message="repair has already been sent",
    )
    try:
        # G4-F14: ロックを取ったあとに数え直す（並行する送信の予約を含む）
        _check_limits(limits(), expected, approved_digest, ai_enabled=ai_enabled, estimate=estimate)
    except BudgetExceeded as e:
        db.rollback()  # 遷移を取り消す（下書きのまま。承認は使っていない）
        record_send_denial(db, repair, str(e), destination, actor=actor, now=now)
        raise RepairError("send_not_allowed", f"external send not allowed: {e}") from e
    provider = destination.provider if destination is not None else "unknown"
    model_name = destination.model if destination is not None else "unknown"
    db.add(
        SendApproval(
            repair_id=repair.id,
            actor=actor,
            subject_digest=approved_digest,
            policy_digest=policy_digest,
            provider=provider,
            model=model_name,
            created_at=now,
            expires_at=expires_at,
        )
    )
    run = ModelRun(
        repair_id=repair.id,
        provider=provider,
        model=model_name,
        input_tokens=0,
        output_tokens=0,
        cost_estimate_micros=estimate,  # 予約（上限側の見積もり）。結果で置き換える
        status=ModelRunStatus.PENDING.value,
        created_at=now,
    )
    db.add(run)
    # 承認の使用と予約を確定してから送る（送信の間は書き込みロックを持たない）
    db.commit()

    try:
        proposal = assert_proposal_safe(model.propose(model_input))
    except ModelCallFailed as e:
        repair.status = RepairStatus.DRAFT.value  # 失敗したら下書きに戻す（AL-043。承認は使用済み）
        _record_failed_call(db, repair, run, e, estimate, destination, actor=actor, now=now)
        db.commit()
        raise RepairError("model_call_failed", f"model call failed: {e.code}") from e
    except Exception:
        # 想定外の失敗も、送った可能性があるものとして見積もりを計上し、下書きに戻してから伝える
        db.rollback()
        repair.status = RepairStatus.DRAFT.value
        err = ModelCallFailed("adapter_error", sent=True)
        _record_failed_call(db, repair, run, err, estimate, destination, actor=actor, now=now)
        db.commit()
        raise
    repair.rationale = proposal.rationale
    repair.model_ref = proposal.usage.model
    run.provider = proposal.usage.provider
    run.model = proposal.usage.model
    run.input_tokens = proposal.usage.input_tokens
    run.output_tokens = proposal.usage.output_tokens
    run.cost_estimate_micros = proposal.usage.cost_micros
    run.status = ModelRunStatus.SUCCEEDED.value
    record_audit(
        db,
        actor=actor,
        action="repair.send",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
        metadata={
            "model": proposal.usage.model,
            "cost_micros": proposal.usage.cost_micros,
            **_destination_metadata(destination),
            **_cli_usage_metadata(proposal.usage),
        },
    )
    # 差分の永続化（artifacts への保存と patch_digest）は AL-020。ここでは提案を戻り値で返す。
    return repair, proposal


def _cli_usage_metadata(usage: ModelUsage) -> dict[str, Scalar]:
    """CLI が報告した所要時間・ターン数・報告費用（記録のみ。予算判定には使わない。AL-050）。"""

    meta: dict[str, Scalar] = {}
    if usage.duration_ms is not None:
        meta["duration_ms"] = usage.duration_ms
    if usage.num_turns is not None:
        meta["num_turns"] = usage.num_turns
    if usage.reported_cost_usd is not None:
        meta["reported_cost_usd"] = usage.reported_cost_usd
    return meta


def _record_failed_call(
    db: Session,
    repair: Repair,
    run: ModelRun,
    err: ModelCallFailed,
    estimate: int,
    destination: ModelDestination | None,
    *,
    actor: str,
    now: datetime,
) -> None:
    """失敗した呼び出しを記録する（予約した ModelRun を failed にする）。

    repair は draft に戻る（提案なし。承認は使用済み）。

    使用額: 応答に使用量があればその値。要求を送出した可能性があれば見積もり（上限側）を計上し、
    送出していなければ 0。予算を実際より少なく数えない方向に倒す（NFR05）。
    """

    if err.usage is not None:
        tokens_in, tokens_out, cost = (
            err.usage.input_tokens,
            err.usage.output_tokens,
            err.usage.cost_micros,
        )
    else:
        tokens_in, tokens_out, cost = 0, 0, (estimate if err.sent else 0)
    run.input_tokens = tokens_in
    run.output_tokens = tokens_out
    run.cost_estimate_micros = cost
    run.status = ModelRunStatus.FAILED.value
    db.add(run)
    record_audit(
        db,
        actor=actor,
        action="repair.send",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=AuditOutcome.ERROR,
        at=now,
        metadata={"reason": err.code, "cost_micros": cost, **_destination_metadata(destination)},
    )


def approve_patch(
    db: Session,
    repair: Repair,
    *,
    diff_text: str,
    base_sha: str,
    policy_digest: str,
    actor: str,
    now: datetime,
    artifacts_dir: Path | None = None,
    expires_at: datetime | None = None,
) -> Repair:
    """差分を検証し、承認を対象コミット・差分ハッシュ・ポリシー版に紐付ける（AL-020）。

    expires_at は承認の期限（AL-120: 承認時のポリシーの期限を渡し、承認がポリシーより長く
    生きないようにする）。適用・確認・公開の前に `require_patch_approval` が読む。

    artifacts_dir が与えられたら、承認した差分本文を成果物として保存し（AL-038）、
    適用ワーカーが patch_digest と照合して使えるようにする。

    - 禁止パス・サイズ上限・テスト弱体化・リネーム/追加削除を拒否（validate_patch）。
    - 秘密らしい値（マスクの規則が伏せる部分）を含む差分は拒否する（AL-118 / G4-F3）。承認した差分は
      原文のまま成果物に保存し、適用でもそのまま使うため、伏せて保存することはできない。
    - 対象コミットが repair.base_sha と一致しなければ拒否（SHA 変更で失効）。
    - 承認済みになったら verifying へ進める準備（独立再検証は AL-021）。
    """

    from .db.models import Approval

    if repair.status != RepairStatus.AWAITING_APPROVAL.value:
        raise RepairError("not_awaiting_approval", "repair is not awaiting approval")
    if base_sha != repair.base_sha:
        raise RepairError("sha_mismatch", "base commit changed; approval invalid")
    try:
        summary = validate_patch(diff_text)
        _reject_secret_diff(diff_text)
    except PatchRejected as e:
        record_audit(
            db,
            actor=actor,
            action="repair.approve",
            entity_type="repair",
            entity_id=str(repair.id),
            outcome=AuditOutcome.DENIED,
            at=now,
            metadata={"reason": e.code},
        )
        db.commit()
        raise RepairError(e.code, e.message) from e
    claim_status(
        db,
        repair,
        (RepairStatus.AWAITING_APPROVAL.value,),
        RepairStatus.APPROVED.value,
        code="not_awaiting_approval",
        message="repair is not awaiting approval",
    )
    repair.patch_digest = summary.digest
    if artifacts_dir is not None:
        repair.patch_artifact_id = store_patch_artifact(db, artifacts_dir, diff_text, now).id
    db.add(
        Approval(
            repair_id=repair.id,
            kind="patch",
            actor=actor,
            subject_digest=summary.digest,
            policy_digest=policy_digest,
            created_at=now,
            expires_at=expires_at,
        )
    )
    record_audit(
        db,
        actor=actor,
        action="repair.approve",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
        metadata={
            "patch_digest": summary.digest,
            "files": list(summary.files),
            "changed_lines": summary.added_lines + summary.removed_lines,
        },
    )
    return repair


def require_patch_approval(
    db: Session,
    repair: Repair,
    *,
    policy_digest: str | None,
    action: str,
    actor: str,
    now: datetime,
) -> None:
    """差分の承認がまだ有効かを確かめる（AL-120 / G5-F3、02-design §4「変更で承認失効」）。

    適用（verify-run）・確認・公開の前に呼ぶ。承認（kind=patch のうち最新）が無い・承認した差分の
    ダイジェストが repair の差分と違う・承認時のポリシーのダイジェストが今のポリシーと違う
    （ポリシーが変わった）・承認の期限が過ぎた、のどれかなら監査に denied と理由を残して拒否する
    （`approval_stale`）。repair の状態は変えない（承認し直すには修正案を作り直す）。
    """

    from .db.models import Approval

    approval = db.scalars(
        select(Approval)
        .where(Approval.repair_id == repair.id, Approval.kind == "patch")
        .order_by(Approval.created_at.desc())
        .limit(1)
    ).first()
    reason: str | None = None
    if (
        approval is None
        or repair.patch_digest is None
        or approval.subject_digest != repair.patch_digest
    ):
        reason = "approval_missing"
    elif policy_digest is None or approval.policy_digest != policy_digest:
        reason = "approval_policy_changed"
    elif approval.expires_at is not None and approval.expires_at <= now:
        reason = "approval_expired"
    if reason is None:
        return
    record_audit(
        db,
        actor=actor,
        action=action,
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=AuditOutcome.DENIED,
        at=now,
        metadata={"reason": reason},
    )
    db.commit()
    raise RepairError("approval_stale", f"patch approval is no longer valid: {reason}")


def record_verification(
    db: Session,
    repair: Repair,
    *,
    baseline_run_id: uuid.UUID,
    candidate_run_id: uuid.UUID,
    vin: VerificationInput,
    actor: str,
    now: datetime,
) -> tuple[Repair, Verdict]:
    """独立再検証の結果を記録し、repair を verified/rejected へ進める（AL-021）。

    pass のときだけ verified。fail/unknown では verified/resolved にしない（FR11）。
    """

    from aegis_core.states import VerificationResult

    from .db.models import Verification

    if repair.status != RepairStatus.APPROVED.value:
        raise RepairError("not_approved", "repair must be approved before verification")
    _check_verification_runs(db, repair, baseline_run_id, candidate_run_id, vin)
    verdict = verify(vin)
    dst = (
        RepairStatus.VERIFIED.value
        if verdict.result is VerificationResult.PASS
        else RepairStatus.REJECTED.value
    )
    claim_status(
        db,
        repair,
        (RepairStatus.APPROVED.value,),
        dst,
        code="not_approved",
        message="repair must be approved before verification",
    )
    db.add(
        Verification(
            repair_id=repair.id,
            baseline_run_id=baseline_run_id,
            candidate_run_id=candidate_run_id,
            test_manifest_digest=vin.candidate.test_manifest_digest,
            result=verdict.result.value,
            reason=",".join(r.value for r in verdict.reasons)[:1000],
            created_at=now,
        )
    )
    outcome = (
        AuditOutcome.SUCCESS if verdict.result is VerificationResult.PASS else AuditOutcome.ERROR
    )
    record_audit(
        db,
        actor=actor,
        action="repair.verify",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=outcome,
        at=now,
        metadata={
            "result": verdict.result.value,
            "reasons": [r.value for r in verdict.reasons],
            # 判定に使ったテストの結果の根拠（AL-072 / ADR-026 推奨 3）。監査は追記専用
            "test_basis": verdict.basis.value,
        },
    )
    return repair, verdict


_COMPLETED_RUN = "completed"


def _check_verification_runs(
    db: Session,
    repair: Repair,
    baseline_run_id: uuid.UUID,
    candidate_run_id: uuid.UUID,
    vin: VerificationInput,
) -> None:
    """手入力の検証結果（AL-021 の旧エンドポイント）を、実在する run と突き合わせる。

    レッドチーム: 存在しない run・別プロジェクトの run・未実行（queued）の run を
    「検査成功」と申告するだけで verified にできた。
    - 両 run は実在し、repair の指摘と同じプロジェクトであること
    - 元 run は承認時のコミット（repair.base_sha）を検査したものであること
    - 「検査成功」と申告する側の run は completed であること（失敗の申告は安全側なので受け付ける）
    """

    finding = db.get(Finding, repair.finding_id)
    base = db.get(Run, baseline_run_id)
    cand = db.get(Run, candidate_run_id)
    if finding is None or base is None or cand is None:
        raise RepairError("run_not_found", "baseline or candidate run not found")
    if base.project_id != finding.project_id or cand.project_id != finding.project_id:
        raise RepairError("run_mismatch", "runs must belong to the repair's project")
    if base.commit_sha != repair.base_sha:
        raise RepairError("run_mismatch", "baseline run must scan the approved commit")
    for run, claimed in ((base, vin.baseline.scan_succeeded), (cand, vin.candidate.scan_succeeded)):
        if claimed and run.status != _COMPLETED_RUN:
            raise RepairError("run_not_completed", "a run reported as succeeded is not completed")


def record_publish(
    db: Session,
    repair: Repair,
    *,
    target_branch: str,
    head_sha: str,
    publish_approved: bool,
    actor: str,
    now: datetime,
    actual_head: str | None,
    policy_digest: str | None,
) -> Repair:
    """公開（ブランチ/PR）の判定と記録（AL-022）。main 禁止・検証済み・SHA一致のみ。

    policy_digest は今のポリシーのダイジェスト。差分の承認が今も有効でなければ拒否する（AL-120）。

    実際の push/PR 作成は公開アダプター（権限分離）が行う。ここは判定・状態遷移・監査。
    """

    from aegis_core.publishing import (
        PublishDecision,
        PublishReason,
        PublishRequest,
        evaluate_publish,
    )

    from .db.models import Approval

    if repair.status not in (RepairStatus.VERIFIED.value, RepairStatus.AWAITING_PUBLISH.value):
        raise RepairError("not_verified", "repair must be verified before publishing")
    require_patch_approval(
        db, repair, policy_digest=policy_digest, action="repair.publish", actor=actor, now=now
    )
    # 申告された head_sha だけでなく、対象リポジトリの実際の HEAD とも照合する
    # （レッドチーム: 申告値を承認時 SHA にするだけで「HEAD 一致」を通過できた）。
    # 実 HEAD が読めなければ空として扱い、不正 SHA で拒否する（fail-closed）。
    decision = evaluate_publish(
        PublishRequest(
            repair_verified=repair.status
            in (RepairStatus.VERIFIED.value, RepairStatus.AWAITING_PUBLISH.value),
            target_branch=target_branch,
            base_sha=repair.base_sha,
            head_sha=actual_head or "",
            publish_approved=publish_approved,
        )
    )
    if decision.allowed and head_sha != actual_head:
        decision = PublishDecision(False, (PublishReason.SHA_MISMATCH,))
    if not decision.allowed:
        record_audit(
            db,
            actor=actor,
            action="repair.publish",
            entity_type="repair",
            entity_id=str(repair.id),
            outcome=AuditOutcome.DENIED,
            at=now,
            metadata={
                "reasons": [r.value for r in decision.reasons],
                "branch": _printable(target_branch),
            },
        )
        db.commit()
        raise RepairError("publish_denied", ", ".join(r.value for r in decision.reasons))
    claim_status(
        db,
        repair,
        (RepairStatus.VERIFIED.value, RepairStatus.AWAITING_PUBLISH.value),
        RepairStatus.PUBLISHED.value,
        code="not_verified",
        message="repair must be verified before publishing",
    )
    db.add(
        Approval(
            repair_id=repair.id,
            kind="publish",
            actor=actor,
            subject_digest=repair.patch_digest or ("0" * 64),
            policy_digest="0" * 64,
            created_at=now,
        )
    )
    record_audit(
        db,
        actor=actor,
        action="repair.publish",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
        metadata={"branch": target_branch},
    )
    return repair


def _printable(value: str) -> str:
    """監査に残す利用者入力から制御文字を除く（ログ・画面での行偽装を防ぐ）。"""

    return "".join(c if c.isprintable() else "?" for c in value)[:200]


PATCH_CONTENT_TYPE = "patch/unified-diff"
DIFF_CONTAINS_SECRET = "diff_contains_secret"  # noqa: S105  (拒否の理由の名前)


def _reject_secret_diff(diff_text: str) -> None:
    """秘密らしい値を含む差分を拒否する（AL-118 / AL-101 G4-F3、FR06「秘密値を保存せず」）。

    判定はマスクと同じ規則（redact_text が何かを伏せるか）に、保守的な行の判定を加えたもの
    （``diff_contains_secret``。再々レビュー N1: 差分の行に秘密らしい名前と値（リテラル）が同じ行・
    次の行にあれば、値が秘密かどうかを問わず拒否する）。長さで切り詰めずに全体を調べる。
    秘密を消す修正（``-API_KEY = "…"``）も拒否される。その秘密は漏れたものとして無効にし、
    差分の外で取り除く（理由は固定の文字列で返し、差分の中身は返さない・記録しない）。
    """

    if diff_contains_secret(diff_text):
        raise PatchRejected(
            DIFF_CONTAINS_SECRET,
            "patch contains secret-like content; rotate the secret and remove it outside AEGIS",
        )


def store_patch_artifact(
    db: Session, artifacts_dir: Path, diff_text: str, now: datetime
) -> Artifact:
    """承認済み差分の本文を artifacts/patches/<sha256>.diff に保存し、Artifact 行を返す（AL-038）。

    同一内容は同じファイル・同じ行を再利用する（sha256 一意）。
    """

    from sqlalchemy import select

    # 多重防御（AL-118）: 秘密らしい値を含む本文は書き出さない（approve_patch が先に拒否する。
    # 同じ保守的な判定を使う）
    if diff_contains_secret(diff_text):
        raise RepairError(DIFF_CONTAINS_SECRET, "patch contains secret-like content; not stored")
    data = diff_text.encode("utf-8")
    sha = hashlib.sha256(data).hexdigest()
    existing = db.scalar(select(Artifact).where(Artifact.sha256 == sha))
    if existing is not None:
        return existing
    rel = f"patches/{sha}.diff"
    target = artifacts_dir / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    art = Artifact(
        sha256=sha, content_type=PATCH_CONTENT_TYPE, bytes=len(data), safe_path=rel, created_at=now
    )
    db.add(art)
    db.flush()
    return art


def load_patch_text(db: Session, artifacts_dir: Path, repair: Repair) -> str:
    """保存済みの承認差分を読み、承認時の patch_digest と一致することを確認して返す。"""

    from aegis_core.patching import patch_digest

    if repair.patch_artifact_id is None or repair.patch_digest is None:
        raise RepairError("no_patch", "approved patch text is not stored")
    art = db.get(Artifact, repair.patch_artifact_id)
    if art is None:
        raise RepairError("no_patch", "patch artifact missing")
    data = (artifacts_dir / art.safe_path).read_bytes()
    if hashlib.sha256(data).hexdigest() != art.sha256:
        raise RepairError("patch_tampered", "stored patch does not match its sha256")
    text = data.decode("utf-8")
    if patch_digest(text) != repair.patch_digest:
        raise RepairError("patch_tampered", "stored patch does not match the approved digest")
    return text
