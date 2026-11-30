"""修正案（AI）の下書き・送信承認・記録（AL-019 / FR10, NFR05, NFR06）。

- 修正案は「確認済みの指摘」に対してのみ作れる。
- AI へ送る前に送信内容プレビューを人間が承認（内容ダイジェストに紐付く）。
- 承認・予算・AI 有効を check_send_approval で判定してから model.propose を呼ぶ。
- モデル出力は未信頼データとして再マスクし、差分テキストのみを保存（実行しない）。
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime
from decimal import Decimal
from pathlib import Path

from sqlalchemy.orm import Session

from aegis_adapters.model import (
    BudgetExceeded,
    ModelAdapter,
    ModelInput,
    ModelProposal,
    assert_proposal_safe,
    check_send_approval,
)
from aegis_core.patching import PatchRejected, validate_patch
from aegis_core.states import AuditOutcome, FindingStatus, ModelRunStatus, RepairStatus
from aegis_core.verification import Verdict, VerificationInput, verify

from .db.audit import record_audit
from .db.models import Artifact, Finding, ModelRun, Repair


class RepairError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def build_model_input(finding: Finding, code_excerpt: str, summary: str) -> ModelInput:
    return ModelInput(
        finding_summary=summary,
        code_excerpt=code_excerpt,
        relative_path=finding.explanation_rule_id or "",
        rule_id=finding.explanation_rule_id or "",
    )


def create_draft(
    db: Session,
    finding: Finding,
    *,
    base_sha: str,
    model_input: ModelInput,
    actor: str,
    now: datetime,
) -> Repair:
    if finding.status != FindingStatus.CONFIRMED.value:
        raise RepairError("not_confirmed", "repair can only be requested for confirmed findings")
    repair = Repair(
        finding_id=finding.id,
        base_sha=base_sha,
        status=RepairStatus.DRAFT.value,
        model_ref=None,
        send_digest=model_input.digest(),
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
        metadata={"send_digest": model_input.digest()},
    )
    return repair


def send_to_model(
    db: Session,
    repair: Repair,
    *,
    model: ModelAdapter,
    model_input: ModelInput,
    approved_digest: str,
    ai_enabled: bool,
    budget_remaining: Decimal | None,
    actor: str,
    now: datetime,
) -> tuple[Repair, ModelProposal]:
    """送信承認を検証してから model.propose を呼び、提案を保存する。差分は戻り値で返す。"""

    budget_micros = int(budget_remaining * 1_000_000) if budget_remaining is not None else None
    estimate = model.estimate_cost_micros(model_input)
    try:
        check_send_approval(
            repair.send_digest or "",
            approved_digest,
            ai_enabled=ai_enabled,
            budget_remaining_micros=budget_micros,
            estimated_cost_micros=estimate,
        )
    except BudgetExceeded as e:
        record_audit(
            db,
            actor=actor,
            action="repair.send",
            entity_type="repair",
            entity_id=str(repair.id),
            outcome=AuditOutcome.DENIED,
            at=now,
            metadata={"reason": str(e)},
        )
        db.commit()
        raise RepairError("send_not_allowed", f"external send not allowed: {e}") from e

    proposal = assert_proposal_safe(model.propose(model_input))
    repair.rationale = proposal.rationale
    repair.model_ref = proposal.usage.model
    repair.status = RepairStatus.AWAITING_APPROVAL.value
    db.add(
        ModelRun(
            repair_id=repair.id,
            provider=proposal.usage.provider,
            model=proposal.usage.model,
            input_tokens=proposal.usage.input_tokens,
            output_tokens=proposal.usage.output_tokens,
            cost_estimate_micros=proposal.usage.cost_micros,
            status=ModelRunStatus.SUCCEEDED.value,
            created_at=now,
        )
    )
    record_audit(
        db,
        actor=actor,
        action="repair.send",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
        metadata={"model": proposal.usage.model, "cost_micros": proposal.usage.cost_micros},
    )
    # 差分の永続化（artifacts への保存と patch_digest）は AL-020。ここでは提案を戻り値で返す。
    return repair, proposal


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
) -> Repair:
    """差分を検証し、承認を対象コミット・差分ハッシュ・ポリシー版に紐付ける（AL-020）。

    artifacts_dir が与えられたら、承認した差分本文を成果物として保存し（AL-038）、
    適用ワーカーが patch_digest と照合して使えるようにする。

    - 禁止パス・サイズ上限・テスト弱体化・リネーム/追加削除を拒否（validate_patch）。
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
    repair.patch_digest = summary.digest
    if artifacts_dir is not None:
        repair.patch_artifact_id = store_patch_artifact(db, artifacts_dir, diff_text, now).id
    repair.status = RepairStatus.APPROVED.value
    db.add(
        Approval(
            repair_id=repair.id,
            kind="patch",
            actor=actor,
            subject_digest=summary.digest,
            policy_digest=policy_digest,
            created_at=now,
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
    verdict = verify(vin)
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
    if verdict.result is VerificationResult.PASS:
        repair.status = RepairStatus.VERIFIED.value
        outcome = AuditOutcome.SUCCESS
    else:
        repair.status = RepairStatus.REJECTED.value
        outcome = AuditOutcome.ERROR
    record_audit(
        db,
        actor=actor,
        action="repair.verify",
        entity_type="repair",
        entity_id=str(repair.id),
        outcome=outcome,
        at=now,
        metadata={"result": verdict.result.value, "reasons": [r.value for r in verdict.reasons]},
    )
    return repair, verdict


def record_publish(
    db: Session,
    repair: Repair,
    *,
    target_branch: str,
    head_sha: str,
    publish_approved: bool,
    actor: str,
    now: datetime,
) -> Repair:
    """公開（ブランチ/PR）の判定と記録（AL-022）。main 禁止・検証済み・SHA一致のみ。

    実際の push/PR 作成は公開アダプター（権限分離）が行う。ここは判定・状態遷移・監査。
    """

    from aegis_core.publishing import PublishRequest, evaluate_publish

    from .db.models import Approval

    if repair.status not in (RepairStatus.VERIFIED.value, RepairStatus.AWAITING_PUBLISH.value):
        raise RepairError("not_verified", "repair must be verified before publishing")
    decision = evaluate_publish(
        PublishRequest(
            repair_verified=repair.status
            in (RepairStatus.VERIFIED.value, RepairStatus.AWAITING_PUBLISH.value),
            target_branch=target_branch,
            base_sha=repair.base_sha,
            head_sha=head_sha,
            publish_approved=publish_approved,
        )
    )
    if not decision.allowed:
        record_audit(
            db,
            actor=actor,
            action="repair.publish",
            entity_type="repair",
            entity_id=str(repair.id),
            outcome=AuditOutcome.DENIED,
            at=now,
            metadata={"reasons": [r.value for r in decision.reasons], "branch": target_branch},
        )
        db.commit()
        raise RepairError("publish_denied", ", ".join(r.value for r in decision.reasons))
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
    repair.status = RepairStatus.PUBLISHED.value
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


PATCH_CONTENT_TYPE = "patch/unified-diff"


def store_patch_artifact(
    db: Session, artifacts_dir: Path, diff_text: str, now: datetime
) -> Artifact:
    """承認済み差分の本文を artifacts/patches/<sha256>.diff に保存し、Artifact 行を返す（AL-038）。

    同一内容は同じファイル・同じ行を再利用する（sha256 一意）。
    """

    from sqlalchemy import select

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
