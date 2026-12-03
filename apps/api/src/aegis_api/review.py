"""指摘レビュー（AL-017 / FR09, T09）。

- 確認済み / 誤検出 / リスク受容の判定。理由は必須、リスク受容は期限も必須。
- 許可された遷移のみ（aegis_core.states.FINDING_DECISION_TRANSITIONS）。
- 期限切れのリスク受容は reviewed に戻す（再確認）。
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_core.redaction import redact_text
from aegis_core.states import (
    DECISIONS_REQUIRING_REASON,
    FINDING_DECISION_TRANSITIONS,
    AuditOutcome,
    FindingStatus,
)

from .db.audit import record_audit
from .db.models import Finding


class ReviewError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def decide(
    db: Session,
    finding: Finding,
    *,
    decision: FindingStatus,
    reason: str,
    actor: str,
    now: datetime,
    expiry: datetime | None = None,
) -> Finding:
    src = FindingStatus(finding.status)
    allowed = FINDING_DECISION_TRANSITIONS.get(src, frozenset())
    if decision not in allowed:
        raise ReviewError("invalid_decision", f"cannot move {src.value} -> {decision.value}")
    if decision in DECISIONS_REQUIRING_REASON and not reason.strip():
        raise ReviewError("reason_required", "a reason is required")
    if decision is FindingStatus.ACCEPTED_RISK:
        if expiry is None or expiry.utcoffset() is None:
            raise ReviewError("expiry_required", "accepted risk requires a UTC expiry")
        if expiry <= now:
            raise ReviewError("expiry_in_past", "expiry must be in the future")
        finding.risk_expires_at = expiry.astimezone(UTC)  # DB は UTC のみ（以前は 500）
    else:
        finding.risk_expires_at = None
    finding.status = decision.value
    # AL-118（G4-F6）: 理由は利用者が書く自由な文。秘密らしい値を伏せてから保存する
    # （切り詰めは伏せた後。切り詰めで秘密の一部だけが残って規則に当たらなくなるのを防ぐ）
    finding.decision_reason = redact_text(reason.strip())[:1000]
    finding.decided_by = actor
    finding.decided_at = now
    record_audit(
        db,
        actor=actor,
        action="finding.decide",
        entity_type="finding",
        entity_id=str(finding.id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
        metadata={"decision": decision.value, "from": src.value},
    )
    return finding


def expire_accepted_risks(db: Session, *, now: datetime, actor: str = "system") -> list[uuid.UUID]:
    """期限切れのリスク受容を reviewed に戻す（FR09, T09）。"""

    rows = db.scalars(
        select(Finding).where(
            Finding.status == FindingStatus.ACCEPTED_RISK.value,
            Finding.risk_expires_at.is_not(None),
            Finding.risk_expires_at <= now,
        )
    )
    changed: list[uuid.UUID] = []
    for f in rows:
        f.status = FindingStatus.REVIEWED.value
        f.risk_expires_at = None
        record_audit(
            db,
            actor=actor,
            action="finding.risk_expired",
            entity_type="finding",
            entity_id=str(f.id),
            outcome=AuditOutcome.SUCCESS,
            at=now,
            metadata={"reason": "accepted_risk_expired"},
        )
        changed.append(f.id)
    return changed
