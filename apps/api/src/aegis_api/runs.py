"""Run の生成・遷移・停止・孤児清掃（AL-008 / NFR03, NFR04, T13, T17, T24）。

- 生成は idempotency_key で重複防止（同じキーの再送は既存 run を返す）。
- 状態遷移は aegis_core.runmachine で検証し、終端は DB トリガーでも保護（AL-004）。
- 状態更新と監査は同一トランザクション。
- 起動時に ACTIVE のまま残った run を failed にし清掃を促す。
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis_core.runmachine import ACTIVE, check_transition, is_terminal, orphan_terminal_status
from aegis_core.states import AuditOutcome, RunStatus, RunTrigger

from .db.audit import record_audit
from .db.models import Run


class RunConflict(Exception):
    pass


class IdempotencyConflict(Exception):
    """同じ idempotency_key が別のプロジェクト・コミットの run に使われている。"""


def _same_request(run: Run, project_id: uuid.UUID, commit_sha: str) -> Run:
    # 別の対象の run を「既存の結果」として返さない（レッドチーム: 他プロジェクトの
    # 完了済み run を、キーの再利用で自プロジェクトの run に見せかけられた）
    if run.project_id != project_id or run.commit_sha != commit_sha:
        raise IdempotencyConflict("idempotency key already used for a different run")
    return run


def create_run(
    db: Session,
    *,
    project_id: uuid.UUID,
    policy_id: uuid.UUID,
    commit_sha: str,
    trigger: RunTrigger,
    idempotency_key: str,
    actor: str,
    now: datetime,
) -> tuple[Run, bool]:
    """run を作る。idempotency_key が既存なら既存 run を返す。戻り値 (run, created)。"""

    existing = db.scalar(select(Run).where(Run.idempotency_key == idempotency_key))
    if existing is not None:
        return _same_request(existing, project_id, commit_sha), False
    run = Run(
        project_id=project_id,
        policy_id=policy_id,
        commit_sha=commit_sha,
        trigger=trigger.value,
        status=RunStatus.QUEUED.value,
        idempotency_key=idempotency_key,
        created_at=now,
    )
    db.add(run)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        again = db.scalar(select(Run).where(Run.idempotency_key == idempotency_key))
        if again is None:
            raise
        return _same_request(again, project_id, commit_sha), False
    record_audit(
        db,
        actor=actor,
        action="run.create",
        entity_type="run",
        entity_id=str(run.id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
        metadata={"idempotency_key": idempotency_key},
    )
    return run, True


def transition(
    db: Session,
    run: Run,
    dst: RunStatus,
    *,
    actor: str,
    now: datetime,
    error_code: str | None = None,
) -> None:
    """検証付きで run を遷移させ、監査を残す。終端化で ended_at を設定。"""

    src = RunStatus(run.status)
    check_transition(src, dst)  # 不正・終端からの遷移は例外
    run.status = dst.value
    if src is RunStatus.QUEUED and dst is RunStatus.POLICY_CHECK:
        run.started_at = now
    if dst is RunStatus.RUNNING and run.started_at is None:
        run.started_at = now
    if is_terminal(dst):
        run.ended_at = now
        if error_code is not None:
            run.error_code = error_code
    outcome = AuditOutcome.ERROR if dst is RunStatus.FAILED else AuditOutcome.SUCCESS
    record_audit(
        db,
        actor=actor,
        action="run.transition",
        entity_type="run",
        entity_id=str(run.id),
        outcome=outcome,
        at=now,
        metadata={"from": src.value, "to": dst.value, "error_code": error_code},
    )


def reap_orphans(db: Session, *, actor: str, now: datetime) -> list[uuid.UUID]:
    """起動時の清掃: ACTIVE のまま残った run を failed にする（NFR03, T24）。

    孤児は正常な前進遷移の経路外なので、状態機械を介さず直接終端化する。
    """

    active = [RunStatus(s).value for s in ACTIVE]
    orphans = list(db.scalars(select(Run).where(Run.status.in_(active))))
    reaped: list[uuid.UUID] = []
    target = orphan_terminal_status()
    for run in orphans:
        run.status = target.value
        run.ended_at = now
        run.error_code = "orphaned_on_restart"
        record_audit(
            db,
            actor=actor,
            action="run.reap",
            entity_type="run",
            entity_id=str(run.id),
            outcome=AuditOutcome.ERROR,
            at=now,
            metadata={"reason": "orphaned_on_restart"},
        )
        reaped.append(run.id)
    return reaped


def cancel(db: Session, run: Run, *, actor: str, now: datetime, reason: str) -> None:
    if is_terminal(RunStatus(run.status)):
        raise RunConflict("run already terminal")
    transition(db, run, RunStatus.CANCELED, actor=actor, now=now, error_code=reason)
