"""Run の生成・遷移・停止・孤児清掃（AL-008 / NFR03, NFR04, T13, T17, T24）。

- 生成は idempotency_key で重複防止（同じキーの再送は既存 run を返す）。
- 状態遷移は aegis_core.runmachine で検証し、終端は DB トリガーでも保護（AL-004）。
- 状態更新と監査は同一トランザクション。
- 遷移は比較交換（DB 上の状態が想定どおりのときだけ更新。AL-117 / G2-F8）。競合に負けたら
  RunConflict。
- 孤児清掃（AL-117 / G2-F5）: 実行を始めた run（policy_check・running・normalizing）のうち、
  ワーカーの生存の印（run_leases）が期限切れ・無いものだけを failed にする。生きているワーカーの
  run と、まだ始まっていない queued の run は倒さない。serve とワーカーの起動時・ワーカーの
  巡回ごとに呼ぶ。
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from sqlalchemy import exists, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from aegis_core.runmachine import ACTIVE, check_transition, is_terminal, orphan_terminal_status
from aegis_core.states import AuditOutcome, RunStatus, RunTrigger

from .db.audit import record_audit
from .db.models import Run, RunLease

# ワーカーの生存の印の期限。ワーカーは HEARTBEAT_INTERVAL ごとに印を更新する（lifecycle.RunWatch）。
# 期限は間隔より十分長くし、一時的な遅れ（DB の書き込み待ち等）で生きている run を倒さない。
LEASE_TTL = timedelta(seconds=120)
HEARTBEAT_INTERVAL = 10.0

# 実行を始めた（ワーカーが取り出した）状態。queued は含めない
STARTED: frozenset[RunStatus] = ACTIVE - {RunStatus.QUEUED}

# 実行中の停止条件（AL-117 / T17）で止めた run の error_code
STOP_TIMEOUT = "max_runtime_exceeded"  # 実行時間の上限（ポリシーの max_runtime_sec）
STOP_POLICY = "stopped_by_policy"  # ポリシーの失効・取消、境界・登録の喪失など（理由は監査）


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
    """検証付きで run を遷移させ、監査を残す。終端化で ended_at を設定。

    比較交換: DB 上の状態が run.status（読み込んだときの状態）のままのときだけ更新する。
    他者（ワーカー・孤児清掃）が先に状態を変えていたら RunConflict（監査も残さない）。
    """

    src = RunStatus(run.status)
    check_transition(src, dst)  # 不正・終端からの遷移は例外
    values: dict[str, object] = {"status": dst.value}
    if src is RunStatus.QUEUED and dst is RunStatus.POLICY_CHECK:
        values["started_at"] = now
    if dst is RunStatus.RUNNING and run.started_at is None:
        values["started_at"] = now
    if is_terminal(dst):
        started = values.get("started_at", run.started_at)
        # 時計の巻き戻りがあっても ended_at >= started_at（CHECK 制約）を保つ
        values["ended_at"] = max(now, started) if isinstance(started, datetime) else now
        if error_code is not None:
            values["error_code"] = error_code
    res = db.execute(
        update(Run)
        .where(Run.id == run.id, Run.status == src.value)
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    if getattr(res, "rowcount", 0) != 1:
        raise RunConflict("run state changed concurrently")
    # 上の UPDATE で DB は更新済み。ORM の変更として二重に書かないよう確定済みの値として扱う
    for key, value in values.items():
        set_committed_value(run, key, value)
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


def heartbeat(db: Session, run_id: uuid.UUID, worker_id: str, *, now: datetime) -> RunStatus | None:
    """ワーカーの生存の印を更新し、run の現在の状態を返す（run が無ければ None）。

    印は自分（worker_id）が持つ実行中の run だけを更新する（commit は呼び出し側）。
    """

    db.execute(
        update(RunLease)
        .where(
            RunLease.run_id == run_id,
            RunLease.worker_id == worker_id,
            exists().where(Run.id == run_id, Run.status.in_([s.value for s in STARTED])),
        )
        .values(heartbeat_at=now)
        .execution_options(synchronize_session=False)
    )
    status = db.scalar(select(Run.status).where(Run.id == run_id))
    return RunStatus(status) if status is not None else None


def reap_orphans(
    db: Session, *, actor: str, now: datetime, lease_ttl: timedelta = LEASE_TTL
) -> list[uuid.UUID]:
    """孤児 run を failed にする（NFR03, T24）。commit は呼び出し側。

    対象は実行を始めた run（policy_check・running・normalizing）のうち、ワーカーの生存の印が
    `lease_ttl` より古い・無いものだけ。queued（まだ始まっていない run）と、生きているワーカーが
    印を更新し続けている run は倒さない（AL-117 / G2-F5）。
    印の時刻が `now + lease_ttl` より未来のもの（時計が後ろへ跳んだ後に落ちたワーカーの印など）も
    期限切れとみなす。未来の印を新しいとみなすと、その時刻まで run が実行中のまま残り、
    バックアップも拒否され続ける（AL-101 再レビュー R2-N2）。
    孤児は正常な前進遷移の経路外なので、状態機械を介さず直接終端化する。更新は比較交換で、
    選んだ後に印が更新された・状態が変わった run は倒さない。
    """

    cutoff = now - lease_ttl
    horizon = now + lease_ttl
    started = [s.value for s in STARTED]
    fresh = exists().where(
        RunLease.run_id == Run.id,
        RunLease.heartbeat_at >= cutoff,
        RunLease.heartbeat_at <= horizon,
    )
    rows = db.execute(
        select(Run.id, Run.status, Run.started_at, RunLease.heartbeat_at)
        .outerjoin(RunLease, RunLease.run_id == Run.id)
        .where(
            Run.status.in_(started),
            or_(
                RunLease.heartbeat_at.is_(None),
                RunLease.heartbeat_at < cutoff,
                RunLease.heartbeat_at > horizon,
            ),
        )
        .order_by(Run.created_at, Run.id)
    ).all()
    reaped: list[uuid.UUID] = []
    target = orphan_terminal_status()
    for run_id, status, started_at, last_seen in rows:
        res = db.execute(
            update(Run)
            .where(Run.id == run_id, Run.status == status, ~fresh)
            .values(
                status=target.value,
                ended_at=max(now, started_at) if started_at is not None else now,
                error_code="orphaned_on_restart",
            )
            .execution_options(synchronize_session=False)
        )
        if getattr(res, "rowcount", 0) != 1:
            continue
        record_audit(
            db,
            actor=actor,
            action="run.reap",
            entity_type="run",
            entity_id=str(run_id),
            outcome=AuditOutcome.ERROR,
            at=now,
            metadata={
                "reason": "orphaned_on_restart",
                "from": status,
                "lease": _lease_state(last_seen, horizon),
            },
        )
        reaped.append(run_id)
    # 他の ORM オブジェクトに古い状態が残らないようにする
    db.expire_all()
    return reaped


def _lease_state(last_seen: datetime | None, horizon: datetime) -> str:
    if last_seen is None:
        return "missing"
    return "future" if last_seen > horizon else "expired"


def cancel(db: Session, run: Run, *, actor: str, now: datetime, reason: str) -> None:
    """run を取り消す。終端済み・競合に負け続けたら RunConflict（API は 409）。

    読み込み後にワーカーが状態を進めていた（queued → policy_check 等）場合は、最新の状態を
    読み直して取り消し直す（監査の from は実際の遷移元になる）。
    """

    for _ in range(3):
        if is_terminal(RunStatus(run.status)):
            raise RunConflict("run already terminal")
        try:
            transition(db, run, RunStatus.CANCELED, actor=actor, now=now, error_code=reason)
            return
        except RunConflict:
            db.refresh(run)
    raise RunConflict("run state changed concurrently")
