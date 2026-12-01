"""保存期限と復旧（AL-027 / NFR11, NFR03, T20, T24）。

- ログ 30 日、要約 90 日を既定とし、期限超過の成果物（artifacts）を削除する。
- 監査ログは追記専用（削除不可）のため、保存期限の対象外（NFR07 と両立。ADR-010）。
- バックアップ: 停止時に DB の整合性を確認して暗号化先へ複製（本体は worker/運用、ここは
  整合性確認と期限判定のロジック）。
- 復元テストはリリース前に実施（AL-031）。
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from aegis_core.states import AuditOutcome

from .db.audit import record_audit
from .db.models import Artifact

DEFAULT_LOG_RETENTION = timedelta(days=30)
DEFAULT_SUMMARY_RETENTION = timedelta(days=90)


def integrity_ok(db: Session) -> bool:
    """SQLite の整合性と外部キーを確認（バックアップ前後に実行）。"""

    ok = db.execute(text("PRAGMA integrity_check")).scalar() == "ok"
    fk = db.execute(text("PRAGMA foreign_key_check")).fetchall()
    return ok and not fk


def expired_artifacts(db: Session, now: datetime) -> list[Artifact]:
    return list(
        db.scalars(
            select(Artifact).where(Artifact.expires_at.is_not(None), Artifact.expires_at <= now)
        )
    )


def purge_expired_artifacts(db: Session, *, now: datetime, actor: str = "system") -> int:
    """期限切れの成果物レコードを削除する（実ファイル削除は呼び出し側）。

    参照中（scanner_runs 等が指す）の artifact は外部キー RESTRICT で守られるため、
    参照が残るものはスキップし、孤立したもののみ削除する。
    """

    count = 0
    for art in expired_artifacts(db, now):
        if _is_referenced(db, art.id):
            continue
        db.delete(art)
        count += 1
    if count:
        record_audit(
            db,
            actor=actor,
            action="retention.purge",
            entity_type="artifact",
            entity_id=None,
            outcome=AuditOutcome.SUCCESS,
            at=now,
            metadata={"deleted": count},
        )
    return count


def _is_referenced(db: Session, artifact_id: uuid.UUID) -> bool:
    from .db.models import ControlCheck, Repair, ScannerRun

    checks = (
        select(func.count()).select_from(ScannerRun).where(ScannerRun.artifact_id == artifact_id),
        select(func.count()).select_from(Repair).where(Repair.patch_artifact_id == artifact_id),
        select(func.count())
        .select_from(ControlCheck)
        .where(ControlCheck.evidence_artifact_id == artifact_id),
    )
    return any((db.scalar(q) or 0) > 0 for q in checks)


def set_artifact_expiry(
    db: Session,
    *,
    now: datetime,
    log_retention: timedelta = DEFAULT_LOG_RETENTION,
    summary_retention: timedelta = DEFAULT_SUMMARY_RETENTION,
) -> None:
    """成果物に既定の保存期限を設定する（content_type で区別）。"""

    for art in db.scalars(select(Artifact).where(Artifact.expires_at.is_(None))):
        ttl = summary_retention if "report" in art.content_type else log_retention
        art.expires_at = art.created_at + ttl
