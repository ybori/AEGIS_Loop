"""AL-027 / T20, T24: 保存期限削除・整合性確認・参照中は削除しない・監査は残す。"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Artifact, AuditEvent, ScannerRun
from aegis_api.retention import (
    integrity_ok,
    purge_expired_artifacts,
    set_artifact_expiry,
)
from tests.api_support import make_harness

pytestmark = pytest.mark.safety

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
SHA64 = "a" * 64


@pytest.fixture
def db_ctx(tmp_path: Path) -> Iterator[tuple[object, object]]:  # type: ignore[type-arg]
    for h in make_harness(tmp_path):
        engine = make_engine(h.settings.db_path)
        yield h, engine
        engine.dispose()
        break


def _artifact(
    sha: str, created: datetime, expires: datetime | None, ctype: str = "log"
) -> Artifact:
    return Artifact(
        sha256=sha,
        content_type=ctype,
        bytes=10,
        safe_path=f"a/{sha[:8]}.bin",
        created_at=created,
        expires_at=expires,
    )


def test_integrity_ok(db_ctx) -> None:  # type: ignore[no-untyped-def]
    _h, engine = db_ctx
    with make_session_factory(engine)() as db:
        assert integrity_ok(db)


def test_set_expiry_by_type(db_ctx) -> None:  # type: ignore[no-untyped-def]
    _h, engine = db_ctx
    with make_session_factory(engine)() as db:
        db.add(_artifact("a" * 64, NOW, None, "log"))
        db.add(_artifact("b" * 64, NOW, None, "report/json"))
        db.flush()
        set_artifact_expiry(db, now=NOW)
        arts = {a.content_type: a for a in db.scalars(select(Artifact))}
        assert arts["log"].expires_at == NOW + timedelta(days=30)
        assert arts["report/json"].expires_at == NOW + timedelta(days=90)


def test_purge_deletes_expired_unreferenced(db_ctx) -> None:  # type: ignore[no-untyped-def]
    _h, engine = db_ctx
    with make_session_factory(engine)() as db:
        db.add(_artifact("c" * 64, NOW - timedelta(days=40), NOW - timedelta(days=10)))
        db.add(_artifact("d" * 64, NOW, NOW + timedelta(days=10)))  # 未期限
        db.commit()
        deleted = purge_expired_artifacts(db, now=NOW)
        db.commit()
        assert deleted == 1
        assert db.scalar(select(func.count()).select_from(Artifact)) == 1


def test_referenced_artifact_not_purged(db_ctx) -> None:  # type: ignore[no-untyped-def]
    _h, engine = db_ctx
    with make_session_factory(engine)() as db:
        # run とプロジェクトを最低限作って scanner_run から artifact を参照させる
        from aegis_api.db.models import Policy, Project, Run

        p = Project(name="n", root_ref="r", status="active", created_at=NOW)
        db.add(p)
        db.flush()
        pol = Policy(
            project_id=p.id,
            version=1,
            allowed_profile="x",
            expires_at=NOW + timedelta(days=1),
            digest=SHA64,
            created_at=NOW,
        )
        db.add(pol)
        db.flush()
        run = Run(
            project_id=p.id,
            policy_id=pol.id,
            commit_sha="a" * 40,
            trigger="manual",
            status="queued",
            idempotency_key="k" * 8,
            created_at=NOW,
        )
        db.add(run)
        db.flush()
        art = _artifact("e" * 64, NOW - timedelta(days=40), NOW - timedelta(days=10))
        db.add(art)
        db.flush()
        db.add(ScannerRun(run_id=run.id, scanner="semgrep", status="success", artifact_id=art.id))
        db.commit()
        deleted = purge_expired_artifacts(db, now=NOW)
        db.commit()
        assert deleted == 0  # 参照中なので削除しない
        assert db.scalar(select(func.count()).select_from(Artifact)) == 1


def test_audit_events_not_deleted_by_retention(db_ctx) -> None:  # type: ignore[no-untyped-def]
    _h, engine = db_ctx
    with make_session_factory(engine)() as db:
        db.add(_artifact("f" * 64, NOW - timedelta(days=40), NOW - timedelta(days=10)))
        db.commit()
        purge_expired_artifacts(db, now=NOW)
        db.commit()
        # purge の監査は残る（監査は削除対象外）
        assert db.scalar(select(func.count()).select_from(AuditEvent)) >= 1
