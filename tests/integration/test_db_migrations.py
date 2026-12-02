"""AL-004: DB とマイグレーション（T20 の整合性部分、NFR03, NFR07）。

受入基準: 空 DB への適用と再実行で整合性が維持される。
"""

import json
import sqlite3
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.orm import Session

from aegis_api.db.audit import record_audit
from aegis_api.db.engine import make_engine
from aegis_api.db.migrate import downgrade, upgrade
from aegis_api.db.models import AuditEvent, Base, Finding, Policy, Project, Run
from aegis_core.states import AuditOutcome, RunStatus

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
SHA40 = "a" * 40
SHA64 = "b" * 64
EXPECTED_TABLES = {
    "projects",
    "policies",
    "runs",
    "scanner_runs",
    "findings",
    "observations",
    "repairs",
    "approvals",
    "verifications",
    "schedules",
    "audit_events",
    "artifacts",
    "model_runs",
    "control_checks",
}


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    p = tmp_path / "aegis.sqlite"
    upgrade(p)
    return p


@pytest.fixture
def engine(db_path: Path) -> Iterator[Engine]:
    e = make_engine(db_path)
    yield e
    e.dispose()


def _schema(path: Path) -> list[tuple[str, str, str]]:
    con = sqlite3.connect(path)
    try:
        rows = con.execute(
            "SELECT type, name, sql FROM sqlite_master "
            "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
        ).fetchall()
    finally:
        con.close()
    # テーブル再作成（batch）で制約の並び順が変わるため、行単位で並べ替えて比較する
    return [(t, n, "\n".join(sorted((s or "").replace(",", "").splitlines()))) for t, n, s in rows]


def _project(s: Session) -> Project:
    p = Project(name="sample", root_ref=f"fixtures/{uuid.uuid4()}", created_at=NOW)
    s.add(p)
    s.flush()
    return p


def _policy(s: Session, project: Project, version: int = 1) -> Policy:
    pol = Policy(
        project_id=project.id,
        version=version,
        allowed_profile="fastapi-static-v1",
        expires_at=NOW + timedelta(days=1),
        digest=SHA64,
        created_at=NOW,
    )
    s.add(pol)
    s.flush()
    return pol


def _run(s: Session, project: Project, policy: Policy, key: str = "idem-0001") -> Run:
    r = Run(
        project_id=project.id,
        policy_id=policy.id,
        commit_sha=SHA40,
        trigger="manual",
        idempotency_key=key,
        created_at=NOW,
    )
    s.add(r)
    s.flush()
    return r


# --- 適用・再実行 ---------------------------------------------------------------


def test_empty_db_upgrade_creates_all_tables(db_path: Path) -> None:
    names = {n for t, n, _ in _schema(db_path) if t == "table"}
    assert names >= EXPECTED_TABLES
    assert "alembic_version" in names


def test_upgrade_rerun_is_noop(db_path: Path) -> None:
    before = _schema(db_path)
    upgrade(db_path)
    assert _schema(db_path) == before


def test_downgrade_then_upgrade_reproduces_schema(db_path: Path, tmp_path: Path) -> None:
    before = _schema(db_path)
    downgrade(db_path, "base")
    assert {n for t, n, _ in _schema(db_path) if t == "table"} == {"alembic_version"}
    upgrade(db_path)
    assert _schema(db_path) == before


def test_models_match_migration(engine: Engine) -> None:
    # モデルとマイグレーションに差分がない（未生成の変更がない）
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []


def test_integrity_and_fk_check_clean_after_upgrade(engine: Engine) -> None:
    with engine.connect() as conn:
        assert conn.execute(text("PRAGMA integrity_check")).scalar() == "ok"
        assert conn.execute(text("PRAGMA foreign_key_check")).fetchall() == []


def test_connection_pragmas(engine: Engine) -> None:
    with engine.connect() as conn:
        assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1
        assert conn.execute(text("PRAGMA journal_mode")).scalar() == "wal"


def test_all_foreign_keys_restrict_delete(engine: Engine) -> None:
    insp = inspect(engine)
    fks = [fk for t in EXPECTED_TABLES for fk in insp.get_foreign_keys(t)]
    assert fks
    assert all(fk["options"].get("ondelete") == "RESTRICT" for fk in fks)


# --- 制約 ------------------------------------------------------------------------


def test_foreign_key_enforced(engine: Engine) -> None:
    with Session(engine) as s:
        s.add(
            Policy(
                project_id=uuid.uuid4(),
                version=1,
                allowed_profile="p",
                expires_at=NOW,
                digest=SHA64,
                created_at=NOW,
            )
        )
        with pytest.raises(IntegrityError):
            s.flush()


def test_project_delete_restricted_while_referenced(engine: Engine) -> None:
    with Session(engine) as s:
        p = _project(s)
        _policy(s, p)
        s.commit()
        s.delete(p)
        with pytest.raises(IntegrityError):
            s.flush()


def test_policy_version_unique_per_project(engine: Engine) -> None:
    with Session(engine) as s:
        p = _project(s)
        _policy(s, p, 1)
        with pytest.raises(IntegrityError):
            _policy(s, p, 1)


def test_run_idempotency_key_unique(engine: Engine) -> None:
    with Session(engine) as s:
        p = _project(s)
        pol = _policy(s, p)
        _run(s, p, pol, "idem-dup-01")
        with pytest.raises(IntegrityError):
            _run(s, p, pol, "idem-dup-01")


def test_finding_fingerprint_unique_per_project(engine: Engine) -> None:
    with Session(engine) as s:
        p = _project(s)
        for _ in range(2):
            s.add(
                Finding(
                    project_id=p.id,
                    fingerprint=SHA64,
                    category="sast",
                    first_seen=NOW,
                    last_seen=NOW,
                )
            )
        with pytest.raises(IntegrityError):
            s.flush()


@pytest.mark.parametrize(
    ("sql", "params"),
    [
        ("UPDATE runs SET status = 'done'", {}),
        ("UPDATE runs SET trigger = 'webhook'", {}),
        ("UPDATE runs SET commit_sha = 'main'", {}),
        ("UPDATE runs SET commit_sha = :v", {"v": "A" * 40}),
        ("UPDATE runs SET idempotency_key = 'x'", {}),
        ("UPDATE policies SET digest = 'zz'", {}),
        ("UPDATE policies SET max_runtime_sec = 0", {}),
        ("UPDATE policies SET max_ai_cost_micros = -1", {}),
        ("UPDATE policies SET allowed_operations = 'not json'", {}),
        ("UPDATE projects SET status = 'deleted'", {}),
        ("UPDATE projects SET name = ''", {}),
    ],
)
def test_check_constraints(engine: Engine, sql: str, params: dict[str, str]) -> None:
    with Session(engine) as s:
        p = _project(s)
        _run(s, p, _policy(s, p))
        s.commit()
        with pytest.raises(IntegrityError):
            s.execute(text(sql), params)


@pytest.mark.safety  # AL-067: 対象外のパス（絶対・親への移動）を DB が拒否する
@pytest.mark.parametrize(
    "path",
    ["/etc/passwd", "../x", "a/../b", "a/..", "..", "a\\b", ""],
)
def test_observation_path_must_be_relative(engine: Engine, path: str) -> None:
    with engine.begin() as conn:
        pid, fid, rid, srid, polid = (uuid.uuid4().hex for _ in range(5))
        ts = "2026-11-30T12:00:00.000000Z"
        conn.execute(
            text(
                "INSERT INTO projects (id,name,root_ref,status,created_at) "
                "VALUES (:i,'n',:r,'active',:t)"
            ),
            {"i": pid, "r": pid, "t": ts},
        )
        conn.execute(
            text(
                "INSERT INTO policies (id,project_id,version,allowed_profile,allowed_operations,"
                "expires_at,max_runtime_sec,ai_enabled,digest,created_at) "
                "VALUES (:i,:p,1,'x','[]',:t,1800,0,:d,:t)"
            ),
            {"i": polid, "p": pid, "t": ts, "d": SHA64},
        )
        conn.execute(
            text(
                "INSERT INTO runs (id,project_id,policy_id,commit_sha,trigger,status,"
                "idempotency_key,created_at) VALUES (:i,:p,:pol,:c,'manual','queued','key-0001',:t)"
            ),
            {"i": rid, "p": pid, "pol": polid, "c": SHA40, "t": ts},
        )
        conn.execute(
            text(
                "INSERT INTO scanner_runs (id,run_id,scanner,status) "
                "VALUES (:i,:r,'semgrep','success')"
            ),
            {"i": srid, "r": rid},
        )
        conn.execute(
            text(
                "INSERT INTO findings (id,project_id,fingerprint,category,severity,confidence,"
                "status,first_seen,last_seen) VALUES (:i,:p,:f,'c','low','low','new',:t,:t)"
            ),
            {"i": fid, "p": pid, "f": SHA64, "t": ts},
        )
        ok = {"f": fid, "s": srid, "d": SHA64, "t": ts}
        insert = text(
            "INSERT INTO observations (id,finding_id,scanner_run_id,rule_id,relative_path,line,"
            "safe_summary,evidence_digest,observed_at) VALUES (:i,:f,:s,'r',:p,1,'',:d,:t)"
        )
        conn.execute(insert, {**ok, "i": uuid.uuid4().hex, "p": "src/app.py"})
        with pytest.raises(IntegrityError), conn.begin_nested():
            conn.execute(insert, {**ok, "i": uuid.uuid4().hex, "p": path})


# --- UTC 日時 --------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [datetime(2026, 11, 30, 12, 0), NOW.astimezone(timezone(timedelta(hours=9)))],
)
def test_non_utc_datetime_rejected(engine: Engine, bad: datetime) -> None:
    with Session(engine) as s:
        s.add(Project(name="n", root_ref="r-non-utc", created_at=bad))
        with pytest.raises(StatementError):
            s.flush()


def test_utc_datetime_roundtrip(engine: Engine) -> None:
    t = datetime(2026, 11, 30, 12, 34, 56, 789, tzinfo=UTC)
    with Session(engine) as s:
        p = Project(name="n", root_ref="r-roundtrip", created_at=t)
        s.add(p)
        s.commit()
        pid = p.id
    with Session(engine) as s:
        got = s.get(Project, pid)
        assert got is not None and got.created_at == t and got.created_at.tzinfo is UTC


# --- 監査・終端状態 --------------------------------------------------------------


@pytest.mark.safety
def test_audit_events_append_only(engine: Engine) -> None:
    with Session(engine) as s:
        record_audit(
            s,
            actor="local-user",
            action="project.create",
            entity_type="project",
            entity_id="x",
            outcome=AuditOutcome.SUCCESS,
            at=NOW,
            metadata={"name": "sample"},
        )
        s.commit()
    with engine.connect() as conn:
        for sql in ("UPDATE audit_events SET outcome = 'denied'", "DELETE FROM audit_events"):
            with pytest.raises(IntegrityError, match="append-only"):
                conn.execute(text(sql))
            conn.rollback()


@pytest.mark.safety  # AL-067: 状態の変更と監査記録が片方だけ残らない
def test_audit_rolls_back_with_state_change(engine: Engine) -> None:
    # 状態更新と監査は同一トランザクション: 片方だけ残らない
    with Session(engine) as s:
        _project(s)
        record_audit(
            s,
            actor="local-user",
            action="project.create",
            entity_type="project",
            entity_id=None,
            outcome=AuditOutcome.SUCCESS,
            at=NOW,
        )
        s.rollback()
    with Session(engine) as s:
        assert s.query(AuditEvent).count() == 0
        assert s.query(Project).count() == 0


def test_audit_metadata_is_canonical_json(engine: Engine) -> None:
    with Session(engine) as s:
        e = record_audit(
            s,
            actor="a",
            action="x",
            entity_type="t",
            entity_id=None,
            outcome=AuditOutcome.DENIED,
            at=NOW,
            metadata={"b": 1, "a": ["policy_expired"]},
        )
        s.commit()
        assert e.metadata_redacted == '{"a":["policy_expired"],"b":1}'
        assert json.loads(e.metadata_redacted)["b"] == 1


@pytest.mark.safety  # AL-067: 監査記録に生のバイト列・入れ子・巨大な値を載せない
@pytest.mark.parametrize("bad", [{"blob": b"raw"}, {"nested": {"k": "v"}}, {"big": "x" * 9000}])
def test_audit_metadata_rejects_unsafe_values(engine: Engine, bad: dict[str, object]) -> None:
    with Session(engine) as s, pytest.raises((TypeError, ValueError)):
        record_audit(
            s,
            actor="a",
            action="x",
            entity_type="t",
            entity_id=None,
            outcome=AuditOutcome.ERROR,
            at=NOW,
            metadata=bad,  # type: ignore[arg-type]
        )


@pytest.mark.safety
@pytest.mark.parametrize(
    "terminal",
    [
        RunStatus.COMPLETED,
        RunStatus.PARTIAL,
        RunStatus.FAILED,
        RunStatus.CANCELED,
        RunStatus.BLOCKED,
    ],
)
def test_terminal_run_is_immutable(engine: Engine, terminal: RunStatus) -> None:
    with Session(engine) as s:
        p = _project(s)
        r = _run(s, p, _policy(s, p))
        r.status = RunStatus.RUNNING.value
        s.commit()
        r.status = terminal.value
        s.commit()
        r.status = RunStatus.RUNNING.value
        with pytest.raises(IntegrityError, match="terminal run is immutable"):
            s.commit()


def test_non_terminal_run_can_progress(engine: Engine) -> None:
    with Session(engine) as s:
        p = _project(s)
        r = _run(s, p, _policy(s, p))
        for st in (RunStatus.POLICY_CHECK, RunStatus.RUNNING, RunStatus.NORMALIZING):
            r.status = st.value
            s.commit()


# --- AL-044: trigger=import の追加（0006）--------------------------------------------


@pytest.mark.safety
@pytest.mark.parametrize("start", ["0004", "0005"])
def test_0006_upgrade_keeps_existing_runs_references_and_terminal_trigger(
    tmp_path: Path, start: str
) -> None:
    """既存データ（runs を参照する行あり）がある DB で 0006 まで適用しても壊れない。

    0004 からは 1 回の upgrade で複数版を適用する（版ごとの確定が効いていること）。
    """

    from aegis_api.db.models import ScannerRun

    p = tmp_path / "old.sqlite"
    upgrade(p, start)
    e = make_engine(p)
    try:
        with Session(e) as s:
            project = _project(s)
            run = _run(s, project, _policy(s, project))
            s.add(ScannerRun(run_id=run.id, scanner="semgrep", status="success"))
            run_id = run.id
            s.commit()
        with e.connect() as conn, pytest.raises(IntegrityError):
            conn.execute(text("UPDATE runs SET trigger = 'import'"))
    finally:
        e.dispose()
    upgrade(p)
    e = make_engine(p)
    try:
        with e.begin() as conn:
            assert conn.execute(text("PRAGMA foreign_key_check")).fetchall() == []
            assert conn.execute(text("PRAGMA integrity_check")).scalar() == "ok"
            assert conn.execute(text("SELECT count(*) FROM scanner_runs")).scalar() == 1
            conn.execute(text("UPDATE runs SET trigger = 'import'"))
            conn.execute(text("UPDATE runs SET status = 'failed'"))
        with e.connect() as conn:
            # 終端不変トリガー（AL-004）が作り直されている
            with pytest.raises(IntegrityError, match="terminal run is immutable"):
                conn.execute(text("UPDATE runs SET status = 'queued'"))
            got = conn.execute(text("SELECT trigger FROM runs")).scalar()
            assert got == "import"
            assert conn.execute(text("SELECT count(*) FROM runs")).scalar() == 1
    finally:
        e.dispose()
    assert run_id is not None
