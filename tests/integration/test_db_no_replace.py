"""AL-116（G1-F5, G1-F6, G1-F7）: 監査の追記専用・終端 run の不変を REPLACE・DELETE で崩せない。

- SQLite の `INSERT OR REPLACE` / `UPDATE OR REPLACE` は、既存行を消して入れ直す。再帰トリガーが
  無効だと DELETE トリガーが発火せず、0001 の BEFORE UPDATE/DELETE トリガーを迂回できた。
- 0007 で INSERT/UPDATE の前に「既存行と衝突する行」を拒否するトリガーと、終端 run の DELETE を
  拒否するトリガーを追加し、製品のエンジンは接続ごとに recursive_triggers を有効にする。
- トリガーの終端状態の一覧は、コード（RUN_TERMINAL / runmachine）と一致すること。
"""

import re
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis_api.db.audit import record_audit
from aegis_api.db.engine import make_engine
from aegis_api.db.migrate import downgrade, upgrade
from aegis_api.db.models import Policy, Project, Run
from aegis_core.runmachine import is_terminal
from aegis_core.states import RUN_TERMINAL, AuditOutcome, RunStatus

pytestmark = pytest.mark.safety

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
SHA40 = "a" * 40
SHA64 = "b" * 64
RUN_COLS = (
    "id, project_id, policy_id, commit_sha, trigger, status, idempotency_key, "
    "created_at, started_at, ended_at, error_code"
)
AUDIT_COLS = "id, actor, action, entity_type, entity_id, outcome, timestamp, metadata_redacted"
TERMINAL_VALUES = sorted(s.value for s in RUN_TERMINAL)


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


def _seed(engine: Engine, terminal: str = RunStatus.FAILED.value) -> tuple[str, str, str]:
    """denied の監査 1 件・終端 run 1 件・queued の run 1 件を作り、各 id（hex）を返す。"""

    with Session(engine) as s:
        p = Project(name="sample", root_ref=f"fixtures/{uuid.uuid4()}", created_at=NOW)
        s.add(p)
        s.flush()
        pol = Policy(
            project_id=p.id,
            version=1,
            allowed_profile="fastapi-static-v1",
            expires_at=NOW + timedelta(days=1),
            digest=SHA64,
            created_at=NOW,
        )
        s.add(pol)
        s.flush()
        runs = []
        for key in ("idem-terminal", "idem-queued"):
            r = Run(
                project_id=p.id,
                policy_id=pol.id,
                commit_sha=SHA40,
                trigger="manual",
                idempotency_key=key,
                created_at=NOW,
            )
            s.add(r)
            runs.append(r)
        s.flush()
        ev = record_audit(
            s,
            actor="local-user",
            action="run.create",
            entity_type="project",
            entity_id=str(p.id),
            outcome=AuditOutcome.DENIED,
            at=NOW,
            metadata={"reasons": ["policy_expired"]},
        )
        s.commit()
        runs[0].status = RunStatus.RUNNING.value
        s.commit()
        runs[0].status = terminal
        s.commit()
        return ev.id.hex, runs[0].id.hex, runs[1].id.hex


def _snapshot(path: Path) -> list[tuple[object, ...]]:
    with closing(sqlite3.connect(path)) as c:
        return [
            *c.execute(f"SELECT {AUDIT_COLS} FROM audit_events ORDER BY id").fetchall(),  # noqa: S608
            *c.execute(f"SELECT {RUN_COLS} FROM runs ORDER BY id").fetchall(),  # noqa: S608
        ]


# 攻撃の文（全て固定。:a = 監査 id、:t = 終端 run id、:q = queued の run id）
_FORGE_AUDIT = (
    f"INSERT OR REPLACE INTO audit_events ({AUDIT_COLS}) "  # noqa: S608
    "SELECT id, actor, 'run.create.forged', entity_type, entity_id, 'success', timestamp, "
    "metadata_redacted FROM audit_events WHERE id = :a"
)
_REVIVE_TERMINAL_BY_ID = (
    f"INSERT OR REPLACE INTO runs ({RUN_COLS}) "  # noqa: S608
    "SELECT id, project_id, policy_id, commit_sha, trigger, 'completed', idempotency_key, "
    "created_at, started_at, ended_at, NULL FROM runs WHERE id = :t"
)
_REPLACE_TERMINAL_BY_KEY = (
    f"INSERT OR REPLACE INTO runs ({RUN_COLS}) "  # noqa: S608
    "SELECT lower(hex(randomblob(16))), project_id, policy_id, commit_sha, trigger, 'queued', "
    "idempotency_key, created_at, NULL, NULL, NULL FROM runs WHERE id = :t"
)
_REPLACE_QUEUED_BY_ID = (
    f"INSERT OR REPLACE INTO runs ({RUN_COLS}) "  # noqa: S608
    "SELECT id, project_id, policy_id, commit_sha, trigger, 'completed', idempotency_key, "
    "created_at, NULL, NULL, NULL FROM runs WHERE id = :q"
)
_UPDATE_REPLACE_KEY = (
    "UPDATE OR REPLACE runs SET idempotency_key = "
    "(SELECT idempotency_key FROM runs WHERE id = :t) WHERE id = :q"
)
_UPDATE_REPLACE_ID = "UPDATE OR REPLACE runs SET id = :t WHERE id = :q"
ATTACKS = {
    "audit_denied_to_success": _FORGE_AUDIT,
    "terminal_run_failed_to_completed": _REVIVE_TERMINAL_BY_ID,
    "terminal_run_replaced_by_idempotency_key": _REPLACE_TERMINAL_BY_KEY,
    "queued_run_replaced_by_id": _REPLACE_QUEUED_BY_ID,
    "update_or_replace_idempotency_key": _UPDATE_REPLACE_KEY,
    "update_or_replace_id": _UPDATE_REPLACE_ID,
    "delete_terminal_run": "DELETE FROM runs WHERE id = :t",
    "delete_audit_event": "DELETE FROM audit_events WHERE id = :a",
}


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_replace_and_delete_rejected_on_product_engine(
    engine: Engine, db_path: Path, name: str
) -> None:
    a, t, q = _seed(engine)
    before = _snapshot(db_path)
    with engine.connect() as conn:
        with pytest.raises(IntegrityError):
            conn.execute(text(ATTACKS[name]), {"a": a, "t": t, "q": q})
        conn.rollback()
    assert _snapshot(db_path) == before


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_replace_and_delete_rejected_on_plain_sqlite3(
    engine: Engine, db_path: Path, name: str
) -> None:
    """製品のエンジンを通らない接続（再帰トリガー無効）でもトリガーだけで拒否する。"""

    a, t, q = _seed(engine)
    engine.dispose()
    before = _snapshot(db_path)
    with closing(sqlite3.connect(db_path)) as c:
        assert c.execute("PRAGMA recursive_triggers").fetchone()[0] == 0
        with pytest.raises(sqlite3.IntegrityError):
            c.execute(ATTACKS[name], {"a": a, "t": t, "q": q})
        c.rollback()
    assert _snapshot(db_path) == before


@pytest.mark.parametrize("terminal", sorted(RUN_TERMINAL))
def test_terminal_run_delete_rejected(engine: Engine, terminal: RunStatus) -> None:
    _a, t, _q = _seed(engine, terminal.value)
    with engine.connect() as conn:
        with pytest.raises(IntegrityError, match="terminal run is immutable"):
            conn.execute(text("DELETE FROM runs WHERE id = :t"), {"t": t})
        conn.rollback()
        assert conn.execute(text("SELECT status FROM runs WHERE id = :t"), {"t": t}).scalar() == (
            terminal.value
        )


def test_product_engine_enables_recursive_triggers(engine: Engine) -> None:
    with engine.connect() as conn:
        assert conn.execute(text("PRAGMA recursive_triggers")).scalar() == 1


def test_recursive_triggers_alone_still_block_replace(engine: Engine, db_path: Path) -> None:
    """多重防御: 0007 の挿入前トリガーが無くても、製品の接続では REPLACE の削除が拒否される。"""

    a, t, _q = _seed(engine)
    engine.dispose()
    with closing(sqlite3.connect(db_path)) as c:
        c.execute("DROP TRIGGER trg_audit_events_no_replace")
        c.execute("DROP TRIGGER trg_runs_no_replace_insert")
        c.commit()
    before = _snapshot(db_path)
    e = make_engine(db_path)
    try:
        with e.connect() as conn:
            with pytest.raises(IntegrityError, match="append-only"):
                conn.execute(text(_FORGE_AUDIT), {"a": a})
            conn.rollback()
            with pytest.raises(IntegrityError, match="terminal run is immutable"):
                conn.execute(text(_REVIVE_TERMINAL_BY_ID), {"t": t})
            conn.rollback()
    finally:
        e.dispose()
    assert _snapshot(db_path) == before


def test_normal_writes_still_work(engine: Engine, db_path: Path) -> None:
    """追加したトリガーが通常の追記・状態遷移・重複キーの扱いを妨げない。"""

    _a, _t, q = _seed(engine)
    with Session(engine) as s:
        r = s.get(Run, uuid.UUID(q))
        assert r is not None
        r.status = RunStatus.POLICY_CHECK.value
        s.commit()
        r.status = RunStatus.CANCELED.value
        s.commit()
        dup = Run(
            project_id=r.project_id,
            policy_id=r.policy_id,
            commit_sha=SHA40,
            trigger="manual",
            idempotency_key="idem-queued",
            created_at=NOW,
        )
        s.add(dup)
        # 重複キーは従来どおり IntegrityError（runs.create_run はこれを捕まえて既存を返す）
        with pytest.raises(IntegrityError):
            s.flush()
        s.rollback()
    with closing(sqlite3.connect(db_path)) as c:
        assert c.execute("SELECT count(*) FROM audit_events").fetchone()[0] == 1
        assert c.execute("SELECT count(*) FROM runs").fetchone()[0] == 2


# --- 終端状態の一覧とコードの一致（G1-F7）------------------------------------------------


def _status_lists(db_path: Path) -> dict[str, set[str]]:
    with closing(sqlite3.connect(db_path)) as c:
        rows = c.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'runs'"
        ).fetchall()
    out: dict[str, set[str]] = {}
    for name, sql in rows:
        m = re.search(r"OLD\.status IN \(([^)]*)\)", sql)
        if m is not None:
            out[name] = set(re.findall(r"'([a-z_]+)'", m.group(1)))
    return out


def test_trigger_terminal_lists_match_code(db_path: Path) -> None:
    lists = _status_lists(db_path)
    assert set(lists) == {"trg_runs_terminal_immutable", "trg_runs_terminal_no_delete"}
    expected = {s.value for s in RunStatus if is_terminal(s)}
    assert expected == set(TERMINAL_VALUES)
    for name, values in lists.items():
        assert values == expected, name


# --- マイグレーション 0007 ------------------------------------------------------------------


def _schema(path: Path) -> list[tuple[str, str, str]]:
    with closing(sqlite3.connect(path)) as c:
        return c.execute(
            "SELECT type, name, sql FROM sqlite_master "
            "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
        ).fetchall()


def test_0007_upgrade_with_existing_data_then_downgrade(tmp_path: Path) -> None:
    p = tmp_path / "old.sqlite"
    upgrade(p, "0006")
    at_0006 = _schema(p)
    e = make_engine(p)
    try:
        a, t, _q = _seed(e)
    finally:
        e.dispose()
    before = _snapshot(p)
    upgrade(p)
    assert _snapshot(p) == before
    with closing(sqlite3.connect(p)) as c:
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert c.execute("PRAGMA foreign_key_check").fetchall() == []
        with pytest.raises(sqlite3.IntegrityError):
            c.execute(_REVIVE_TERMINAL_BY_ID, {"t": t})
        c.rollback()
    upgrade(p)  # 再実行は何もしない
    assert _snapshot(p) == before
    downgrade(p, "0006")
    assert _schema(p) == at_0006
    assert _snapshot(p) == before
    assert a
