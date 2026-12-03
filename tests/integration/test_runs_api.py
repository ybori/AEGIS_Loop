"""AL-008 / T13, T17, T24: 生成の重複防止・停止・孤児清掃・不正遷移。"""

import sqlite3
import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest

from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Run, RunLease
from aegis_api.main import create_app
from aegis_api.runs import reap_orphans, transition
from aegis_core.runmachine import InvalidTransition
from aegis_core.safety import BoundaryStatus
from aegis_core.states import RunStatus
from tests.api_support import FakeClock, Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

SHA = "a" * 40
PROFILE = "fastapi-static-v1"


@pytest.fixture
def allowed(tmp_path: Path) -> Path:
    d = tmp_path / "work"
    d.mkdir()
    return d


@pytest.fixture
def h(tmp_path: Path, allowed: Path) -> Iterator[Harness]:
    yield from make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    )


def _ready_project(h: Harness, allowed: Path, csrf: str) -> str:
    make_repo(allowed / "app")
    pid = h.client.post(
        "/api/v1/projects",
        json={"name": "s", "local_root_ref": str(allowed / "app"), "owner_attestation": True},
        headers=h.write_headers(csrf),
    ).json()["id"]
    h.client.put(
        f"/api/v1/projects/{pid}/policy",
        json={
            "allowed_profile": PROFILE,
            "allowed_operations": ["start_static_scan"],
            "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
        },
        headers=h.write_headers(csrf),
    )
    return pid


def _start(h: Harness, pid: str, csrf: str, key: str = "idem-key-0001") -> object:
    return h.client.post(
        f"/api/v1/projects/{pid}/runs",
        json={"commit_sha": SHA, "profile": PROFILE, "idempotency_key": key},
        headers=h.write_headers(csrf),
    )


def test_start_run_queued(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _ready_project(h, allowed, csrf)
    r = _start(h, pid, csrf)
    assert r.status_code == 202 and r.json()["status"] == "queued"


def test_t13_idempotency_key_prevents_duplicate(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _ready_project(h, allowed, csrf)
    first = _start(h, pid, csrf, "dup-key-01").json()
    second = _start(h, pid, csrf, "dup-key-01").json()
    assert first["id"] == second["id"]


def test_run_denied_without_policy(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    make_repo(allowed / "app")
    pid = h.client.post(
        "/api/v1/projects",
        json={"name": "s", "local_root_ref": str(allowed / "app"), "owner_attestation": True},
        headers=h.write_headers(csrf),
    ).json()["id"]
    r = _start(h, pid, csrf)
    assert r.status_code == 403 and "policy_missing" in r.json()["message"]


def test_t17_cancel_run(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _ready_project(h, allowed, csrf)
    run_id = _start(h, pid, csrf).json()["id"]
    r = h.client.post(
        f"/api/v1/runs/{run_id}/cancel", json={"reason": "user_stop"}, headers=h.write_headers(csrf)
    )
    assert r.status_code == 202 and r.json()["status"] == "canceled"
    assert r.json()["error_code"] == "user_stop"


def test_cancel_terminal_conflicts(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _ready_project(h, allowed, csrf)
    run_id = _start(h, pid, csrf).json()["id"]
    h.client.post(
        f"/api/v1/runs/{run_id}/cancel", json={"reason": "x"}, headers=h.write_headers(csrf)
    )
    r = h.client.post(
        f"/api/v1/runs/{run_id}/cancel", json={"reason": "y"}, headers=h.write_headers(csrf)
    )
    assert r.status_code == 409


def test_invalid_commit_sha_rejected(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    pid = _ready_project(h, allowed, csrf)
    r = h.client.post(
        f"/api/v1/projects/{pid}/runs",
        json={"commit_sha": "HEAD", "profile": PROFILE, "idempotency_key": "k" * 8},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422


def _make_run(h: Harness, allowed: Path, csrf: str) -> tuple[str, uuid.UUID]:
    pid = _ready_project(h, allowed, csrf)
    rid = _start(h, pid, csrf).json()["id"]
    return pid, uuid.UUID(rid)


def test_t24_reap_orphans_on_restart(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    _, run_id = _make_run(h, allowed, csrf)
    # running のまま残す（孤児を模す）
    engine = make_engine(h.settings.db_path)
    with make_session_factory(engine)() as db:
        run = db.get(Run, run_id)
        assert run is not None
        run.status = RunStatus.RUNNING.value
        run.started_at = h.clock.now
        db.commit()
    engine.dispose()
    # 再起動（新しい app 生成で reap される）
    clock2 = FakeClock(h.clock.now + timedelta(minutes=1))
    app2 = create_app(h.settings, clock=clock2, static_boundary=BoundaryStatus.VERIFIED)
    try:
        with sqlite3.connect(h.settings.db_path) as con:
            status, err = con.execute(
                "SELECT status, error_code FROM runs WHERE id=?", (run_id.hex,)
            ).fetchone()
        assert status == "failed" and err == "orphaned_on_restart"
    finally:
        app2.state.engine.dispose()


def test_reap_is_idempotent_and_skips_terminal(h: Harness, allowed: Path) -> None:
    """AL-117（G2-F5）: 倒すのは実行を始めて生存の印が切れた run だけ。

    以前は queued（まだ始まっていない run）も倒していた（この試験もそれを前提にしていた）。
    T24 が求めるのは孤児の終端化で、順番待ちの run の破棄ではない。queued・印の新しい実行中・
    終端済みは倒さず、印の無い実行中だけを倒す。2 回目は何もしない（冪等）。
    """

    csrf = h.login()
    pid = _ready_project(h, allowed, csrf)
    queued = uuid.UUID(_start(h, pid, csrf, "reap-queued-1").json()["id"])
    orphan = uuid.UUID(_start(h, pid, csrf, "reap-orphan-1").json()["id"])
    live = uuid.UUID(_start(h, pid, csrf, "reap-live-001").json()["id"])
    done = uuid.UUID(_start(h, pid, csrf, "reap-done-001").json()["id"])
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            for rid in (orphan, live):
                run = db.get(Run, rid)
                assert run is not None
                run.status = RunStatus.RUNNING.value
                run.started_at = h.clock.now
            db.add(RunLease(run_id=live, worker_id="w-live-worker", heartbeat_at=h.clock.now))
            run = db.get(Run, done)
            assert run is not None
            run.status = RunStatus.CANCELED.value
            run.ended_at = h.clock.now
            db.commit()
        with make_session_factory(engine)() as db:
            first = reap_orphans(db, actor="system", now=h.clock.now)
            db.commit()
        with make_session_factory(engine)() as db:
            second = reap_orphans(db, actor="system", now=h.clock.now)
            db.commit()
        assert first == [orphan] and second == []
        with make_session_factory(engine)() as db:
            status = {rid: db.get(Run, rid).status for rid in (queued, orphan, live, done)}  # type: ignore[union-attr]
        assert status == {
            queued: "queued",
            orphan: "failed",
            live: "running",
            done: "canceled",
        }
    finally:
        engine.dispose()


def test_direct_invalid_transition_raises(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    _, run_id = _make_run(h, allowed, csrf)
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            run = db.get(Run, run_id)
            assert run is not None
            with pytest.raises(InvalidTransition):
                transition(db, run, RunStatus.COMPLETED, actor="system", now=h.clock.now)
    finally:
        engine.dispose()


def test_full_lifecycle_to_completed(h: Harness, allowed: Path) -> None:
    csrf = h.login()
    _, run_id = _make_run(h, allowed, csrf)
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            run = db.get(Run, run_id)
            assert run is not None
            for dst in (
                RunStatus.POLICY_CHECK,
                RunStatus.RUNNING,
                RunStatus.NORMALIZING,
                RunStatus.COMPLETED,
            ):
                transition(db, run, dst, actor="system", now=h.clock.now)
            db.commit()
            assert (
                run.status == "completed"
                and run.started_at is not None
                and run.ended_at is not None
            )
    finally:
        engine.dispose()
