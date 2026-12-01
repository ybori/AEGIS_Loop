"""AL-023 / T13: スケジュール設定 API と due 判定・二重実行防止。"""

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.scheduling_service import (
    advance_schedule,
    due_schedules,
    schedule_execution_key,
)
from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[tuple[Harness, str, str]]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    for h in make_harness(tmp_path, allowed_roots=(allowed,)):
        csrf = h.login()
        make_repo(allowed / "app")
        pid = h.client.post(
            "/api/v1/projects",
            json={"name": "s", "local_root_ref": str(allowed / "app"), "owner_attestation": True},
            headers=h.write_headers(csrf),
        ).json()["id"]
        yield h, csrf, pid
        break


def test_set_daily_schedule_computes_next_run(ctx) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid = ctx
    r = h.client.put(
        f"/api/v1/projects/{pid}/schedule",
        json={"cadence": "daily", "timezone": "UTC", "enabled": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200
    assert r.json()["enabled"] and r.json()["next_run_at"] is not None


def test_disable_clears_next_run(ctx) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid = ctx
    h.client.put(
        f"/api/v1/projects/{pid}/schedule",
        json={"cadence": "daily", "enabled": True},
        headers=h.write_headers(csrf),
    )
    r = h.client.put(
        f"/api/v1/projects/{pid}/schedule",
        json={"cadence": "daily", "enabled": False},
        headers=h.write_headers(csrf),
    )
    assert r.json()["enabled"] is False and r.json()["next_run_at"] is None


def test_due_and_dedup_key(ctx) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid = ctx
    h.client.put(
        f"/api/v1/projects/{pid}/schedule",
        json={"cadence": "daily", "enabled": True},
        headers=h.write_headers(csrf),
    )
    engine = make_engine(h.settings.db_path)
    try:
        future = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
        with make_session_factory(engine)() as db:
            due = due_schedules(db, future)
            assert len(due) == 1
            k1 = schedule_execution_key(due[0])
            # 同じ next_run では同じキー（二重実行防止）
            assert schedule_execution_key(due[0]) == k1
            # 進めると次回時刻が変わる
            before = due[0].next_run_at
            advance_schedule(due[0], future)
            assert due[0].next_run_at != before
            db.commit()
    finally:
        engine.dispose()


def test_unknown_project_404(ctx) -> None:  # type: ignore[no-untyped-def]
    h, csrf, _pid = ctx
    r = h.client.put(
        f"/api/v1/projects/{uuid.uuid4()}/schedule",
        json={"cadence": "daily", "enabled": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 404


def test_schedule_requires_auth(ctx) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid = ctx
    h.client.cookies.clear()
    r = h.client.put(
        f"/api/v1/projects/{pid}/schedule",
        json={"cadence": "daily", "enabled": True},
        headers={"Origin": "http://127.0.0.1:3000", "X-CSRF-Token": csrf},
    )
    assert r.status_code == 401
