"""AL-019 / T18, T23: モデル送信承認。無承認・AI無効・予算なしで外部送信しない。"""

import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from aegis_adapters.base import ScanRequest
from aegis_adapters.mock import MockScanner
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Finding, ModelRun
from aegis_api.ingest import ingest_result
from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

SHA = "a" * 40


def _seed(
    h: Harness, allowed: Path, *, ai: bool, budget_micros: int | None
) -> tuple[str, str, str]:
    csrf = h.login()
    make_repo(allowed / "app")
    pid = h.client.post(
        "/api/v1/projects",
        json={"name": "s", "local_root_ref": str(allowed / "app"), "owner_attestation": True},
        headers=h.write_headers(csrf),
    ).json()["id"]
    policy = {
        "allowed_profile": "python-static-v1",
        "allowed_operations": ["start_static_scan", "request_ai_repair"],
        "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
        "ai_enabled": ai,
    }
    if budget_micros is not None:
        policy["max_ai_cost_micros"] = budget_micros
    h.client.put(f"/api/v1/projects/{pid}/policy", json=policy, headers=h.write_headers(csrf))
    rid = h.client.post(
        f"/api/v1/projects/{pid}/runs",
        json={"commit_sha": SHA, "profile": "python-static-v1", "idempotency_key": "k" * 8},
        headers=h.write_headers(csrf),
    ).json()["id"]
    engine = make_engine(h.settings.db_path)
    with make_session_factory(engine)() as db:
        ingest_result(
            db,
            run_id=uuid.UUID(rid),
            project_id=uuid.UUID(pid),
            result=MockScanner().scan(ScanRequest(Path("."), "python-static-v1", pid)),
            now=h.clock.now,
        )
        f = db.scalars(select(Finding).where(Finding.project_id == uuid.UUID(pid))).first()
        assert f is not None
        f.status = "confirmed"
        fid = str(f.id)
        db.commit()
    engine.dispose()
    return csrf, pid, fid


@pytest.fixture
def allowed(tmp_path: Path) -> Path:
    d = tmp_path / "work"
    d.mkdir()
    return d


def _model_runs(h: Harness) -> int:
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            return db.scalar(select(func.count()).select_from(ModelRun)) or 0
    finally:
        engine.dispose()


def test_repair_denied_when_ai_disabled(tmp_path: Path, allowed: Path) -> None:
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf, _pid, fid = _seed(h, allowed, ai=False, budget_micros=5_000_000)
        r = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": SHA, "code_excerpt": "x", "summary": "y"},
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 403 and r.json()["code"] == "ai_disabled"
        break


def test_draft_then_send_with_approval(tmp_path: Path, allowed: Path) -> None:
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf, _pid, fid = _seed(h, allowed, ai=True, budget_micros=5_000_000)
        draft = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": SHA, "code_excerpt": "unsafe code", "summary": "問題の要約"},
            headers=h.write_headers(csrf),
        ).json()
        assert "send_preview" in draft and len(draft["send_digest"]) == 64
        # 承認ダイジェストを付けて送信
        r = h.client.post(
            f"/api/v1/repairs/{draft['repair_id']}/send",
            json={"approved_digest": draft["send_digest"]},
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 202 and r.json()["status"] == "awaiting_approval"
        assert r.json()["candidate_diff"]
        assert _model_runs(h) == 1
        break


def test_t18_send_without_matching_approval_rejected(tmp_path: Path, allowed: Path) -> None:
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf, _pid, fid = _seed(h, allowed, ai=True, budget_micros=5_000_000)
        draft = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": SHA, "code_excerpt": "x", "summary": "y"},
            headers=h.write_headers(csrf),
        ).json()
        r = h.client.post(
            f"/api/v1/repairs/{draft['repair_id']}/send",
            json={"approved_digest": "0" * 64},
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 403 and "send_not_allowed" in r.json()["code"]
        assert _model_runs(h) == 0  # 外部送信していない
        break


def test_t23_send_denied_when_no_budget(tmp_path: Path, allowed: Path) -> None:
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf, _pid, fid = _seed(h, allowed, ai=True, budget_micros=None)
        draft = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": SHA, "code_excerpt": "x", "summary": "y"},
            headers=h.write_headers(csrf),
        ).json()
        r = h.client.post(
            f"/api/v1/repairs/{draft['repair_id']}/send",
            json={"approved_digest": draft["send_digest"]},
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 403
        assert _model_runs(h) == 0
        break


def test_repair_requires_confirmed_finding(tmp_path: Path, allowed: Path) -> None:
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf = h.login()
        make_repo(allowed / "app")
        pid = h.client.post(
            "/api/v1/projects",
            json={"name": "s", "local_root_ref": str(allowed / "app"), "owner_attestation": True},
            headers=h.write_headers(csrf),
        ).json()["id"]
        h.client.put(
            f"/api/v1/projects/{pid}/policy",
            json={
                "allowed_profile": "python-static-v1",
                "allowed_operations": ["start_static_scan", "request_ai_repair"],
                "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
                "ai_enabled": True,
                "max_ai_cost_micros": 5_000_000,
            },
            headers=h.write_headers(csrf),
        )
        rid = h.client.post(
            f"/api/v1/projects/{pid}/runs",
            json={"commit_sha": SHA, "profile": "python-static-v1", "idempotency_key": "k" * 8},
            headers=h.write_headers(csrf),
        ).json()["id"]
        engine = make_engine(h.settings.db_path)
        with make_session_factory(engine)() as db:
            ingest_result(
                db,
                run_id=uuid.UUID(rid),
                project_id=uuid.UUID(pid),
                result=MockScanner().scan(ScanRequest(Path("."), "python-static-v1", pid)),
                now=h.clock.now,
            )
            fid = str(db.scalars(select(Finding)).first().id)  # new 状態のまま
            db.commit()
        engine.dispose()
        r = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": SHA, "code_excerpt": "x", "summary": "y"},
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 422 and r.json()["code"] == "not_confirmed"
        break
