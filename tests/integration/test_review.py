"""AL-017 / T09: 指摘の判定（確認/誤検出/リスク受容）、理由・期限、期限切れで再確認。"""

import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_adapters.mock import MockScanner
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Finding
from aegis_api.ingest import ingest_result
from aegis_api.review import expire_accepted_risks
from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety


@pytest.fixture
def seeded(tmp_path: Path) -> Iterator[tuple[Harness, str, str, str]]:
    allowed = tmp_path / "work"
    allowed.mkdir()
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
                "allowed_operations": ["start_static_scan"],
                "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
            },
            headers=h.write_headers(csrf),
        )
        rid = h.client.post(
            f"/api/v1/projects/{pid}/runs",
            json={
                "commit_sha": "a" * 40,
                "profile": "python-static-v1",
                "idempotency_key": "k" * 8,
            },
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
            db.commit()
        engine.dispose()
        yield h, csrf, pid, rid
        break


def _findings(h: Harness, pid: str) -> list[dict]:  # type: ignore[type-arg]
    return h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]


def test_list_shows_headline_and_category(seeded) -> None:  # type: ignore[no-untyped-def]
    h, _csrf, pid, _rid = seeded
    items = _findings(h, pid)
    assert len(items) == 2
    assert all(it["headline"] and it["category_label"] for it in items)
    assert any("コマンド" in it["headline"] for it in items)  # テンプレート適用


def test_confirm_requires_reason(seeded) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid, _rid = seeded
    fid = _findings(h, pid)[0]["id"]
    r = h.client.patch(
        f"/api/v1/findings/{fid}",
        json={"decision": "confirmed", "reason": "   "},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422


def test_confirm(seeded) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid, _rid = seeded
    fid = _findings(h, pid)[0]["id"]
    r = h.client.patch(
        f"/api/v1/findings/{fid}",
        json={"decision": "confirmed", "reason": "本当の問題"},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200 and r.json()["status"] == "confirmed"
    assert r.json()["decision_reason"] == "本当の問題"


def test_false_positive(seeded) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid, _rid = seeded
    fid = _findings(h, pid)[0]["id"]
    r = h.client.patch(
        f"/api/v1/findings/{fid}",
        json={"decision": "false_positive", "reason": "テスト用の値"},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200 and r.json()["status"] == "false_positive"


def test_accepted_risk_requires_expiry(seeded) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid, _rid = seeded
    fid = _findings(h, pid)[0]["id"]
    r = h.client.patch(
        f"/api/v1/findings/{fid}",
        json={"decision": "accepted_risk", "reason": "後で対応"},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422 and r.json()["code"] == "expiry_required"


def test_accepted_risk_past_expiry_rejected(seeded) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid, _rid = seeded
    fid = _findings(h, pid)[0]["id"]
    r = h.client.patch(
        f"/api/v1/findings/{fid}",
        json={
            "decision": "accepted_risk",
            "reason": "x",
            "expiry": (h.clock.now - timedelta(days=1)).isoformat(),
        },
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422 and r.json()["code"] == "expiry_in_past"


def test_accepted_risk_then_expiry_returns_to_reviewed(seeded) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid, _rid = seeded
    fid = _findings(h, pid)[0]["id"]
    exp = (h.clock.now + timedelta(days=7)).isoformat()
    r = h.client.patch(
        f"/api/v1/findings/{fid}",
        json={"decision": "accepted_risk", "reason": "7日間受容", "expiry": exp},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200 and r.json()["status"] == "accepted_risk"
    # 期限後にバッチで戻す
    engine = make_engine(h.settings.db_path)
    with make_session_factory(engine)() as db:
        changed = expire_accepted_risks(db, now=h.clock.now + timedelta(days=8))
        db.commit()
        assert len(changed) == 1
        f = db.get(Finding, uuid.UUID(fid))
        assert f is not None and f.status == "reviewed" and f.risk_expires_at is None
    engine.dispose()


def test_unknown_finding_404(seeded) -> None:  # type: ignore[no-untyped-def]
    h, csrf, _pid, _rid = seeded
    r = h.client.patch(
        f"/api/v1/findings/{uuid.uuid4()}",
        json={"decision": "confirmed", "reason": "x"},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 404


def test_decision_requires_auth(seeded) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid, _rid = seeded
    fid = _findings(h, pid)[0]["id"]
    h.client.cookies.clear()
    r = h.client.patch(
        f"/api/v1/findings/{fid}",
        json={"decision": "confirmed", "reason": "x"},
        headers={"Origin": "http://127.0.0.1:3000", "X-CSRF-Token": csrf},
    )
    assert r.status_code == 401
