"""AL-020 / T10: 差分承認（禁止差分・SHA不一致・サイズ超過は適用不可、監査記録）。"""

import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from aegis_adapters.base import ScanRequest
from aegis_adapters.mock import MockScanner
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Approval, Finding
from aegis_api.ingest import ingest_result
from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

SHA = "a" * 40
GOOD_DIFF = (
    "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n"
    "+++ b/app/tasks.py\n@@ -1,2 +1,3 @@\n-bad\n+good\n+safe\n"
)


@pytest.fixture
def repair(tmp_path: Path) -> Iterator[tuple[Harness, str, str]]:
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
            f = db.scalars(select(Finding)).first()
            f.status = "confirmed"
            fid = str(f.id)
            db.commit()
        engine.dispose()
        draft = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": SHA, "code_excerpt": "x", "summary": "y"},
            headers=h.write_headers(csrf),
        ).json()
        h.client.post(
            f"/api/v1/repairs/{draft['repair_id']}/send",
            json={"approved_digest": draft["send_digest"]},
            headers=h.write_headers(csrf),
        )
        yield h, csrf, draft["repair_id"]
        break


def _approvals(h: Harness) -> int:
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            return db.scalar(select(func.count()).select_from(Approval)) or 0
    finally:
        engine.dispose()


def test_approve_good_patch(repair) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid = repair
    r = h.client.post(
        f"/api/v1/repairs/{rid}/approve",
        json={"diff_text": GOOD_DIFF, "base_sha": SHA},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200 and r.json()["status"] == "approved"
    assert _approvals(h) == 1


def test_sha_mismatch_rejected(repair) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid = repair
    r = h.client.post(
        f"/api/v1/repairs/{rid}/approve",
        json={"diff_text": GOOD_DIFF, "base_sha": "b" * 40},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 409 and r.json()["code"] == "sha_mismatch"
    assert _approvals(h) == 0


@pytest.mark.parametrize(
    ("diff", "code"),
    [
        (
            (
                "diff --git a/tests/test_x.py b/tests/test_x.py\n--- a/tests/test_x.py\n"
                "+++ b/tests/test_x.py\n@@ -1 +1 @@\n-x\n+y\n"
            ),
            "forbidden_path",
        ),
        (
            (
                "diff --git a/config/scanners.lock.json b/config/scanners.lock.json\n"
                "--- a/config/scanners.lock.json\n"
                "+++ b/config/scanners.lock.json\n@@ -1 +1 @@\n-x\n+y\n"
            ),
            "forbidden_path",
        ),
        (
            (
                "diff --git a/app/x.py b/app/x.py\n--- a/app/x.py\n+++ b/app/x.py\n@@ -1 +1,2 @@\n"
                "+    # noqa\n"
            ),
            "test_weakening",
        ),
    ],
)
def test_forbidden_diffs_rejected(repair, diff: str, code: str) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid = repair
    r = h.client.post(
        f"/api/v1/repairs/{rid}/approve",
        json={"diff_text": diff, "base_sha": SHA},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422 and r.json()["code"] == code
    assert _approvals(h) == 0


def test_approve_requires_auth(repair) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid = repair
    h.client.cookies.clear()
    r = h.client.post(
        f"/api/v1/repairs/{rid}/approve",
        json={"diff_text": GOOD_DIFF, "base_sha": SHA},
        headers={"Origin": "http://127.0.0.1:3000", "X-CSRF-Token": csrf},
    )
    assert r.status_code == 401
