"""AL-021 / T11: 再検証 API。pass で verified、fail/unknown で rejected、同一runは拒否。"""

import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters.base import ScanRequest
from aegis_adapters.mock import MockScanner
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Finding, Run, Verification
from aegis_api.ingest import ingest_result
from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

SHA = "a" * 40
TARGET = "1" * 64
MANIFEST = "2" * 64
GOOD_DIFF = (
    "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n"
    "+++ b/app/tasks.py\n@@ -1,2 +1,3 @@\n-bad\n+good\n+safe\n"
)


@pytest.fixture
def approved(tmp_path: Path) -> Iterator[tuple[Harness, str, str, str]]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    for h in make_harness(
        tmp_path,
        allowed_roots=(allowed,),
        accept_static_container_boundary=True,
        test_only_manual_verify=True,  # ADR-016: 試験専用で手入力検証を有効化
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
        h.client.post(
            f"/api/v1/repairs/{draft['repair_id']}/approve",
            json={"diff_text": GOOD_DIFF, "base_sha": SHA},
            headers=h.write_headers(csrf),
        )
        cand = h.client.post(
            f"/api/v1/projects/{pid}/runs",
            json={
                "commit_sha": "b" * 40,
                "profile": "python-static-v1",
                "idempotency_key": "cand-key-0001",
            },
            headers=h.write_headers(csrf),
        ).json()["id"]
        # 手入力の検証は「検査成功」と申告する run が completed であることを要求する
        engine = make_engine(h.settings.db_path)
        with make_session_factory(engine)() as db:
            for run_id in (rid, cand):
                run = db.get(Run, uuid.UUID(run_id))
                run.status = "completed"
                run.started_at = run.ended_at = h.clock.now
            db.commit()
        engine.dispose()
        yield h, csrf, draft["repair_id"], rid, cand
        break


def _body(**over: object) -> dict:  # type: ignore[type-arg]
    b: dict[str, object] = {
        "baseline_run_id": str(uuid.uuid4()),
        "candidate_run_id": str(uuid.uuid4()),
        "target_fingerprint": TARGET,
        "baseline_scan_succeeded": True,
        "candidate_scan_succeeded": True,
        "baseline_tests": "passed",
        "candidate_tests": "passed",
        "test_manifest_digest": MANIFEST,
        "candidate_severe_fingerprints": [],
        "baseline_severe_fingerprints": [TARGET],
    }
    b.update(over)
    return b


def _verifications(h: Harness) -> int:
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            return len(list(db.scalars(select(Verification))))
    finally:
        engine.dispose()


def test_verify_pass_marks_verified(approved) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid, base, cand = approved
    r = h.client.post(
        f"/api/v1/repairs/{rid}/verify",
        json=_body(baseline_run_id=base, candidate_run_id=cand),
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "verified" and r.json()["result"] == "pass"
    assert _verifications(h) == 1


def test_verify_fail_marks_rejected(approved) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid, base, cand = approved
    r = h.client.post(
        f"/api/v1/repairs/{rid}/verify",
        json=_body(baseline_run_id=base, candidate_run_id=cand, candidate_tests="failed"),
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200
    assert r.json()["status"] == "rejected" and r.json()["result"] == "fail"


def test_verify_unknown_not_verified(approved) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid, base, cand = approved
    r = h.client.post(
        f"/api/v1/repairs/{rid}/verify",
        json=_body(baseline_run_id=base, candidate_run_id=cand, candidate_tests="unknown"),
        headers=h.write_headers(csrf),
    )
    assert r.json()["result"] == "unknown" and r.json()["status"] == "rejected"


def test_same_run_rejected(approved) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid, base, _cand = approved
    same = base
    r = h.client.post(
        f"/api/v1/repairs/{rid}/verify",
        json=_body(baseline_run_id=same, candidate_run_id=same),
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422 and r.json()["code"] == "same_run"


def test_verify_requires_auth(approved) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid, base, cand = approved
    h.client.cookies.clear()
    r = h.client.post(
        f"/api/v1/repairs/{rid}/verify",
        json=_body(baseline_run_id=base, candidate_run_id=cand),
        headers={"Origin": "http://127.0.0.1:3000", "X-CSRF-Token": csrf},
    )
    assert r.status_code == 401
