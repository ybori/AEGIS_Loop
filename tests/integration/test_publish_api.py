"""AL-022 / T12: 公開 API。verified のみ、main 禁止、SHA不一致・未承認を拒否。"""

import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters.base import ScanRequest
from aegis_adapters.mock import MockScanner
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Finding, Run
from aegis_api.ingest import ingest_result
from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

SHA = "a" * 40
MANIFEST = "2" * 64
TARGET = "1" * 64
GOOD_DIFF = (
    "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n"
    "+++ b/app/tasks.py\n@@ -1,2 +1,3 @@\n-bad\n+good\n+safe\n"
)


@pytest.fixture
def verified(tmp_path: Path) -> Iterator[tuple[Harness, str, str, str]]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    for h in make_harness(
        tmp_path,
        allowed_roots=(allowed,),
        accept_static_container_boundary=True,
        test_only_manual_verify=True,  # ADR-016: 試験専用で手入力検証を有効化
    ):
        csrf = h.login()
        # 公開時は実リポジトリの HEAD と照合するため、承認対象は実在の HEAD にする
        head = make_repo(allowed / "app")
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
        base = h.client.post(
            f"/api/v1/projects/{pid}/runs",
            json={"commit_sha": head, "profile": "python-static-v1", "idempotency_key": "k" * 8},
            headers=h.write_headers(csrf),
        ).json()["id"]
        cand = h.client.post(
            f"/api/v1/projects/{pid}/runs",
            json={
                "commit_sha": "b" * 40,
                "profile": "python-static-v1",
                "idempotency_key": "c" * 8,
            },
            headers=h.write_headers(csrf),
        ).json()["id"]
        engine = make_engine(h.settings.db_path)
        with make_session_factory(engine)() as db:
            ingest_result(
                db,
                run_id=uuid.UUID(base),
                project_id=uuid.UUID(pid),
                result=MockScanner().scan(ScanRequest(Path("."), "python-static-v1", pid)),
                now=h.clock.now,
            )
            f = db.scalars(select(Finding)).first()
            f.status = "confirmed"
            fid = str(f.id)
            # 手入力の検証は「検査成功」と申告する run が completed であることを要求する
            for run_id in (base, cand):
                run = db.get(Run, uuid.UUID(run_id))
                run.status = "completed"
                run.started_at = run.ended_at = h.clock.now
            db.commit()
        engine.dispose()
        draft = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": head, "code_excerpt": "x", "summary": "y"},
            headers=h.write_headers(csrf),
        ).json()
        rid = draft["repair_id"]
        h.client.post(
            f"/api/v1/repairs/{rid}/send",
            json={"approved_digest": draft["send_digest"]},
            headers=h.write_headers(csrf),
        )
        h.client.post(
            f"/api/v1/repairs/{rid}/approve",
            json={"diff_text": GOOD_DIFF, "base_sha": head},
            headers=h.write_headers(csrf),
        )
        h.client.post(
            f"/api/v1/repairs/{rid}/verify",
            json={
                "baseline_run_id": base,
                "candidate_run_id": cand,
                "target_fingerprint": TARGET,
                "baseline_scan_succeeded": True,
                "candidate_scan_succeeded": True,
                "baseline_tests": "passed",
                "candidate_tests": "passed",
                "test_manifest_digest": MANIFEST,
                "candidate_severe_fingerprints": [],
                "baseline_severe_fingerprints": [TARGET],
            },
            headers=h.write_headers(csrf),
        )
        yield h, csrf, rid, head
        break


def test_publish_to_aegis_branch(verified) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid, head = verified
    r = h.client.post(
        f"/api/v1/repairs/{rid}/publish",
        json={"target_branch": "aegis/fix-cmd", "head_sha": head, "publish_approved": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 202 and r.json()["status"] == "published"


@pytest.mark.parametrize("branch", ["main", "master", "feature/x"])
def test_publish_to_protected_rejected(verified, branch: str) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid, head = verified
    r = h.client.post(
        f"/api/v1/repairs/{rid}/publish",
        json={"target_branch": branch, "head_sha": head, "publish_approved": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422 and "protected_branch" in r.json()["message"]


def test_publish_sha_mismatch_rejected(verified) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid, _head = verified
    r = h.client.post(
        f"/api/v1/repairs/{rid}/publish",
        json={"target_branch": "aegis/x", "head_sha": "b" * 40, "publish_approved": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422 and "sha_mismatch" in r.json()["message"]


def test_publish_without_approval_rejected(verified) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid, head = verified
    r = h.client.post(
        f"/api/v1/repairs/{rid}/publish",
        json={"target_branch": "aegis/x", "head_sha": head, "publish_approved": False},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422 and "no_publish_approval" in r.json()["message"]


def test_publish_requires_auth(verified) -> None:  # type: ignore[no-untyped-def]
    h, csrf, rid, head = verified
    h.client.cookies.clear()
    r = h.client.post(
        f"/api/v1/repairs/{rid}/publish",
        json={"target_branch": "aegis/x", "head_sha": head, "publish_approved": True},
        headers={"Origin": "http://127.0.0.1:3000", "X-CSRF-Token": csrf},
    )
    assert r.status_code == 401
