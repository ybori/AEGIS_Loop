"""AL-018 / T15, T25: レポートに対象SHA・範囲・失敗・未検査を含み、秘密・禁止語を含まない。"""

import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_adapters.mock import MockScanner
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.ingest import ingest_result
from aegis_api.reporting import DYNAMIC_TESTING_NOT_PERFORMED
from aegis_core.explanations import FORBIDDEN_TERMS
from aegis_core.scanning import ScannerKind, ScannerResult
from aegis_core.states import ScannerRunStatus
from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"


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
            json={
                "name": "sample-fastapi",
                "local_root_ref": str(allowed / "app"),
                "owner_attestation": True,
            },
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
            # partial な検査（未検査の明示を出すため）
            ingest_result(
                db,
                run_id=uuid.UUID(rid),
                project_id=uuid.UUID(pid),
                result=ScannerResult(
                    scanner="trivy",
                    kind=ScannerKind.DEPENDENCY,
                    version="0.76.2",
                    rule_namespace="trivy",
                    status=ScannerRunStatus.PARTIAL,
                    notes=("db stale",),
                ),
                now=h.clock.now,
            )
            db.commit()
        engine.dispose()
        yield h, csrf, pid, rid
        break


def test_json_report_has_required_fields(seeded) -> None:  # type: ignore[no-untyped-def]
    h, _csrf, _pid, rid = seeded
    r = h.client.get(f"/api/v1/runs/{rid}/report", params={"format": "json"})
    assert r.status_code == 200
    body = r.json()
    assert body["commit_sha"] == SHA
    assert body["project"] == "sample-fastapi"
    assert len(body["findings"]) == 2
    # 未検査・不完全が明示される
    assert any("partial" in n for n in body["not_scanned"])
    assert body["limitations"]
    # AL-078: 動的検査・能動検査を行っていないことが既知の制限に入る
    assert DYNAMIC_TESTING_NOT_PERFORMED in body["limitations"]


def test_markdown_report_sections(seeded) -> None:  # type: ignore[no-untyped-def]
    h, _csrf, _pid, rid = seeded
    r = h.client.get(f"/api/v1/runs/{rid}/report", params={"format": "markdown"})
    assert r.status_code == 200
    md = r.text
    assert md.startswith("# 検査レポート: sample-fastapi")
    assert SHA in md
    assert "まだ分からないこと・未検査" in md
    assert "trivy" in md


def test_report_has_no_forbidden_terms(seeded) -> None:  # type: ignore[no-untyped-def]
    h, _csrf, _pid, rid = seeded
    md = h.client.get(f"/api/v1/runs/{rid}/report", params={"format": "markdown"}).text
    assert not any(t in md for t in FORBIDDEN_TERMS)


def test_unknown_run_404(seeded) -> None:  # type: ignore[no-untyped-def]
    h, _csrf, _pid, _rid = seeded
    r = h.client.get(f"/api/v1/runs/{uuid.uuid4()}/report")
    assert r.status_code == 404


def test_report_requires_auth(seeded) -> None:  # type: ignore[no-untyped-def]
    h, _csrf, _pid, rid = seeded
    h.client.cookies.clear()
    assert h.client.get(f"/api/v1/runs/{rid}/report").status_code == 401
