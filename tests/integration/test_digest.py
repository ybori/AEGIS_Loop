"""AL-033 / T26: 週刊まとめ。件数がDBと一致、未検査・不完全を必ず含む、秘密なし。"""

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


@pytest.fixture
def seeded(tmp_path: Path) -> Iterator[tuple[Harness, str]]:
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
                ),
                now=h.clock.now,
            )
            db.commit()
        engine.dispose()
        yield h, pid
        break


def test_digest_json_counts_match(seeded) -> None:  # type: ignore[no-untyped-def]
    h, _pid = seeded
    d = h.client.get("/api/v1/digest", params={"format": "json"}).json()
    # mock は 2 指摘（new）→ 要対応 2
    assert len(d["needs_action"]) == 2
    assert d["headline"].startswith("今週のまとめ")
    # partial 検査が「まだ分からないこと」に含まれる
    assert any("partial" in u for u in d["unknowns"])
    # 動的検査・能動検査を行っていない注記が必ず入る（AL-078: 文言の変更に合わせ、部分一致から
    # 完全一致に。検査は弱めていない）
    assert DYNAMIC_TESTING_NOT_PERFORMED in d["unknowns"]


def test_digest_markdown_sections(seeded) -> None:  # type: ignore[no-untyped-def]
    h, _pid = seeded
    md = h.client.get("/api/v1/digest", params={"format": "markdown"}).text
    assert "今週の要対応" in md and "今週直ったこと" in md and "まだ分からないこと" in md


def test_digest_no_forbidden_terms(seeded) -> None:  # type: ignore[no-untyped-def]
    h, _pid = seeded
    md = h.client.get("/api/v1/digest", params={"format": "markdown"}).text
    assert not any(t in md for t in FORBIDDEN_TERMS)


def test_digest_requires_auth(seeded) -> None:  # type: ignore[no-untyped-def]
    h, _pid = seeded
    h.client.cookies.clear()
    assert h.client.get("/api/v1/digest").status_code == 401
