"""AL-026 / T14, NFR07: 監査ログ閲覧 API。"""

from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety


@pytest.fixture
def h(tmp_path: Path) -> Iterator[Harness]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    yield from make_harness(tmp_path, allowed_roots=(allowed,))


def test_audit_lists_events(h: Harness) -> None:
    csrf = h.login()
    make_repo(h.settings.allowed_roots[0] / "app")
    h.client.post(
        "/api/v1/projects",
        json={
            "name": "s",
            "local_root_ref": str(h.settings.allowed_roots[0] / "app"),
            "owner_attestation": True,
        },
        headers=h.write_headers(csrf),
    )
    data = h.client.get("/api/v1/audit").json()
    actions = {e["action"] for e in data["items"]}
    assert "auth.login" in actions and "project.create" in actions
    # 秘密が監査に出ない（マスク済み）
    assert h.secret not in h.client.get("/api/v1/audit").text


def test_audit_requires_auth(h: Harness) -> None:
    assert h.client.get("/api/v1/audit").status_code == 401
