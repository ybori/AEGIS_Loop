"""ADR-020 の通しの流れ（実コンテナ）: 外部の指摘を SARIF で取り込み → 確認 → 修正の承認 →
隔離適用と独立再検査 → 再現テスト（security_tests/）で判定。

AEGIS の固定検査では見つからない種類（認可チェックの欠如）を使い、再現テストだけが
「直った」の根拠になる場面を確かめる。AL-072 / ADR-026 Q2 以降、この場面は verified にせず
unknown（`repro_only_in_process`）とする（再現テストは対象と同じプロセスで動き報告を偽れるため）。
docker と固定イメージが無ければ skip（safety 付き（AL-115、SKIP 不可））。
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_api.test_runner import TEST_IMAGE
from aegis_core.scanning import ScannerKind, ScannerResult
from aegis_core.states import ScannerRunStatus
from tests.api_support import Harness, make_harness
from tests.repo_support import GIT_ENV, make_repo


def _image_ready() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    r = subprocess.run(  # noqa: S603
        [docker, "image", "inspect", TEST_IMAGE], capture_output=True, timeout=20, check=False
    )
    return r.returncode == 0


# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = [
    pytest.mark.safety,
    pytest.mark.skipif(not _image_ready(), reason="docker or pinned image unavailable"),
]

VULN = "def can_delete(user, doc):\n    # 認可チェックが無い（誰でも削除できる）\n    return True\n"
FIXED = VULN.replace(
    "    # 認可チェックが無い（誰でも削除できる）\n    return True\n",
    "    return user == doc['owner']\n",
)
FILES = {
    "app/__init__.py": "",
    "app/perm.py": VULN,
    # 通常の機能テスト（元・修正後とも合格が必要）
    "tests/__init__.py": "",
    "tests/test_perm.py": (
        "import unittest\n\nfrom app.perm import can_delete\n\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_owner_can_delete(self):\n"
        "        self.assertTrue(can_delete('alice', {'owner': 'alice'}))\n"
    ),
    # 人がコミットした再現テスト（元で失敗、修正後で合格すべき）
    "security_tests/__init__.py": "",
    "security_tests/test_authz.py": (
        "import unittest\n\nfrom app.perm import can_delete\n\n\n"
        "class Repro(unittest.TestCase):\n"
        "    def test_non_owner_cannot_delete(self):\n"
        "        self.assertFalse(can_delete('mallory', {'owner': 'alice'}))\n"
    ),
}


class SilentScanner:
    """AEGIS の固定検査の代役: 外部の指摘の種類は見つけられない（指摘 0 件で成功）。"""

    name = "silent"

    def capabilities(self) -> frozenset[str]:
        return frozenset({"static"})

    def version(self) -> str:
        return "silent-1"

    def scan(self, request: ScanRequest) -> ScannerResult:
        return ScannerResult(
            scanner=self.name,
            kind=ScannerKind.STATIC,
            version="silent-1",
            rule_namespace="aegis",
            status=ScannerRunStatus.SUCCESS,
            coverage="python files",
            duration_ms=1,
            rules_digest="f" * 64,
        )


def _diff(repo: Path, new_text: str) -> str:
    work = repo.parent / "edit"
    if work.exists():
        shutil.rmtree(work)
    subprocess.run(["git", "clone", "-q", str(repo), str(work)], check=True, env=GIT_ENV)  # noqa: S603,S607
    (work / "app" / "perm.py").write_text(new_text)
    out = subprocess.run(  # noqa: S603
        ["git", "-C", str(work), "diff"],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
        env=GIT_ENV,
    ).stdout
    shutil.rmtree(work)
    return out


@pytest.fixture
def flow(tmp_path: Path) -> Iterator[tuple[Harness, str, str, Path, str]]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    for h in make_harness(
        tmp_path,
        allowed_roots=(allowed,),
        accept_static_container_boundary=True,
        accept_target_test_execution=True,
    ):
        csrf = h.login()
        repo = allowed / "app"
        sha = make_repo(repo, FILES)
        pid = h.client.post(
            "/api/v1/projects",
            json={"name": "app", "local_root_ref": str(repo), "owner_attestation": True},
            headers=h.write_headers(csrf),
        ).json()["id"]
        r = h.client.put(
            f"/api/v1/projects/{pid}/policy",
            json={
                "allowed_profile": "python-static-v1",
                "allowed_operations": [
                    "start_static_scan",
                    "request_ai_repair",
                    "verify_repair",
                    "import_findings",
                ],
                "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
                "ai_enabled": True,
                "max_ai_cost_micros": 5_000_000,
            },
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 200, r.text
        h.client.app.state.verify_scanners = [SilentScanner()]  # type: ignore[attr-defined]
        yield h, csrf, pid, repo, sha
        break


def _import_and_approve(h: Harness, csrf: str, pid: str, repo: Path, sha: str, diff: str) -> str:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "review"}},
                "results": [
                    {
                        "ruleId": "authz-missing-owner-check",
                        "level": "error",
                        "message": {"text": "delete permitted without ownership check"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/perm.py"},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    r = h.client.post(
        f"/api/v1/projects/{pid}/imports/sarif",
        json={"commit_sha": sha, "source_name": "manual-review", "sarif": sarif},
        headers=h.write_headers(csrf),
    )
    assert r.status_code in (200, 201), r.text
    items = h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]
    assert len(items) == 1
    fid = items[0]["id"]
    r = h.client.patch(
        f"/api/v1/findings/{fid}",
        json={"decision": "confirmed", "reason": "manual review"},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text
    d = h.client.post(
        f"/api/v1/findings/{fid}/repairs",
        json={"base_sha": sha, "code_excerpt": "", "summary": "authz"},
        headers=h.write_headers(csrf),
    ).json()
    h.client.post(
        f"/api/v1/repairs/{d['repair_id']}/send",
        json={"approved_digest": d["send_digest"]},
        headers=h.write_headers(csrf),
    )
    r = h.client.post(
        f"/api/v1/repairs/{d['repair_id']}/approve",
        json={"diff_text": diff, "base_sha": sha},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text
    return str(d["repair_id"])


def _verify(h: Harness, csrf: str, rid: str) -> dict[str, object]:
    r = h.client.post(f"/api/v1/repairs/{rid}/verify-run", headers=h.write_headers(csrf))
    assert r.status_code == 200, r.text
    body: dict[str, object] = r.json()
    return body


def test_external_finding_repro_only_is_unknown(flow) -> None:  # type: ignore[no-untyped-def]
    """実コンテナの再現テストが元で失敗・修正後で合格しても、それだけでは verified にしない。"""
    h, csrf, pid, repo, sha = flow
    rid = _import_and_approve(h, csrf, pid, repo, sha, _diff(repo, FIXED))
    body = _verify(h, csrf, rid)
    assert body["result"] == "unknown", body
    assert body["status"] != "verified"
    assert body["reasons"] == ["repro_only_in_process"], body
    assert body["test_basis"] == "in_process"


def test_external_finding_not_fixed_is_rejected(flow) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid, repo, sha = flow
    not_fixed = VULN.replace("誰でも削除できる", "確認済み")
    rid = _import_and_approve(h, csrf, pid, repo, sha, _diff(repo, not_fixed))
    body = _verify(h, csrf, rid)
    assert body["status"] != "verified"
    assert "repro_still_fails" in body["reasons"], body


def test_fix_that_breaks_normal_behaviour_is_rejected(flow) -> None:  # type: ignore[no-untyped-def]
    h, csrf, pid, repo, sha = flow
    deny_all = VULN.replace(
        "    # 認可チェックが無い（誰でも削除できる）\n    return True\n", "    return False\n"
    )
    rid = _import_and_approve(h, csrf, pid, repo, sha, _diff(repo, deny_all))
    body = _verify(h, csrf, rid)
    assert body["status"] != "verified"
    assert "candidate_tests_not_passed" in body["reasons"], body
