"""AL-038 / T11: 承認済み差分を隔離コピーへ適用し、元と候補を独立に再検査する。

合成リポジトリと、ファイル内容を読む決定的な検査器（固定フィクスチャ）だけを使う。
"""

import hashlib
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters.base import ScanRequest, validate_result
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import AuditEvent, Finding, Repair, ScannerRun, Verification
from aegis_api.ingest import ingest_result
from aegis_api.runs import create_run
from aegis_core.safety import BoundaryStatus
from aegis_core.scanning import Category, Observation, ScannerKind, ScannerResult
from aegis_core.states import Confidence, RunTrigger, ScannerRunStatus, Severity
from aegis_core.verification import TestOutcome as Outcome
from tests.api_support import Harness, make_harness
from tests.repo_support import git, make_repo

pytestmark = pytest.mark.safety

SOURCE = "import os\nrun(bad())\nend = 1\n"
FILES = {
    "app/tasks.py": SOURCE,
    "tests/test_tasks.py": "import unittest\n\n\nclass T(unittest.TestCase):\n"
    "    def test_ok(self):\n        self.assertTrue(True)\n",
}
FIX = (
    "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n+++ b/app/tasks.py\n"
    "@@ -1,3 +1,3 @@\n import os\n-run(bad())\n+run(good())\n end = 1\n"
)
NO_FIX = (
    "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n+++ b/app/tasks.py\n"
    "@@ -1,3 +1,3 @@\n import os\n run(bad())\n-end = 1\n+end = 2\n"
)
STALE = (
    "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n+++ b/app/tasks.py\n"
    "@@ -1,3 +1,3 @@\n import os\n-run(other())\n+run(good())\n end = 1\n"
)
NEW_SEVERE = (
    "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n+++ b/app/tasks.py\n"
    "@@ -1,3 +1,3 @@\n import os\n-run(bad())\n+run(good())\n-end = 1\n+end = evil()\n"
)


@dataclass
class ContentScanner:
    """`bad()` / `evil()` を含む行を HIGH として報告する決定的な検査器。"""

    name: str = "content"
    fail_when: str | None = None  # この文字列を含むと検査失敗を返す
    seen: list[Path] | None = None

    def capabilities(self) -> frozenset[str]:
        return frozenset({"static"})

    def version(self) -> str:
        return "content-1"

    def scan(self, request: ScanRequest) -> ScannerResult:
        if self.seen is not None:
            self.seen.append(request.snapshot_dir)
        text = (request.snapshot_dir / "app" / "tasks.py").read_text()
        status = ScannerRunStatus.SUCCESS
        if self.fail_when and self.fail_when in text:
            status = ScannerRunStatus.ERROR
        obs = tuple(
            Observation(
                rule_id=f"aegis.test.{word}",
                relative_path="app/tasks.py",
                line=i,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                category=Category.INPUT,
                safe_summary=f"{word} call",
                evidence_digest=hashlib.sha256(line.encode()).hexdigest(),
            )
            for i, line in enumerate(text.splitlines(), start=1)
            for word in ("bad", "evil")
            if f"{word}()" in line
        )
        return validate_result(
            ScannerResult(
                scanner=self.name,
                kind=ScannerKind.STATIC,
                version=self.version(),
                rule_namespace="aegis",
                status=status,
                observations=obs if status is ScannerRunStatus.SUCCESS else (),
                coverage="app/tasks.py",
                duration_ms=1,
                rules_digest="d" * 64,
            )
        )


@dataclass
class FakeRunner:
    """テスト実行器の代役（実コンテナ実行は test_test_runner の docker テストで確認）。"""

    outcome: Outcome = Outcome.PASSED
    candidate_outcome: Outcome | None = None

    def run(self, snapshot_root: Path) -> Outcome:
        if snapshot_root.name == "candidate" and self.candidate_outcome is not None:
            return self.candidate_outcome
        return self.outcome


@dataclass
class Ctx:
    h: Harness
    csrf: str
    repo: Path
    sha: str
    finding_id: str
    repair_id: str


def _setup(
    tmp_path: Path,
    *,
    ops: tuple[str, ...] = ("start_static_scan", "request_ai_repair", "verify_repair"),
    static_boundary: BoundaryStatus | None = None,
    accept: bool = True,
    files: dict[str, str] | None = None,
    host_repro: bool = False,
) -> Iterator[Ctx]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    for h in make_harness(
        tmp_path,
        static_boundary=static_boundary,
        allowed_roots=(allowed,),
        # 静的境界は常に受け入れ、accept はテスト実行の受け入れ（ADR-028）
        accept_static_container_boundary=True,
        accept_target_test_execution=accept,
        # AL-122: ホスト判定の再現テスト（AL-073）の受け入れ。既定は無効
        accept_host_judged_repro=host_repro,
    ):
        csrf = h.login()
        repo = allowed / "app"
        sha = make_repo(repo, files or FILES)
        pid = h.client.post(
            "/api/v1/projects",
            json={"name": "s", "local_root_ref": str(repo), "owner_attestation": True},
            headers=h.write_headers(csrf),
        ).json()["id"]
        h.client.put(
            f"/api/v1/projects/{pid}/policy",
            json={
                "allowed_profile": "python-static-v1",
                "allowed_operations": list(ops),
                "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
                "ai_enabled": True,
                "max_ai_cost_micros": 5_000_000,
            },
            headers=h.write_headers(csrf),
        )
        engine = make_engine(h.settings.db_path)
        with make_session_factory(engine)() as db:
            run, _ = create_run(
                db,
                project_id=uuid.UUID(pid),
                policy_id=_policy_id(db, pid),
                commit_sha=sha,
                trigger=RunTrigger.MANUAL,
                idempotency_key="seed-" + "k" * 8,
                actor="test",
                now=h.clock.now,
            )
            ingest_result(
                db,
                run_id=run.id,
                project_id=uuid.UUID(pid),
                result=ContentScanner().scan(ScanRequest(repo, "python-static-v1", pid)),
                now=h.clock.now,
            )
            f = db.scalars(
                select(Finding).where(Finding.explanation_rule_id == "aegis.test.bad")
            ).one()
            f.status = "confirmed"
            fid = str(f.id)
            db.commit()
        engine.dispose()
        draft = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": sha, "code_excerpt": "x", "summary": "y"},
            headers=h.write_headers(csrf),
        ).json()
        h.client.post(
            f"/api/v1/repairs/{draft['repair_id']}/send",
            json={"approved_digest": draft["send_digest"]},
            headers=h.write_headers(csrf),
        )
        h.client.app.state.verify_scanners = [ContentScanner()]  # type: ignore[attr-defined]
        h.client.app.state.verify_test_runner = FakeRunner()  # type: ignore[attr-defined]
        yield Ctx(h, csrf, repo, sha, fid, draft["repair_id"])
        break


def _policy_id(db, pid: str) -> uuid.UUID:  # type: ignore[no-untyped-def]
    from aegis_api.db.models import Policy

    return db.scalars(select(Policy.id).where(Policy.project_id == uuid.UUID(pid))).one()


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _approve(c: Ctx, diff: str) -> None:
    r = c.h.client.post(
        f"/api/v1/repairs/{c.repair_id}/approve",
        json={"diff_text": diff, "base_sha": c.sha},
        headers=c.h.write_headers(c.csrf),
    )
    assert r.status_code == 200, r.text


def _verify(c: Ctx):  # type: ignore[no-untyped-def]
    return c.h.client.post(
        f"/api/v1/repairs/{c.repair_id}/verify-run", headers=c.h.write_headers(c.csrf)
    )


def _db(c: Ctx):  # type: ignore[no-untyped-def]
    engine = make_engine(c.h.settings.db_path)
    return engine, make_session_factory(engine)()


def test_fix_is_verified_and_target_repo_untouched(ctx: Ctx) -> None:
    seen: list[Path] = []
    ctx.h.client.app.state.verify_scanners = [ContentScanner(seen=seen)]  # type: ignore[attr-defined]
    _approve(ctx, FIX)
    r = _verify(ctx)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["result"] == "pass" and body["status"] == "verified"
    # 対象リポジトリは変更されない（作業ツリー・HEAD とも）
    assert (ctx.repo / "app" / "tasks.py").read_text() == SOURCE
    assert git(ctx.repo, "rev-parse", "HEAD") == ctx.sha
    assert git(ctx.repo, "status", "--porcelain") == ""
    # 元と候補は別ディレクトリで検査され、作業ディレクトリは削除される
    assert [p.name for p in seen] == ["base", "candidate"]
    assert not any(ctx.h.settings.work_dir.glob("verify-*"))
    engine, db = _db(ctx)
    with db:
        v = db.scalars(select(Verification)).one()
        assert v.baseline_run_id != v.candidate_run_id
        # 候補の検査結果は指摘一覧に取り込まない（指摘は元の 1 件のまま）
        assert len(db.scalars(select(Finding)).all()) == 1
        assert len(db.scalars(select(ScannerRun)).all()) >= 2
    engine.dispose()


def test_patch_that_does_not_fix_is_rejected(ctx: Ctx) -> None:
    _approve(ctx, NO_FIX)
    body = _verify(ctx).json()
    assert body["result"] == "fail" and body["status"] == "rejected"
    assert "target_finding_still_present" in body["reasons"]


def test_new_severe_finding_is_rejected(ctx: Ctx) -> None:
    _approve(ctx, NEW_SEVERE)
    body = _verify(ctx).json()
    assert body["result"] == "fail"
    assert "new_severe_findings" in body["reasons"]


def test_stale_patch_fails_to_apply(ctx: Ctx) -> None:
    _approve(ctx, STALE)
    r = _verify(ctx)
    assert r.status_code == 422 and r.json()["code"] == "apply_failed"
    engine, db = _db(ctx)
    with db:
        assert db.get(Repair, uuid.UUID(ctx.repair_id)).status == "failed"  # type: ignore[union-attr]
        assert db.scalars(select(Verification)).first() is None
    engine.dispose()


def test_tampered_patch_artifact_is_refused(ctx: Ctx) -> None:
    _approve(ctx, FIX)
    (stored,) = list((ctx.h.settings.artifacts_dir / "patches").glob("*.diff"))
    stored.write_text(FIX.replace("good()", "evil()"))
    r = _verify(ctx)
    assert r.status_code == 422 and r.json()["code"] == "patch_tampered"


def test_unapproved_repair_is_refused(ctx: Ctx) -> None:
    r = _verify(ctx)
    assert r.status_code == 409 and r.json()["code"] == "not_approved"


def test_candidate_scan_failure_is_not_verified(ctx: Ctx) -> None:
    ctx.h.client.app.state.verify_scanners = [ContentScanner(fail_when="good()")]  # type: ignore[attr-defined]
    _approve(ctx, FIX)
    body = _verify(ctx).json()
    assert body["result"] != "pass" and body["status"] != "verified"


def test_candidate_tests_failing_is_rejected(ctx: Ctx) -> None:
    ctx.h.client.app.state.verify_test_runner = FakeRunner(  # type: ignore[attr-defined]
        candidate_outcome=Outcome.FAILED
    )
    _approve(ctx, FIX)
    body = _verify(ctx).json()
    assert body["result"] == "fail"
    assert "candidate_tests_not_passed" in body["reasons"]


def test_tests_not_accepted_means_unknown(tmp_path: Path) -> None:
    for c in _setup(tmp_path, accept=False, static_boundary=BoundaryStatus.VERIFIED):
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "unknown" and body["status"] != "verified"


def test_policy_without_verify_operation_is_denied(tmp_path: Path) -> None:
    for c in _setup(tmp_path, ops=("start_static_scan", "request_ai_repair")):
        _approve(c, FIX)
        r = _verify(c)
        assert r.status_code == 403 and r.json()["code"] == "verify_not_allowed"
        engine, db = _db(c)
        with db:
            denied = db.scalars(
                select(AuditEvent).where(AuditEvent.action == "repair.verify")
            ).all()
            assert denied and denied[-1].outcome == "denied"
        engine.dispose()


def test_unverified_boundary_is_denied(tmp_path: Path) -> None:
    for c in _setup(tmp_path, static_boundary=BoundaryStatus.UNVERIFIED, accept=False):
        _approve(c, FIX)
        r = _verify(c)
        assert r.status_code == 403
        assert "boundary" in r.json()["message"]


class CrashingScanner(ContentScanner):
    def scan(self, request: ScanRequest) -> ScannerResult:
        raise RuntimeError("scanner crashed")


def test_scanner_crash_is_not_verified(ctx: Ctx) -> None:
    ctx.h.client.app.state.verify_scanners = [CrashingScanner()]  # type: ignore[attr-defined]
    _approve(ctx, FIX)
    body = _verify(ctx).json()
    assert body["result"] != "pass" and "scan_incomplete" in body["reasons"]
    assert not any(ctx.h.settings.work_dir.glob("verify-*"))


SHIFT_SOURCE = (
    "import os\nrun(bad())\n" + "".join(f"x{i} = {i}\n" for i in range(12)) + "run(evil())\n"
)
SHIFT_FIX = (
    "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n+++ b/app/tasks.py\n"
    "@@ -1,3 +1,13 @@\n import os\n-run(bad())\n"
    + "".join(f"+# added {i}\n" for i in range(10))
    + "+run(good())\n x0 = 0\n"
)


def test_line_shift_does_not_create_new_severe(tmp_path: Path) -> None:
    """PyGoat 検証で判明: 修正で行がずれても、既存の別指摘（evil）を新規と誤判定しない。"""
    files = {**FILES, "app/tasks.py": SHIFT_SOURCE}
    for c in _setup(tmp_path, files=files):
        _approve(c, SHIFT_FIX)
        body = _verify(c).json()
        assert "new_severe_findings" not in body["reasons"], body
        assert body["result"] == "pass" and body["status"] == "verified"


def test_truncated_snapshot_is_never_verified(ctx: Ctx, monkeypatch: pytest.MonkeyPatch) -> None:
    """書き出せないファイルがある＝未検査の範囲がある。正しい修正でも verified にしない。"""
    from aegis_api import snapshot

    _approve(ctx, FIX)
    # 修正対象（app/tasks.py）は書き出せるが、後続のファイル（tests/ 等）が漏れる上限
    monkeypatch.setattr(snapshot, "MAX_TOTAL_BYTES", len(SOURCE.encode()))
    r = _verify(ctx)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] != "verified"
    assert "scan_incomplete" in body["reasons"]


class BlindScanner(ContentScanner):
    """対象の指摘を出さない検査器（再検証で別の検査器を使う状況の代役）。"""

    def scan(self, request: ScanRequest) -> ScannerResult:
        return validate_result(
            ScannerResult(
                scanner="blind",
                kind=ScannerKind.STATIC,
                version="blind-1",
                rule_namespace="aegis",
                status=ScannerRunStatus.SUCCESS,
                coverage="nothing",
                duration_ms=1,
                rules_digest="e" * 64,
            )
        )


def test_finding_from_scanner_not_run_in_verification_is_not_verified(ctx: Ctx) -> None:
    ctx.h.client.app.state.verify_scanners = [BlindScanner()]  # type: ignore[attr-defined]
    _approve(ctx, NO_FIX)  # 直していない差分
    body = _verify(ctx).json()
    assert body["status"] != "verified"
    assert "target_not_in_baseline" in body["reasons"]
