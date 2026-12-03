"""AL-039 / T04: queued の run を取り出し、承認コミットを書き出して検査・取り込みする実行器。

合成リポジトリ（tests.repo_support.make_repo）と、ファイル内容を読む決定的な検査器だけを使う。
Docker は使わない（実アダプターの隔離実行は各 docker テストで確認済み）。
"""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_adapters.base import ScannerAdapter, ScanRequest
from aegis_api import boundaries, cli, scan_worker
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import AuditEvent, Finding, Policy, Run, ScannerRun
from aegis_api.runs import cancel
from aegis_api.scan_worker import (
    _advance,
    claim_run,
    execute_run,
    process_queued,
    scanners_for_profile,
)
from aegis_core.safety import BoundaryStatus
from aegis_core.scanning import Category, Observation, ScannerKind, ScannerResult
from aegis_core.states import Confidence, RunStatus, ScannerRunStatus, Severity
from tests.api_support import Harness, make_harness
from tests.repo_support import git, make_repo

pytestmark = pytest.mark.safety

PROFILE = "python-static-v1"
FILES = {
    "app/tasks.py": "import os\nrun(bad())\nend = 1\n",
    "app/util.py": "def ok():\n    return bad()\n",
}


@dataclass
class ContentScanner:
    """`bad()` を含む行を HIGH として報告する決定的な検査器（固定フィクスチャ）。"""

    name: str = "content"
    status: ScannerRunStatus = ScannerRunStatus.SUCCESS
    raise_exc: bool = False
    seen: list[Path] = field(default_factory=list)
    texts: dict[str, str] = field(default_factory=dict)
    on_scan: Callable[[], None] | None = None

    def capabilities(self) -> frozenset[str]:
        return frozenset({"static"})

    def version(self) -> str:
        return "content-1"

    def scan(self, request: ScanRequest) -> ScannerResult:
        self.seen.append(request.snapshot_dir)
        assert request.snapshot_dir.is_dir()
        if self.on_scan is not None:
            self.on_scan()
        if self.raise_exc:
            raise RuntimeError("scanner crashed")
        obs: list[Observation] = []
        for p in sorted(request.snapshot_dir.rglob("*.py")):
            rel = p.relative_to(request.snapshot_dir).as_posix()
            text = p.read_text()
            self.texts[rel] = text
            for i, line in enumerate(text.splitlines(), start=1):
                if "bad()" in line:
                    obs.append(
                        Observation(
                            rule_id=f"aegis.test.{self.name}.bad",
                            relative_path=rel,
                            line=i,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            category=Category.INPUT,
                            safe_summary="bad call",
                            evidence_digest=hashlib.sha256(line.encode()).hexdigest(),
                        )
                    )
        ok = self.status is not ScannerRunStatus.ERROR
        return ScannerResult(
            scanner=self.name,
            kind=ScannerKind.STATIC,
            version=self.version(),
            rule_namespace="aegis",
            status=self.status,
            observations=tuple(obs) if ok else (),
            coverage="*.py",
            duration_ms=1,
            rules_digest="d" * 64,
        )


@dataclass
class Ctx:
    h: Harness
    csrf: str
    repo: Path
    sha: str
    pid: str

    def db(self) -> Session:
        engine = make_engine(self.h.settings.db_path)
        self.h.extra.setdefault("engines", [])
        self.h.extra["engines"].append(engine)  # type: ignore[attr-defined]
        return make_session_factory(engine)()

    def start(self, key: str = "idem-key-0001", sha: str | None = None) -> uuid.UUID:
        r = self.h.client.post(
            f"/api/v1/projects/{self.pid}/runs",
            json={"commit_sha": sha or self.sha, "profile": PROFILE, "idempotency_key": key},
            headers=self.h.write_headers(self.csrf),
        )
        assert r.status_code == 202, r.text
        assert r.json()["status"] == "queued"
        return uuid.UUID(r.json()["id"])

    def execute(
        self,
        run_id: uuid.UUID,
        scanners: Sequence[ScannerAdapter],
        boundary: BoundaryStatus = BoundaryStatus.VERIFIED,
    ) -> Run:
        with self.db() as db:
            run = execute_run(
                db,
                run_id=run_id,
                scanners=scanners,
                work_dir=self.h.settings.work_dir,
                static_boundary=boundary,
                allowed_roots=self.h.settings.allowed_roots,
                actor="worker",
                now=self.h.clock.now,
            )
            db.expunge(run)
            return run

    def get(self, run_id: uuid.UUID) -> Run:
        with self.db() as db:
            run = db.get(Run, run_id)
            assert run is not None
            db.expunge(run)
            return run


def _setup(tmp_path: Path, profile: str = PROFILE) -> Iterator[Ctx]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf = h.login()
        repo = allowed / "app"
        sha = make_repo(repo, FILES)
        pid = h.client.post(
            "/api/v1/projects",
            json={"name": "s", "local_root_ref": str(repo), "owner_attestation": True},
            headers=h.write_headers(csrf),
        ).json()["id"]
        r = h.client.put(
            f"/api/v1/projects/{pid}/policy",
            json={
                "allowed_profile": profile,
                "allowed_operations": ["start_static_scan"],
                "expires_at": (h.clock.now + timedelta(hours=1)).isoformat(),
            },
            headers=h.write_headers(csrf),
        )
        assert r.status_code in (200, 201), r.text
        c = Ctx(h, csrf, repo, sha, pid)
        try:
            yield c
        finally:
            for e in h.extra.get("engines", []):  # type: ignore[attr-defined]
                e.dispose()
        break


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _audits(c: Ctx, action: str) -> list[AuditEvent]:
    with c.db() as db:
        rows = list(db.scalars(select(AuditEvent).where(AuditEvent.action == action)))
        for r in rows:
            db.expunge(r)
        return rows


def test_queued_run_completes_and_findings_ingested(ctx: Ctx) -> None:
    scanner = ContentScanner()
    run_id = ctx.start()
    run = ctx.execute(run_id, [scanner, ContentScanner(name="content2")])
    assert run.status == RunStatus.COMPLETED.value
    assert run.started_at is not None and run.ended_at is not None
    with ctx.db() as db:
        srs = list(db.scalars(select(ScannerRun).where(ScannerRun.run_id == run_id)))
        assert sorted(s.scanner for s in srs) == ["content", "content2"]
        assert all(s.status == "success" for s in srs)
        assert (
            len(db.scalars(select(Finding)).all()) == 4
        )  # 2 検査器 × 2 箇所（別ツールは統合しない）
    # 状態は queued → policy_check → running → normalizing → completed の順に監査される
    steps = [json.loads(a.metadata_redacted) for a in _audits(ctx, "run.transition")]
    assert [(m["from"], m["to"]) for m in steps] == [
        ("queued", "policy_check"),
        ("policy_check", "running"),
        ("running", "normalizing"),
        ("normalizing", "completed"),
    ]


def test_scanner_error_gives_partial(ctx: Ctx) -> None:
    run_id = ctx.start()
    run = ctx.execute(
        run_id, [ContentScanner(), ContentScanner(name="broken", status=ScannerRunStatus.ERROR)]
    )
    assert run.status == RunStatus.PARTIAL.value
    with ctx.db() as db:
        statuses = {
            s.scanner: s.status
            for s in db.scalars(select(ScannerRun).where(ScannerRun.run_id == run_id))
        }
    assert statuses == {"content": "success", "broken": "error"}


def test_scanner_partial_status_gives_partial(ctx: Ctx) -> None:
    run_id = ctx.start()
    run = ctx.execute(run_id, [ContentScanner(status=ScannerRunStatus.PARTIAL)])
    assert run.status == RunStatus.PARTIAL.value


def test_scanner_exception_is_not_success(ctx: Ctx) -> None:
    run_id = ctx.start()
    run = ctx.execute(run_id, [ContentScanner(), ContentScanner(name="boom", raise_exc=True)])
    assert run.status == RunStatus.PARTIAL.value
    with ctx.db() as db:
        sr = db.scalars(select(ScannerRun).where(ScannerRun.scanner == "boom")).one()
        assert sr.status == "error"


def test_all_scanners_failing_is_failed(ctx: Ctx) -> None:
    run_id = ctx.start()
    run = ctx.execute(run_id, [ContentScanner(raise_exc=True)])
    assert run.status == RunStatus.FAILED.value
    assert run.error_code == "all_scanners_failed"


def test_no_scanners_is_never_completed(ctx: Ctx) -> None:
    run_id = ctx.start()
    run = ctx.execute(run_id, [])
    assert run.status == RunStatus.FAILED.value
    assert run.error_code == "no_scanners"


def test_unknown_profile_maps_to_no_scanners(tmp_path: Path) -> None:
    for c in _setup(tmp_path, profile="unknown-profile-v9"):
        r = c.h.client.post(
            f"/api/v1/projects/{c.pid}/runs",
            json={
                "commit_sha": c.sha,
                "profile": "unknown-profile-v9",
                "idempotency_key": "idem-key-0001",
            },
            headers=c.h.write_headers(c.csrf),
        )
        assert r.status_code == 202, r.text
        with c.db() as db:
            done = process_queued(
                db,
                scanner_factory=lambda p: scanners_for_profile(p, trivy_db_dir=tmp_path / "t"),
                work_dir=c.h.settings.work_dir,
                static_boundary=BoundaryStatus.VERIFIED,
                allowed_roots=c.h.settings.allowed_roots,
                actor="worker",
                clock=c.h.clock,
            )
        assert [d.status for d in done] == ["failed"]
        assert done[0].error_code == "no_scanners"


def test_profile_mapping_python_static_v1(tmp_path: Path) -> None:
    names = [s.name for s in scanners_for_profile(PROFILE, trivy_db_dir=tmp_path)]
    assert names == ["semgrep", "gitleaks", "trivy"]
    assert scanners_for_profile("", trivy_db_dir=tmp_path) == []
    assert scanners_for_profile("PYTHON-STATIC-V1", trivy_db_dir=tmp_path) == []


def test_policy_expired_after_queueing_blocks(ctx: Ctx) -> None:
    scanner = ContentScanner()
    run_id = ctx.start()
    ctx.h.clock.advance(hours=2)  # 作成時は有効、実行時には期限切れ
    run = ctx.execute(run_id, [scanner])
    assert run.status == RunStatus.BLOCKED.value
    assert scanner.seen == []  # 検査器は呼ばれない
    denied = [a for a in _audits(ctx, "run.execute") if a.outcome == "denied"]
    assert len(denied) == 1 and "policy_expired" in (denied[0].metadata_redacted)
    with ctx.db() as db:
        assert db.scalars(select(ScannerRun)).all() == []


def test_policy_revoked_after_queueing_blocks(ctx: Ctx) -> None:
    scanner = ContentScanner()
    run_id = ctx.start()
    with ctx.db() as db:
        pol = db.scalars(select(Policy)).one()
        pol.revoked_at = ctx.h.clock.now
        db.commit()
    run = ctx.execute(run_id, [scanner])
    assert run.status == RunStatus.BLOCKED.value
    assert scanner.seen == []
    assert any(a.outcome == "denied" for a in _audits(ctx, "run.execute"))


def test_boundary_not_verified_blocks(ctx: Ctx) -> None:
    for status in (BoundaryStatus.UNVERIFIED, BoundaryStatus.FAILED):
        scanner = ContentScanner()
        run_id = ctx.start(key=f"idem-key-{status.value}")
        run = ctx.execute(run_id, [scanner], boundary=status)
        assert run.status == RunStatus.BLOCKED.value
        assert scanner.seen == []
    reasons = " ".join(a.metadata_redacted for a in _audits(ctx, "run.execute"))
    assert "boundary_not_verified" in reasons


def test_canceled_run_is_not_executed(ctx: Ctx) -> None:
    run_id = ctx.start()
    r = ctx.h.client.post(
        f"/api/v1/runs/{run_id}/cancel",
        json={"reason": "user"},
        headers=ctx.h.write_headers(ctx.csrf),
    )
    assert r.status_code == 202
    scanner = ContentScanner()
    run = ctx.execute(run_id, [scanner])
    assert run.status == RunStatus.CANCELED.value
    assert scanner.seen == []
    with ctx.db() as db:
        done = process_queued(
            db,
            scanner_factory=lambda _p: [scanner],
            work_dir=ctx.h.settings.work_dir,
            static_boundary=BoundaryStatus.VERIFIED,
            allowed_roots=ctx.h.settings.allowed_roots,
            actor="worker",
            clock=ctx.h.clock,
        )
    assert done == [] and scanner.seen == []


def test_cancel_during_scan_is_not_overwritten(ctx: Ctx) -> None:
    run_id = ctx.start()

    def cancel_now() -> None:
        with ctx.db() as other:
            run = other.get(Run, run_id)
            assert run is not None
            cancel(other, run, actor="user", now=ctx.h.clock.now, reason="user")
            other.commit()

    run = ctx.execute(run_id, [ContentScanner(on_scan=cancel_now)])
    assert run.status == RunStatus.CANCELED.value
    assert run.error_code == "user"
    with ctx.db() as db:
        # 停止された run の結果は取り込まない
        assert db.scalars(select(ScannerRun)).all() == []
        assert db.scalars(select(Finding)).all() == []
    assert not any(ctx.h.settings.work_dir.glob("scan-*"))


def test_nonexistent_commit_fails(ctx: Ctx) -> None:
    scanner = ContentScanner()
    run_id = ctx.start(sha="f" * 40)
    run = ctx.execute(run_id, [scanner])
    assert run.status == RunStatus.FAILED.value
    assert run.error_code == "snapshot_failed"
    assert scanner.seen == []
    assert not any(ctx.h.settings.work_dir.glob("scan-*"))


def test_scans_commit_not_worktree_and_leaves_repo_untouched(ctx: Ctx) -> None:
    # 作業ツリーの未コミット変更は検査対象にならない（承認コミットだけを書き出す）
    (ctx.repo / "app" / "tasks.py").write_text("import os\nrun(good())\n")
    before = git(ctx.repo, "status", "--porcelain")
    scanner = ContentScanner()
    run_id = ctx.start()
    run = ctx.execute(run_id, [scanner])
    assert run.status == RunStatus.COMPLETED.value
    assert scanner.texts["app/tasks.py"] == FILES["app/tasks.py"]
    assert git(ctx.repo, "rev-parse", "HEAD") == ctx.sha
    assert git(ctx.repo, "status", "--porcelain") == before
    assert (ctx.repo / "app" / "tasks.py").read_text() == "import os\nrun(good())\n"
    # 書き出しは作業ディレクトリ配下で、終了後に削除される
    (snap,) = scanner.seen
    assert ctx.h.settings.work_dir in snap.parents
    assert not snap.exists()
    assert not any(ctx.h.settings.work_dir.glob("scan-*"))


def test_clean_repo_stays_clean(ctx: Ctx) -> None:
    run_id = ctx.start()
    ctx.execute(run_id, [ContentScanner()])
    assert git(ctx.repo, "status", "--porcelain") == ""


def test_workspace_removed_when_worker_crashes(ctx: Ctx, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken_ingest(*_a: object, **_k: object) -> None:
        raise RuntimeError("db exploded")

    monkeypatch.setattr(scan_worker, "ingest_result", broken_ingest)
    run_id = ctx.start()
    with pytest.raises(RuntimeError):
        ctx.execute(run_id, [ContentScanner()])
    run = ctx.get(run_id)
    assert run.status == RunStatus.FAILED.value and run.error_code == "worker_error"
    assert not any(ctx.h.settings.work_dir.glob("scan-*"))


def test_double_claim_prevented(ctx: Ctx) -> None:
    run_id = ctx.start()
    with ctx.db() as a, ctx.db() as b:
        stale = b.get(Run, run_id)  # b はまだ queued と読んでいる
        assert stale is not None and stale.status == "queued"
        assert claim_run(a, run_id, actor="w1", now=ctx.h.clock.now) is not None
        # 古い読み取りのままの比較交換は失敗する
        assert not _advance(b, stale, RunStatus.POLICY_CHECK, actor="w2", now=ctx.h.clock.now)
        assert claim_run(b, run_id, actor="w2", now=ctx.h.clock.now) is None
    claims = [
        a
        for a in _audits(ctx, "run.transition")
        if json.loads(a.metadata_redacted)["to"] == "policy_check"
    ]
    assert len(claims) == 1


def test_concurrent_workers_execute_once(ctx: Ctx) -> None:
    run_id = ctx.start()
    barrier = threading.Barrier(2)
    scanners = [ContentScanner(), ContentScanner()]
    results: list[str] = []
    errors: list[BaseException] = []

    def worker(i: int) -> None:
        try:
            with ctx.db() as db:
                barrier.wait()
                done = process_queued(
                    db,
                    scanner_factory=lambda _p: [scanners[i]],
                    work_dir=ctx.h.settings.work_dir,
                    static_boundary=BoundaryStatus.VERIFIED,
                    allowed_roots=ctx.h.settings.allowed_roots,
                    actor=f"w{i}",
                    clock=ctx.h.clock,
                )
                results.extend(d.status for d in done)
        except BaseException as e:
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert results == ["completed"]
    assert sum(len(s.seen) for s in scanners) == 1
    assert ctx.get(run_id).status == RunStatus.COMPLETED.value


def test_cli_worker_once(
    ctx: Ctx, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    scanner = ContentScanner()
    monkeypatch.setattr(boundaries, "measure_static_boundary", lambda _s: BoundaryStatus.VERIFIED)
    monkeypatch.setattr(scan_worker, "scanners_for_profile", lambda _p, **_k: [scanner])
    monkeypatch.setattr(cli, "utc_now", ctx.h.clock)
    _write_allowed_roots(ctx, ctx.h.settings.allowed_roots)
    run_id = ctx.start()
    rc = cli.main(["--data-dir", str(ctx.h.settings.data_dir), "worker", "--once"])
    assert rc == 0
    assert f"run {run_id}: completed" in capsys.readouterr().out
    assert ctx.get(run_id).status == RunStatus.COMPLETED.value
    assert len(scanner.seen) == 1
    # 2 回目は処理対象なし
    rc = cli.main(["--data-dir", str(ctx.h.settings.data_dir), "worker", "--once"])
    assert rc == 0 and len(scanner.seen) == 1


def _write_allowed_roots(ctx: Ctx, roots: tuple[Path, ...]) -> None:
    cfg = ctx.h.settings.data_dir / "config.toml"
    lines = ", ".join(f'"{r}"' for r in roots)
    cfg.write_text(f"allowed_roots = [{lines}]\n", encoding="utf-8")


def test_cli_worker_blocks_root_removed_from_config(
    ctx: Ctx, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """AL-114（G2-F2）: 設定の allowed_roots から外したルートの登録済みプロジェクトは検査しない。"""

    scanner = ContentScanner()
    monkeypatch.setattr(boundaries, "measure_static_boundary", lambda _s: BoundaryStatus.VERIFIED)
    monkeypatch.setattr(scan_worker, "scanners_for_profile", lambda _p, **_k: [scanner])
    monkeypatch.setattr(cli, "utc_now", ctx.h.clock)
    other = tmp_path / "other-root"
    other.mkdir()
    _write_allowed_roots(ctx, (other,))
    run_id = ctx.start()
    assert cli.main(["--data-dir", str(ctx.h.settings.data_dir), "worker", "--once"]) == 0
    assert ctx.get(run_id).status == RunStatus.BLOCKED.value
    assert scanner.seen == []
    denied = [
        a for a in _audits(ctx, "run.execute") if "target_path_changed" in str(a.metadata_redacted)
    ]
    assert denied, "設定から外したルートの拒否が監査に残ること"


def test_cli_worker_unverified_boundary_blocks(ctx: Ctx, monkeypatch: pytest.MonkeyPatch) -> None:
    # 受け入れ設定の無いデータディレクトリでは境界は UNVERIFIED のまま → 実行しない
    scanner = ContentScanner()
    monkeypatch.setattr(scan_worker, "scanners_for_profile", lambda _p, **_k: [scanner])
    monkeypatch.setattr(cli, "utc_now", ctx.h.clock)
    run_id = ctx.start()
    assert cli.main(["--data-dir", str(ctx.h.settings.data_dir), "worker", "--once"]) == 0
    assert ctx.get(run_id).status == RunStatus.BLOCKED.value
    assert scanner.seen == []


def test_truncated_snapshot_is_not_completed(ctx: Ctx, monkeypatch: pytest.MonkeyPatch) -> None:
    """保留データのベンチマークで判明: 上限超過で書き出せないファイルがあるのに success だった。"""
    from aegis_api import snapshot

    monkeypatch.setattr(snapshot, "MAX_TOTAL_BYTES", 1)  # 1 バイト超で以降のファイルを除外
    run_id = ctx.start()
    run = ctx.execute(run_id, [ContentScanner()])
    assert run.status == RunStatus.PARTIAL.value
    assert run.error_code == "snapshot_incomplete"
