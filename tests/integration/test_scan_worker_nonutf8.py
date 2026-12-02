"""AL-081: 名前が UTF-8 でないファイルがあれば、run を completed にせず partial にする。

固定の合成フィクスチャ（実行時に tmp_path へ作る合成リポジトリ）と、ファイル内容を読む決定的な
検査器（test_scan_worker / test_verify_worker の代役）だけを使う。UTF-8 でない名前は Git の
下位コマンドで木に載せるため、ファイルシステムに依らず skip しない。
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_api.db.models import AuditEvent, Run, Verification
from aegis_core.states import RunStatus
from tests.integration import test_verify_worker as vw
from tests.integration.test_scan_worker import FILES, ContentScanner, Ctx, _setup
from tests.repo_support import commit_raw_paths, make_repo

pytestmark = pytest.mark.safety

BAD = {b"app/bad\xff.py": b"import os\nrun(bad())\n"}  # 書き出されれば検査器が指摘する内容


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _transitions(c: Ctx, run_id: uuid.UUID) -> list[dict[str, object]]:
    with c.db() as db:
        rows = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "run.transition", AuditEvent.entity_id == str(run_id)
            )
        ).all()
        return [json.loads(a.metadata_redacted) for a in rows]


def _report(c: Ctx, run_id: uuid.UUID, fmt: str = "json"):  # type: ignore[no-untyped-def]
    r = c.h.client.get(f"/api/v1/runs/{run_id}/report", params={"format": fmt})
    assert r.status_code == 200, r.text
    return r.json() if fmt == "json" else r.text


def test_non_utf8_filename_makes_run_partial_with_gap_recorded(ctx: Ctx) -> None:
    sha = commit_raw_paths(ctx.repo, BAD)
    scanner = ContentScanner()
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [scanner])

    # 検査器は全て success でも、書き出せなかったファイルがある run は completed にしない
    assert run.status == RunStatus.PARTIAL.value
    assert run.error_code == "snapshot_incomplete"
    assert sorted(scanner.texts) == sorted(FILES)  # 名前を読めないファイルは検査器に渡さない
    # 欠けの理由と件数を、終端の遷移の監査に残す（パスそのものは残さない）
    final = _transitions(ctx, run_id)[-1]
    assert final["to"] == "partial"
    assert final["coverage_gaps"] == ["unrepresentable_filename:1"]
    # レポート・一覧でも未検査の範囲として見える
    report = _report(ctx, run_id)
    assert report["run_status"] == "partial"
    assert any("UTF-8" in n for n in report["not_scanned"]), report["not_scanned"]
    md = _report(ctx, run_id, "markdown")
    assert "- 実行状態: partial" in md
    assert "（未検査の検査はありません）" not in md
    row = ctx.h.client.get(f"/api/v1/runs/{run_id}").json()
    assert (row["status"], row["error_code"]) == ("partial", "snapshot_incomplete")


def test_utf8_only_repo_still_completes(ctx: Ctx) -> None:
    """対照: UTF-8 の名前（ASCII 以外を含む）だけなら従来どおり completed。"""

    sha = commit_raw_paths(ctx.repo, {"app/日本語.py".encode(): b"x = 1\n"})
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [ContentScanner()])
    assert run.status == RunStatus.COMPLETED.value
    assert run.error_code is None
    assert "coverage_gaps" not in _transitions(ctx, run_id)[-1]
    report = _report(ctx, run_id)
    assert report["not_scanned"] == []


def test_scanner_partial_and_gap_both_recorded(ctx: Ctx) -> None:
    from aegis_core.states import ScannerRunStatus

    sha = commit_raw_paths(ctx.repo, BAD)
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [ContentScanner(status=ScannerRunStatus.PARTIAL)])
    assert run.status == RunStatus.PARTIAL.value
    assert _transitions(ctx, run_id)[-1]["coverage_gaps"] == ["unrepresentable_filename:1"]
    assert any("UTF-8" in n for n in _report(ctx, run_id)["not_scanned"])


def test_verify_never_passes_and_side_runs_are_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """修正の確認でも、名前を読めないファイルがあれば verified にせず、両側の run は partial。"""

    def make_repo_with_bad_name(path: Path, files: dict[str, str] | None = None) -> str:
        make_repo(path, files)
        return commit_raw_paths(path, BAD)

    monkeypatch.setattr(vw, "make_repo", make_repo_with_bad_name)
    for c in vw._setup(tmp_path):
        vw._approve(c, vw.FIX)
        r = vw._verify(c)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] != "verified"
        assert "scan_incomplete" in body["reasons"]
        engine, db = vw._db(c)
        with db:
            v = db.scalars(select(Verification)).one()
            for rid in (v.baseline_run_id, v.candidate_run_id):
                side = db.get(Run, rid)
                assert side is not None
                assert (side.status, side.error_code) == ("partial", "snapshot_incomplete")
        engine.dispose()
