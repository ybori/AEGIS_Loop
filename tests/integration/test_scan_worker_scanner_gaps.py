"""AL-085 / T05 T06: 検査器が黙って飛ばしたファイルを、run の状態・監査・レポートに欠けとして出す。

scan worker（`execute_run`）に、実物の Semgrep アダプター（`SemgrepScanner`）と、固定イメージの
Semgrep 1.187.0 の振る舞い（既定の除外・1,000,000 バイトの上限。docs/evidence/AL-085 §2 で実測）を
写した決定的なランナーを渡す。ランナーは渡された引数に従う
（``--x-ignore-semgrepignore-files`` があれば既定の除外を使わない、``--max-target-bytes=N`` があれば
その上限。ADR-030 案 C）。Docker は使わない（実 Semgrep での確認は
tests/integration/test_semgrep_skips_docker.py）。フィクスチャは実行時に作る合成リポジトリだけで、
1 MB を超える .py も決定的な内容で作る。
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from subprocess import CompletedProcess

import pytest
from sqlalchemy import select

from aegis_adapters.base import ScanRequest
from aegis_adapters.semgrep import SemgrepScanner
from aegis_api.db.models import AuditEvent, Run, Verification
from aegis_core.scanning import ScannerResult
from aegis_core.states import RunStatus
from tests.integration import test_verify_worker as vw
from tests.integration.test_scan_worker import FILES, ContentScanner, Ctx, _setup
from tests.repo_support import git

pytestmark = pytest.mark.safety

# 固定イメージ（semgrep 1.187.0）で実測した、既定で検査しないディレクトリ名と大きさの上限。
# アダプター側の定義（aegis_adapters.coverage）とは独立に、ここに値として書く。
_MEASURED_IGNORED = {
    ".env",
    ".git",
    ".hg",
    ".npm",
    ".svn",
    ".tox",
    ".venv",
    ".yarn",
    "build",
    "dist",
    "node_modules",
    "test",
    "tests",
    "vendor",
}
_MEASURED_MAX_BYTES = 1_000_000
_EMPTY_ANALYSIS = json.dumps(
    {
        "format": 1,
        "files_parsed": 0,
        "files_skipped": 0,
        "truncated": [],
        "wrappers": [],
        "call_sites": [],
    }
)


@dataclass
class EmulatedSemgrep:
    """マウントされたスナップショットを読み、実 Semgrep と同じ規則で paths.scanned を返す。"""

    scanned: list[str] = field(default_factory=list)

    def run(
        self, image: str, args: Sequence[str], *, mounts: Sequence[tuple[Path, str]]
    ) -> CompletedProcess[str]:
        if list(args)[:1] == ["python3"]:  # ラッパー推定（ADR-018）
            return CompletedProcess(args=[], returncode=0, stdout=_EMPTY_ANALYSIS, stderr="")
        (root,) = [src for src, dst in mounts if dst == "/input"]
        ignored = set() if "--x-ignore-semgrepignore-files" in args else _MEASURED_IGNORED
        limit = _MEASURED_MAX_BYTES
        for a in args:
            if a.startswith("--max-target-bytes="):
                limit = int(a.split("=", 1)[1])
        scanned: list[str] = []
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                p = Path(dirpath) / name
                rel = p.relative_to(root).as_posix()
                if not name.endswith(".py"):
                    continue
                if set(rel.split("/")[:-1]) & ignored:
                    continue
                if p.stat().st_size > limit:
                    continue
                scanned.append(rel)
        self.scanned = sorted(scanned)
        out = {
            "version": "1.187.0",
            "results": [],
            "errors": [],
            "paths": {"scanned": [f"/input/{r}" for r in self.scanned]},
        }
        return CompletedProcess(args=[], returncode=0, stdout=json.dumps(out), stderr="")


def _big_py(size: int) -> str:
    head = "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n"
    return head + "#" * (size - len(head) - 1) + "\n"


SKIPPED = {
    "tests/x.py": "import os\nrun(bad())\n",
    "vendor/y.py": "import os\nrun(bad())\n",
    "app/big.py": _big_py(1_100_000),
}


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _commit(repo: Path, files: dict[str, str]) -> str:
    for rel, body in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "more synthetic files")
    return git(repo, "rev-parse", "HEAD")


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


def test_semgrep_skipped_files_make_run_partial_with_gap_recorded(ctx: Ctx) -> None:
    sha = _commit(ctx.repo, SKIPPED)
    runner = EmulatedSemgrep()
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [SemgrepScanner(runner)])

    # ADR-030 案 C: tests/・vendor/ は検査され、1 MB 超だけが検査されなかった
    assert runner.scanned == sorted([*FILES, "tests/x.py", "vendor/y.py"])
    # 検査器が黙って飛ばしたファイルがある run は completed にしない
    assert run.status == RunStatus.PARTIAL.value
    assert run.error_code == "scan_incomplete"
    # 理由ごとの件数を、終端の遷移の監査に残す（パスは残さない）
    final = _transitions(ctx, run_id)[-1]
    assert final["to"] == "partial"
    assert final["scanner_coverage_gaps"] == ["semgrep:too_large:1"]
    assert "coverage_gaps" not in final  # スナップショットの欠けは無い
    assert "app/big.py" not in json.dumps(final)
    # レポート（JSON・Markdown）でも未検査として、理由と件数つきで見える
    report = _report(ctx, run_id)
    assert report["run_status"] == "partial"
    (line,) = [n for n in report["not_scanned"] if "検査できなかったファイル" in n]
    assert line.startswith("semgrep: ")
    assert "大きすぎる" in line and "1 件" in line
    assert "既定の除外" not in line
    md = _report(ctx, run_id, "markdown")
    assert f"- {line}" in md
    assert "（未検査の検査はありません）" not in md
    row = ctx.h.client.get(f"/api/v1/runs/{run_id}").json()
    assert (row["status"], row["error_code"]) == ("partial", "scan_incomplete")


def test_repo_without_skipped_files_is_unchanged(ctx: Ctx) -> None:
    """対照: 黙って飛ばされるファイルが無ければ従来どおり completed・欠けの記録なし。"""

    runner = EmulatedSemgrep()
    run_id = ctx.start()
    run = ctx.execute(run_id, [SemgrepScanner(runner)])
    assert runner.scanned == sorted(FILES)
    assert run.status == RunStatus.COMPLETED.value
    assert run.error_code is None
    final = _transitions(ctx, run_id)[-1]
    assert "scanner_coverage_gaps" not in final and "coverage_gaps" not in final
    assert _report(ctx, run_id)["not_scanned"] == []


def test_formerly_ignored_dirs_are_scanned_and_run_completes(ctx: Ctx) -> None:
    """ADR-030 案 C: tests/ vendor/ build/ 等だけなら（1 MB 超が無ければ）completed。"""

    sha = _commit(
        ctx.repo,
        {"tests/x.py": "x = 1\n", "vendor/y.py": "x = 1\n", "build/g.py": "x = 1\n"},
    )
    runner = EmulatedSemgrep()
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [SemgrepScanner(runner)])
    assert runner.scanned == sorted([*FILES, "build/g.py", "tests/x.py", "vendor/y.py"])
    assert (run.status, run.error_code) == (RunStatus.COMPLETED.value, None)
    final = _transitions(ctx, run_id)[-1]
    assert "scanner_coverage_gaps" not in final
    assert _report(ctx, run_id)["not_scanned"] == []


@dataclass
class GappySuccessScanner(ContentScanner):
    """契約違反の検査器: 欠けを返しつつ status を success にする。"""

    def scan(self, request: ScanRequest) -> ScannerResult:
        return replace(super().scan(request), coverage_gaps=(("other", 1),))


def test_success_with_gaps_is_never_completed(ctx: Ctx) -> None:
    """多重防御: 欠けがある結果は、検査器が success と言っても run を completed にしない。"""

    run_id = ctx.start()
    run = ctx.execute(run_id, [GappySuccessScanner()])
    assert run.status == RunStatus.PARTIAL.value
    assert run.error_code == "scan_incomplete"
    assert _transitions(ctx, run_id)[-1]["scanner_coverage_gaps"] == ["content:other:1"]


def test_scanner_and_snapshot_gaps_are_both_recorded(ctx: Ctx) -> None:
    from tests.repo_support import commit_raw_paths

    _commit(ctx.repo, SKIPPED)
    sha = commit_raw_paths(ctx.repo, {b"app/bad\xff.py": b"x = 1\n"})
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [SemgrepScanner(EmulatedSemgrep())])
    assert run.status == RunStatus.PARTIAL.value
    final = _transitions(ctx, run_id)[-1]
    assert final["coverage_gaps"] == ["unrepresentable_filename:1"]
    assert final["scanner_coverage_gaps"] == ["semgrep:too_large:1"]
    not_scanned = _report(ctx, run_id)["not_scanned"]
    assert any("UTF-8" in n for n in not_scanned)
    assert any(n.startswith("semgrep: ") and "検査できなかったファイル" in n for n in not_scanned)


class GappyVerifyScanner(vw.ContentScanner):
    def scan(self, request: ScanRequest) -> ScannerResult:
        return replace(super().scan(request), coverage_gaps=(("other", 1),))


def test_verify_success_with_gaps_is_not_verified(tmp_path: Path) -> None:
    """修正の確認でも、欠けのある側は検査が完全に通ったとみなさない（verified にしない）。"""

    for c in vw._setup(tmp_path):
        c.h.client.app.state.verify_scanners = [GappyVerifyScanner()]  # type: ignore[attr-defined]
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
                assert side.status == "partial"
        engine.dispose()
