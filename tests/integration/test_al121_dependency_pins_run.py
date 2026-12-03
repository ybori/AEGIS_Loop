"""AL-121 再レビュー（2026-12-03）R4-N2 / T05 T06: 照合されない依存で run を completed にしない。

scan worker（`execute_run`）に実物の `GitleaksScanner`・`TrivyScanner` と、固定の合成 JSON を返す
ランナーを渡す（Docker は使わない。
tests/integration/test_scan_worker_gitleaks_trivy_gaps.py と同じ）。
Trivy の差し替えは requirements.txt だけを読んだと報告する（実 Trivy は版の固定がある行が 1 つでも
あればそのファイルを Results に出す。docs/evidence/AL-092-gitleaks-trivy-gaps.md §6）。
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from aegis_core.states import RunStatus
from tests.integration.test_scan_worker import Ctx, _setup
from tests.integration.test_scan_worker_gitleaks_trivy_gaps import (
    _report,
    _scanners,
    _transitions,
)
from tests.repo_support import commit_raw_paths

pytestmark = pytest.mark.safety


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _run(ctx: Ctx, tmp_path: Path, files: dict[bytes, bytes]) -> tuple[object, dict[str, object]]:
    sha = commit_raw_paths(ctx.repo, files)
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, _scanners(tmp_path))  # type: ignore[arg-type]
    return run, {"final": _transitions(ctx, run_id)[-1], "report": _report(ctx, run_id)}


def test_partially_pinned_requirements_make_run_partial(ctx: Ctx, tmp_path: Path) -> None:
    """R4-N2 (a): 以前は completed・未検査が空（django は脆弱性 DB と照合されていない）。"""

    files = {b"app/main.py": b"x = 1\n", b"requirements.txt": b"django>=4.2\ngunicorn==21.2.0\n"}
    run, out = _run(ctx, tmp_path, files)
    assert (run.status, run.error_code) == (RunStatus.PARTIAL.value, "scan_incomplete")  # type: ignore[attr-defined]
    final = out["final"]
    assert isinstance(final, dict)
    assert final["scanner_coverage_gaps"] == ["trivy:unpinned_dependency:1"]
    assert "django" not in str(final)
    report = out["report"]
    assert isinstance(report, dict)
    lines = [n for n in report["not_scanned"] if "検査できなかったファイル" in n]
    (line,) = [n for n in lines if n.startswith("trivy: ")]
    assert "== で固定していない" in line and "1 件" in line


def test_pyproject_next_to_unrelated_requirements_makes_run_partial(
    ctx: Ctx, tmp_path: Path
) -> None:
    """R4-N2 (b): 以前は completed・未検査が空（pyproject の依存は照合されていない）。"""

    files = {
        b"app/main.py": b"x = 1\n",
        b"pyproject.toml": b'[project]\nname="app"\nversion="1"\ndependencies=["django>=4.2"]\n',
        b"requirements.txt": b"pytest==8.0\n",
    }
    run, out = _run(ctx, tmp_path, files)
    assert (run.status, run.error_code) == (RunStatus.PARTIAL.value, "scan_incomplete")  # type: ignore[attr-defined]
    final = out["final"]
    assert isinstance(final, dict)
    assert final["scanner_coverage_gaps"] == ["trivy:no_lockfile:1"]


def test_fully_pinned_requirements_with_matching_pyproject_is_completed(
    ctx: Ctx, tmp_path: Path
) -> None:
    """対照: 定義の依存が全て requirements.txt で版を固定されていれば completed・欠けなし。"""

    files = {
        b"app/main.py": b"x = 1\n",
        b"pyproject.toml": b'[project]\nname="app"\nversion="1"\ndependencies=["django>=4.2"]\n',
        b"requirements.txt": b"django==4.2.0\ngunicorn==21.2.0\n",
    }
    run, out = _run(ctx, tmp_path, files)
    assert (run.status, run.error_code) == (RunStatus.COMPLETED.value, None)  # type: ignore[attr-defined]
    final = out["final"]
    assert isinstance(final, dict)
    assert "scanner_coverage_gaps" not in final
    report = out["report"]
    assert isinstance(report, dict)
    assert report["not_scanned"] == []
