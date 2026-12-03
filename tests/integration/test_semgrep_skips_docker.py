"""AL-085 / ADR-030 案 C: 実 Semgrep（固定イメージ 1.187.0）の検査範囲と欠けの記録。

- 既定の除外（tests/ vendor/ build/ 等）を外したので、その下のファイルも検査され、指摘が出る。
- 対象側の .semgrepignore では検査を外せない（引数で無視する・スナップショットにも書き出さない）。
- 1 MB を超えるファイルは引き続き検査されず、`too_large` の欠けとして partial になる。

Docker が無い・固定イメージがローカルに無い場合は skip する（イメージを取得しない）。skip し得るが、
safety 付き（AL-115、SKIP 不可）。（同じ性質は tests/contract/test_semgrep_skips.py と
tests/integration/test_scan_worker_scanner_gaps.py が Docker 非依存・safety で保証する）。
フィクスチャは実行時に作る合成リポジトリだけ（1 MB を超える .py も決定的な内容で作る）。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters.base import ScanRequest
from aegis_adapters.semgrep import IMAGE_PIN, DockerRunner, SemgrepScanner
from aegis_api.db.models import AuditEvent
from aegis_api.db.models import Observation as ObservationRow
from aegis_api.snapshot import export_snapshot
from aegis_core.states import RunStatus, ScannerRunStatus
from tests.integration.test_scan_worker import FILES, Ctx, _setup
from tests.repo_support import git, make_repo

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety

DOCKER = shutil.which("docker")


def _image_present() -> bool:
    if DOCKER is None:
        return False
    try:
        return (
            subprocess.run(  # noqa: S603 - 固定の引数
                [DOCKER, "image", "inspect", IMAGE_PIN.image_ref],
                capture_output=True,
                timeout=30,
                check=False,
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


needs_image = pytest.mark.skipif(
    not _image_present(), reason="docker or the pinned semgrep image is not available locally"
)

SINK = "import subprocess\n\n\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n"
RULE = "aegis.python.subprocess-shell-true"


def _big_py(size: int) -> str:
    return SINK + "#" * (size - len(SINK) - 1) + "\n"


# Semgrep 1.187.0 が既定で検査しないディレクトリ名（実測。.git は Git の木に載らないので除く）
FORMERLY_IGNORED = {
    f"{d}/m.py": SINK
    for d in (
        "tests",
        "test",
        "vendor",
        "build",
        "dist",
        "node_modules/x",
        ".venv",
        ".tox",
        ".env",
        ".hg",
        ".svn",
        ".npm",
        ".yarn",
        "sub/tests",
    )
}
BIG = {"app/big.py": _big_py(1_100_000)}


def _snapshot(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    sha = make_repo(repo, files)
    snap = tmp_path / "work" / "snap"
    snap.parent.mkdir()
    export_snapshot(repo, sha, snap)
    return snap


def _scan(snap: Path):  # type: ignore[no-untyped-def]
    return SemgrepScanner(DockerRunner()).scan(ScanRequest(snap, "python-static-v1", "p"))


def _found(result) -> set[str]:  # type: ignore[no-untyped-def]
    return {o.relative_path for o in result.observations if o.rule_id == RULE}


@needs_image
def test_real_semgrep_scans_formerly_ignored_dirs(tmp_path: Path) -> None:
    snap = _snapshot(tmp_path, {"app/main.py": SINK, **FORMERLY_IGNORED})
    result = _scan(snap)
    assert result.status is ScannerRunStatus.SUCCESS, result.notes
    assert result.coverage_gaps == ()
    assert _found(result) == {"app/main.py", *FORMERLY_IGNORED}


@needs_image
def test_real_semgrep_too_large_is_still_partial(tmp_path: Path) -> None:
    snap = _snapshot(tmp_path, {"app/main.py": SINK, "tests/x.py": SINK, **BIG})
    assert (snap / "app" / "big.py").stat().st_size == 1_100_000
    result = _scan(snap)
    assert result.status is ScannerRunStatus.PARTIAL, result.notes
    assert dict(result.coverage_gaps) == {"too_large": 1}
    assert _found(result) == {"app/main.py", "tests/x.py"}


@needs_image
def test_real_semgrep_without_skips_is_success(tmp_path: Path) -> None:
    """対照: ちょうど 1,000,000 バイトは検査される。飛ばされなければ success・欠けなし。"""

    snap = _snapshot(tmp_path, {"app/main.py": SINK, "app/exact.py": _big_py(1_000_000)})
    result = _scan(snap)
    assert result.status is ScannerRunStatus.SUCCESS, result.notes
    assert result.coverage_gaps == ()
    assert _found(result) == {"app/main.py", "app/exact.py"}


@needs_image
def test_target_semgrepignore_in_snapshot_cannot_hide_files(tmp_path: Path) -> None:
    """多重防御: 仮にスナップショットに .semgrepignore があっても、Semgrep はそれを使わない。"""

    root = tmp_path / "snap"
    for rel, body in {
        "app/main.py": SINK,
        "tests/x.py": SINK,
        ".semgrepignore": "app/\n*.py\n",
        "app/.semgrepignore": "*\n",
    }.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    for dirpath, _dirs, files in os.walk(root):
        os.chmod(dirpath, 0o755)  # noqa: S103 - 合成フィクスチャを検査コンテナ（別利用者）に読ませる
        for name in files:
            os.chmod(os.path.join(dirpath, name), 0o644)
    result = _scan(root)
    assert result.status is ScannerRunStatus.SUCCESS, result.notes
    assert _found(result) == {"app/main.py", "tests/x.py"}


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _commit(c: Ctx, files: dict[str, str]) -> str:
    for rel, body in files.items():
        p = c.repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    git(c.repo, "add", "-A")
    git(c.repo, "commit", "-q", "-m", "synthetic files")
    return git(c.repo, "rev-parse", "HEAD")


def _final_transition(c: Ctx, run_id: uuid.UUID) -> dict[str, object]:
    with c.db() as db:
        rows = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "run.transition", AuditEvent.entity_id == str(run_id)
            )
        ).all()
        return dict(json.loads(rows[-1].metadata_redacted))


def _observed(c: Ctx) -> set[str]:
    with c.db() as db:
        return {
            o.relative_path
            for o in db.scalars(select(ObservationRow).where(ObservationRow.rule_id == RULE))
        }


@needs_image
def test_real_semgrep_scan_run_with_big_file_is_partial_and_reported(ctx: Ctx) -> None:
    sha = _commit(ctx, {**FORMERLY_IGNORED, **BIG})
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [SemgrepScanner(DockerRunner())])
    assert (run.status, run.error_code) == (RunStatus.PARTIAL.value, "scan_incomplete")
    assert _final_transition(ctx, run_id)["scanner_coverage_gaps"] == ["semgrep:too_large:1"]
    r = ctx.h.client.get(f"/api/v1/runs/{run_id}/report", params={"format": "json"})
    (line,) = [n for n in r.json()["not_scanned"] if "検査できなかったファイル" in n]
    assert "大きすぎる" in line and "1 件" in line and "既定の除外" not in line
    # 以前は黙って飛ばされていたディレクトリの指摘が取り込まれる
    assert _observed(ctx) == set(FORMERLY_IGNORED)


@needs_image
def test_real_semgrep_scan_run_with_formerly_ignored_dirs_completes(ctx: Ctx) -> None:
    """何も飛ばされなければ completed。tests/ vendor/ 等の指摘も取り込まれる。"""

    sha = _commit(ctx, FORMERLY_IGNORED)
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [SemgrepScanner(DockerRunner())])
    assert (run.status, run.error_code) == (RunStatus.COMPLETED.value, None)
    assert "scanner_coverage_gaps" not in _final_transition(ctx, run_id)
    assert _observed(ctx) == set(FORMERLY_IGNORED)


@needs_image
def test_repo_semgrepignore_is_not_exported_and_cannot_hide_files(ctx: Ctx) -> None:
    """対象リポジトリの .semgrepignore は書き出されず（AL-039 以降）、検査を外せない。"""

    sha = _commit(
        ctx,
        {".semgrepignore": "app/\ntests/\n*.py\n", "app/.semgrepignore": "*\n", "tests/x.py": SINK},
    )
    snap = ctx.h.settings.work_dir / "probe-snap"
    info = export_snapshot(ctx.repo, sha, snap)
    assert not (snap / ".semgrepignore").exists()
    assert not (snap / "app" / ".semgrepignore").exists()
    assert (".semgrepignore", "scanner_control_file") in info.skipped
    shutil.rmtree(snap)

    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [SemgrepScanner(DockerRunner())])
    assert (run.status, run.error_code) == (RunStatus.COMPLETED.value, None)
    assert _observed(ctx) == {"tests/x.py"}


@needs_image
def test_real_semgrep_scan_run_without_skips_completes(ctx: Ctx) -> None:
    """対照: FILES（app/ の 2 ファイル）だけなら completed のまま。"""

    assert all(rel.startswith("app/") for rel in FILES)
    run_id = ctx.start()
    run = ctx.execute(run_id, [SemgrepScanner(DockerRunner())])
    assert run.status == RunStatus.COMPLETED.value, run.error_code
    assert "scanner_coverage_gaps" not in _final_transition(ctx, run_id)
