"""AL-085: 実 Semgrep（固定イメージ 1.187.0）が既定で飛ばすファイルを欠けとして記録する。

Docker が無い・固定イメージがローカルに無い場合は skip する（イメージを取得しない）。skip し得るので
safety マーカーは付けない（同じ性質は tests/contract/test_semgrep_skips.py と
tests/integration/test_scan_worker_scanner_gaps.py が Docker 非依存・safety で保証する）。
フィクスチャは実行時に作る合成リポジトリだけ（1 MB を超える .py も決定的な内容で作る）。
"""

from __future__ import annotations

import json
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
from aegis_api.snapshot import export_snapshot
from aegis_core.states import RunStatus, ScannerRunStatus
from tests.integration.test_scan_worker import FILES, Ctx, _setup
from tests.repo_support import git, make_repo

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


def _big_py(size: int) -> str:
    return SINK + "#" * (size - len(SINK) - 1) + "\n"


SKIPPED = {
    "tests/x.py": SINK,
    "vendor/y.py": SINK,
    "build/g.py": SINK,
    "sub/tests/n.py": SINK,
    "app/big.py": _big_py(1_100_000),
}


def _snapshot(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    sha = make_repo(repo, files)
    snap = tmp_path / "work" / "snap"
    snap.parent.mkdir()
    export_snapshot(repo, sha, snap)
    return snap


@needs_image
def test_real_semgrep_default_skips_are_partial(tmp_path: Path) -> None:
    snap = _snapshot(tmp_path, {"app/main.py": SINK, **SKIPPED})
    assert (snap / "app" / "big.py").stat().st_size == 1_100_000
    result = SemgrepScanner(DockerRunner()).scan(ScanRequest(snap, "python-static-v1", "p"))
    assert result.status is ScannerRunStatus.PARTIAL, result.notes
    assert dict(result.coverage_gaps) == {"excluded_by_default": 4, "too_large": 1}
    assert {o.relative_path for o in result.observations} == {"app/main.py"}


@needs_image
def test_real_semgrep_without_skips_is_success(tmp_path: Path) -> None:
    """対照: 飛ばされるファイルが無ければ従来どおり success・欠けなし。"""

    snap = _snapshot(tmp_path, {"app/main.py": SINK, "app/exact.py": _big_py(1_000_000)})
    result = SemgrepScanner(DockerRunner()).scan(ScanRequest(snap, "python-static-v1", "p"))
    assert result.status is ScannerRunStatus.SUCCESS, result.notes
    assert result.coverage_gaps == ()
    assert {o.relative_path for o in result.observations} == {"app/main.py", "app/exact.py"}


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _final_transition(c: Ctx, run_id: uuid.UUID) -> dict[str, object]:
    with c.db() as db:
        rows = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "run.transition", AuditEvent.entity_id == str(run_id)
            )
        ).all()
        return dict(json.loads(rows[-1].metadata_redacted))


@needs_image
def test_real_semgrep_scan_run_is_partial_and_reported(ctx: Ctx) -> None:
    for rel, body in SKIPPED.items():
        p = ctx.repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    git(ctx.repo, "add", "-A")
    git(ctx.repo, "commit", "-q", "-m", "skipped by semgrep defaults")
    sha = git(ctx.repo, "rev-parse", "HEAD")

    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, [SemgrepScanner(DockerRunner())])
    assert (run.status, run.error_code) == (RunStatus.PARTIAL.value, "scan_incomplete")
    assert _final_transition(ctx, run_id)["scanner_coverage_gaps"] == [
        "semgrep:excluded_by_default:4",
        "semgrep:too_large:1",
    ]
    r = ctx.h.client.get(f"/api/v1/runs/{run_id}/report", params={"format": "json"})
    (line,) = [n for n in r.json()["not_scanned"] if "検査できなかったファイル" in n]
    assert "4 件" in line and "1 件" in line


@needs_image
def test_real_semgrep_scan_run_without_skips_completes(ctx: Ctx) -> None:
    """対照: FILES（app/ の 2 ファイル）だけなら completed のまま。"""

    assert all(rel.startswith("app/") for rel in FILES)
    run_id = ctx.start()
    run = ctx.execute(run_id, [SemgrepScanner(DockerRunner())])
    assert run.status == RunStatus.COMPLETED.value, run.error_code
    assert "scanner_coverage_gaps" not in _final_transition(ctx, run_id)
