"""AL-012 / T04: 実 Docker での Semgrep 検査（合成フィクスチャ）。

Docker が無ければ skip。環境依存のため safety マーカーは付けない（マッピング・契約は
tests/contract/test_semgrep_adapter.py が Docker 非依存・safety で保証する）。
合成アプリ fixtures/synthetic-app に対して実 Semgrep を走らせ、期待する 2 指摘を確認する。
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_adapters.semgrep import IMAGE_PIN, DockerRunner, SemgrepScanner
from aegis_core.states import ScannerRunStatus

DOCKER = shutil.which("docker")


def _docker_ready() -> bool:
    if DOCKER is None:
        return False
    try:
        return (
            subprocess.run(  # noqa: S603
                [DOCKER, "info"], capture_output=True, timeout=10, check=False
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


docker = pytest.mark.skipif(not _docker_ready(), reason="docker not available")


@docker
def test_real_semgrep_reports_expected_findings(repo_root: Path) -> None:
    assert DOCKER is not None
    present = (
        subprocess.run(  # noqa: S603
            [DOCKER, "image", "inspect", IMAGE_PIN.image_ref],
            capture_output=True,
            timeout=30,
            check=False,
        ).returncode
        == 0
    )
    if not present:
        pull = subprocess.run(  # noqa: S603
            [DOCKER, "pull", "-q", IMAGE_PIN.image_ref],
            capture_output=True,
            timeout=300,
            check=False,
        )
        if pull.returncode != 0:
            pytest.skip("semgrep image unavailable (registry rate limit?)")

    snapshot = repo_root / "fixtures" / "synthetic-app"
    request = ScanRequest(snapshot_dir=snapshot, profile="python-static-v1", project_id="proj-1")
    result = SemgrepScanner(DockerRunner()).scan(request)

    assert result.status in (ScannerRunStatus.SUCCESS, ScannerRunStatus.PARTIAL)
    assert result.is_usable()
    found = {(o.rule_id, o.relative_path) for o in result.observations}
    assert ("aegis.python.subprocess-shell-true", "app/tasks.py") in found
    assert ("aegis.python.yaml-unsafe-load", "app/config.py") in found
    # extra.lines 由来のコード片が safe_summary に入っていないこと
    for obs in result.observations:
        assert "yaml.load" not in obs.safe_summary or obs.safe_summary.startswith("yaml.load used")
