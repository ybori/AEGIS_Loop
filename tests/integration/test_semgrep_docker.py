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


# PyGoat 検証（2026-11-30）で判明した検出漏れの回帰。
# 行番号は fixtures/semgrep-cases/app/positive.py。
EXPECTED_CASES = {
    ("aegis.python.subprocess-shell-true", 11),
    ("aegis.python.subprocess-shell-true", 12),
    ("aegis.python.subprocess-shell-true", 13),
    ("aegis.python.yaml-unsafe-load", 14),
    ("aegis.python.yaml-unsafe-load", 15),
    ("aegis.python.yaml-unsafe-load", 16),
    ("aegis.python.pickle-load", 17),
    ("aegis.python.eval-dynamic", 18),
    ("aegis.python.eval-dynamic", 19),
    ("aegis.python.yaml-unsafe-load", 20),
}


@docker
def test_rule_cases_detected_without_false_positives(repo_root: Path) -> None:
    present = (
        subprocess.run(  # noqa: S603
            [str(DOCKER), "image", "inspect", IMAGE_PIN.image_ref],
            capture_output=True,
            timeout=30,
            check=False,
        ).returncode
        == 0
    )
    if not present:
        pytest.skip("semgrep image unavailable")
    snapshot = repo_root / "fixtures" / "semgrep-cases"
    request = ScanRequest(snapshot_dir=snapshot, profile="python-static-v1", project_id="p")
    result = SemgrepScanner(DockerRunner()).scan(request)
    assert result.status is ScannerRunStatus.SUCCESS
    got = {(o.rule_id, o.line) for o in result.observations if o.relative_path == "app/positive.py"}
    assert got == EXPECTED_CASES
    assert not [o for o in result.observations if o.relative_path == "app/negative.py"]


# AL-040: 追加ルール（行番号は fixtures/semgrep-cases/app/positive_al040.py と proj/settings.py）
EXPECTED_AL040 = {
    ("aegis.python.hardcoded-secret-key", "app/positive_al040.py", 11),
    ("aegis.python.sql-string-build", "app/positive_al040.py", 16),
    ("aegis.python.sql-string-build", "app/positive_al040.py", 17),
    ("aegis.python.sql-string-build", "app/positive_al040.py", 18),
    ("aegis.python.sql-string-build", "app/positive_al040.py", 20),
    ("aegis.python.sql-string-build", "app/positive_al040.py", 21),
    ("aegis.python.weak-password-hash", "app/positive_al040.py", 25),
    ("aegis.python.template-injection", "app/positive_al040.py", 29),
    ("aegis.python.ssrf-request-url", "app/positive_al040.py", 35),
    ("aegis.python.jwt-signature-not-verified", "app/positive_al040.py", 39),
    ("aegis.python.debug-enabled", "app/positive_al040.py", 43),
    ("aegis.python.debug-enabled", "proj/settings.py", 2),
    ("aegis.python.hardcoded-secret-key", "proj/settings.py", 3),
    ("aegis.python.template-autoescape-off", "app/positive_al040b.py", 9),
    ("aegis.python.template-autoescape-off", "app/positive_al040b.py", 10),
    ("aegis.python.path-from-parameter", "app/positive_al040b.py", 14),
    ("aegis.python.dynamic-import", "app/positive_al040b.py", 19),
}


@docker
def test_al040_rules_detected_without_false_positives(repo_root: Path) -> None:
    present = (
        subprocess.run(  # noqa: S603
            [str(DOCKER), "image", "inspect", IMAGE_PIN.image_ref],
            capture_output=True,
            timeout=30,
            check=False,
        ).returncode
        == 0
    )
    if not present:
        pytest.skip("semgrep image unavailable")
    snapshot = repo_root / "fixtures" / "semgrep-cases"
    request = ScanRequest(snapshot_dir=snapshot, profile="python-static-v1", project_id="p")
    result = SemgrepScanner(DockerRunner()).scan(request)
    assert result.status is ScannerRunStatus.SUCCESS
    got = {
        (o.rule_id, o.relative_path, o.line)
        for o in result.observations
        if o.relative_path
        in ("app/positive_al040.py", "app/positive_al040b.py", "proj/settings.py")
    }
    assert got == EXPECTED_AL040
    negatives = ("app/negative_al040.py", "app/negative_al040b.py")
    assert not [o for o in result.observations if o.relative_path in negatives]


@docker
def test_scan_succeeds_under_strict_umask(tmp_path: Path) -> None:
    """回帰: serve/worker の umask 077 下で書き出したスナップショットを実 Semgrep で検査できる。"""
    import os

    from aegis_api.snapshot import export_snapshot
    from tests.repo_support import make_repo

    repo = tmp_path / "r"
    sha = make_repo(repo, {"app/t.py": "import subprocess\nsubprocess.run(c, shell=True)\n"})
    old = os.umask(0o077)
    try:
        (tmp_path / "work").mkdir()
        snap = tmp_path / "work" / "snap"
        export_snapshot(repo, sha, snap)
        result = SemgrepScanner(DockerRunner()).scan(ScanRequest(snap, "python-static-v1", "p"))
    finally:
        os.umask(old)
    assert result.status is ScannerRunStatus.SUCCESS, result.notes
    assert {o.rule_id for o in result.observations} == {"aegis.python.subprocess-shell-true"}
