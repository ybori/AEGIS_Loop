"""AL-013 / T05: 実 Docker + 実 Trivy での統合テスト。

Docker が無ければ skip。環境依存のため safety マーカーは付けない（マッピング・鮮度ロジック
自体は test_trivy_adapter.py が Docker 非依存・safety で保証する）。

流れ（ADR-007 §3）: 信頼済み管理工程が DB を一度だけ取得（ネットワークあり）→ 検査コンテナは
その DB を読み取り専用で使い、ネットワークなしでオフライン検査する。レジストリの 429 や
DB 取得失敗時は gracefully skip。
"""

import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_adapters.trivy import TRIVY_IMAGE, DockerTrivyRunner, TrivyScanner, fetch_db
from aegis_core.scanning import Category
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


def _ensure_image() -> None:
    assert DOCKER is not None
    present = (
        subprocess.run(  # noqa: S603
            [DOCKER, "image", "inspect", TRIVY_IMAGE], capture_output=True, timeout=30, check=False
        ).returncode
        == 0
    )
    if present:
        return
    pull = subprocess.run(  # noqa: S603
        [DOCKER, "pull", "-q", TRIVY_IMAGE], capture_output=True, timeout=300, check=False
    )
    if pull.returncode != 0:
        pytest.skip(f"trivy image unavailable (registry rate limit?): {pull.stderr[:200]}")


@docker
def test_real_trivy_offline_scan(tmp_path: Path, repo_root: Path) -> None:
    _ensure_image()
    cache = tmp_path / "cache"
    cache.mkdir()

    # 管理工程: DB を一度だけ取得（ネットワークあり・書き込み可）。
    try:
        fetch_db(cache)
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        pytest.skip(f"trivy DB download failed (rate limit / network?): {stderr[:200]}")
    except subprocess.TimeoutExpired:
        pytest.skip("trivy DB download timed out")

    if not (cache / "db" / "metadata.json").exists():
        pytest.skip("trivy DB metadata not present after download")

    snapshot = repo_root / "fixtures" / "synthetic-app"
    assert (snapshot / "requirements.txt").read_text().strip() == "requests==2.19.0"

    scanner = TrivyScanner(db_cache_dir=cache, runner=DockerTrivyRunner())
    result = scanner.scan(
        ScanRequest(snapshot_dir=snapshot, profile="deps-v1", project_id="integration")
    )

    # DB は直前に取得しているので新鮮 → success。検査自体は使用可能であること。
    assert result.is_usable(), f"status={result.status} notes={result.notes}"
    assert result.status is ScannerRunStatus.SUCCESS
    assert result.db_updated_at is not None
    # requests 2.19.0 は既知脆弱性あり（ADR-007 検証で 5 件）。
    assert result.observations, "expected known vulns for requests==2.19.0"
    assert all(o.category is Category.COMPONENTS for o in result.observations)
    assert all(o.relative_path == "requirements.txt" for o in result.observations)
    assert all(o.rule_id.startswith("CVE-") for o in result.observations)
