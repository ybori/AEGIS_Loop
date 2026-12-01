"""AL-009 / T03: 実 Docker での静的境界検証。

Docker が無ければ skip。環境依存のため safety マーカーは付けない（境界ロジック自体は
test_boundary_check.py / test_isolation.py が Docker 非依存・safety で保証する）。
"""

import shutil
import subprocess

import pytest

from aegis_api.boundary_check import (
    PROBE_IMAGE,
    DockerRunner,
    check_dynamic_container_boundary,
    check_dynamic_vm_boundary,
    check_static_container_boundary,
    docker_container_lab,
)
from aegis_core.safety import BoundaryStatus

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
def test_real_static_boundary_is_verified() -> None:
    assert DOCKER is not None
    present = (
        subprocess.run(  # noqa: S603
            [DOCKER, "image", "inspect", PROBE_IMAGE], capture_output=True, timeout=30, check=False
        ).returncode
        == 0
    )
    if not present:
        pull = subprocess.run(  # noqa: S603
            [DOCKER, "pull", "-q", PROBE_IMAGE], capture_output=True, timeout=120, check=False
        )
        if pull.returncode != 0:
            pytest.skip("probe image unavailable (registry rate limit?)")
    report = check_static_container_boundary(DockerRunner())
    failed = [r.name.value for r in report.failed()]
    assert report.status() is BoundaryStatus.VERIFIED, f"failed probes: {failed}"


@docker
def test_real_dynamic_vm_boundary_not_verified() -> None:
    assert check_dynamic_vm_boundary(DockerRunner()).status() is not BoundaryStatus.VERIFIED


def _ensure_probe_image() -> None:
    assert DOCKER is not None
    present = (
        subprocess.run(  # noqa: S603
            [DOCKER, "image", "inspect", PROBE_IMAGE], capture_output=True, timeout=30, check=False
        ).returncode
        == 0
    )
    if not present:
        pull = subprocess.run(  # noqa: S603
            [DOCKER, "pull", "-q", PROBE_IMAGE], capture_output=True, timeout=120, check=False
        )
        if pull.returncode != 0:
            pytest.skip("probe image unavailable (registry rate limit?)")


@docker
def test_real_container_lab_boundary_is_verified() -> None:
    """ADR-024: 実 Docker で能動検査コンテナラボの境界が VERIFIED になる。

    対象を network=none で起動し検査器を対象の netns に参加させると、外部・ホスト・
    メタデータへ到達できず、対象のループバックにだけ届くことを確認する。
    """

    _ensure_probe_image()
    with docker_container_lab() as lab:
        report = check_dynamic_container_boundary(lab)
    failed = [r.name.value for r in report.failed()]
    assert report.status() is BoundaryStatus.VERIFIED, f"failed probes: {failed}"
