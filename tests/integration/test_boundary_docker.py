"""AL-009 / T03: 実 Docker での静的境界検証。

Docker が無ければ skip。safety 付き（AL-115、SKIP 不可）。（境界ロジック自体は
test_boundary_check.py / test_isolation.py が Docker 非依存・safety で保証する）。
"""

import secrets
import shutil
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager

import pytest

from aegis_api.boundary_check import (
    _LAB_HARDENING,
    _TARGET_CMD,
    PROBE_IMAGE,
    DockerLabRunner,
    DockerRunner,
    check_dynamic_container_boundary,
    check_dynamic_vm_boundary,
    check_static_container_boundary,
    docker_container_lab,
    docker_host_ips,
)
from aegis_core.isolation import ProbeName
from aegis_core.safety import BoundaryStatus

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety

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
    report = check_static_container_boundary(DockerRunner(), host_ips=docker_host_ips())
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
        report = check_dynamic_container_boundary(lab, host_ips=docker_host_ips())
    failed = [r.name.value for r in report.failed()]
    assert report.status() is BoundaryStatus.VERIFIED, f"failed probes: {failed}"
    # AL-058: lo だけ・経路なしの netns であることも測られている。
    assert ProbeName.NETNS_LOOPBACK_ONLY in report.passed_names


@contextmanager
def _misconfigured_bridge_target() -> Iterator[DockerLabRunner]:
    """設定ミスの模擬（テスト専用）: 対象を --network bridge で起動する。製品のラボは常に none。"""

    assert DOCKER is not None
    name = f"aegis-lab-misconf-{secrets.token_hex(6)}"
    subprocess.run(  # noqa: S603 - 固定テンプレート
        [
            DOCKER,
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "--network",
            "bridge",
            *_LAB_HARDENING,
            PROBE_IMAGE,
            "sh",
            "-c",
            _TARGET_CMD,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    try:
        yield DockerLabRunner(target_name=name)
    finally:
        subprocess.run(  # noqa: S603 - 固定テンプレート
            [DOCKER, "rm", "-f", name], capture_output=True, text=True, timeout=60, check=False
        )


@docker
def test_bridge_network_lab_is_not_verified() -> None:
    """AL-058（AL-054 L-1）: ホストへ届く網（--network bridge）のラボは VERIFIED にならない。

    修正前はホストを host.docker.internal（Linux では既定で解決できない）で測っていたため、
    同じ網で no_host_loopback が合格していた（172.17.0.1 へは到達できた）。
    """

    _ensure_probe_image()
    with _misconfigured_bridge_target() as lab:
        report = check_dynamic_container_boundary(lab, host_ips=docker_host_ips())
    failed = {r.name for r in report.failed()}
    assert report.status() is not BoundaryStatus.VERIFIED
    assert ProbeName.NETNS_LOOPBACK_ONLY in failed
    assert ProbeName.NO_HOST_LOOPBACK in failed
