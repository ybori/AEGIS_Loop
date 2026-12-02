"""隔離境界の状態提供（AL-007/AL-009）。

起動時に静的コンテナ境界を実検証し（boundary_check）、その結果を保持する。
検証できない（Docker 不可・プローブ失敗）場合は UNVERIFIED のままで、動的・能動機能は無効。
動的 VM 境界は VM 方式が無いため常に UNVERIFIED（AL-009）。

利用者が設定 `accept_container_test_boundary=true` を指定した場合でも、実検証が
FAILED なら VERIFIED にしない（設定は実測を上書きできない）。
"""

from __future__ import annotations

import logging
from collections.abc import Mapping

from aegis_core.safety import BoundaryKind, BoundaryStatus

from .boundary_check import DockerRunner, check_static_container_boundary, docker_host_ips
from .settings import Settings

log = logging.getLogger("aegis.boundaries")


def measure_static_boundary(settings: Settings) -> BoundaryStatus:
    """静的コンテナ境界を実測する。利用者が受け入れ設定をしていなければ測らず UNVERIFIED。"""

    if not settings.accept_container_test_boundary:
        return BoundaryStatus.UNVERIFIED
    try:
        report = check_static_container_boundary(DockerRunner(), host_ips=docker_host_ips())
    except Exception as exc:
        log.warning("static boundary check failed to run: %s", type(exc).__name__)
        return BoundaryStatus.UNVERIFIED
    return report.status()


def current_boundaries(
    settings: Settings, static_status: BoundaryStatus | None = None
) -> Mapping[BoundaryKind, BoundaryStatus]:
    static = static_status if static_status is not None else BoundaryStatus.UNVERIFIED
    return {
        BoundaryKind.STATIC_CONTAINER: static,
        BoundaryKind.DYNAMIC_VM: BoundaryStatus.UNVERIFIED,
    }
