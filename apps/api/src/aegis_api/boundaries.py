"""隔離境界の状態提供（AL-007/AL-009）。

起動時に静的コンテナ境界を実検証し（boundary_check）、その結果を保持する。
検証できない（Docker 不可・プローブ失敗）場合は UNVERIFIED のままで、静的コンテナ境界を
要する操作（静的検査・再検証）は拒否される。SARIF 取り込みは境界を使わない独自の操作
（``import_findings``、ADR-028）で、ここの結果に依らない。

`current_boundaries` が返すのは静的コンテナ境界と動的 VM 境界だけ。動的 VM 境界は VM 方式が
未提供のため常に UNVERIFIED（AL-009）。能動検査コンテナラボの境界（DYNAMIC_CONTAINER、ADR-024）は
ここでは扱わない: ラボ（`boundary_check.AppLab`）を使う連続検査・再検証が送信ごとに測る（AL-122）。
能動検査は API・CLI に配線していない（AL-058 の時点）ため、API の判定に START_DYNAMIC_SCAN は無い。

設定 `accept_static_container_boundary` が false（既定）なら静的境界を測らず UNVERIFIED のまま
（ADR-028、脅威モデル §8 G7）。測るかどうかはこの設定だけで決まり、対象のテスト実行の受け入れ
（`accept_target_test_execution`）には依らない。true を指定した場合でも、実検証が FAILED なら
VERIFIED にしない（設定は実測を上書きできない）。
"""

from __future__ import annotations

import logging
from collections.abc import Mapping

from aegis_core.safety import BoundaryKind, BoundaryStatus

from .boundary_check import DockerRunner, check_static_container_boundary, docker_host_ips
from .settings import Settings

log = logging.getLogger("aegis.boundaries")


def measure_static_boundary(settings: Settings) -> BoundaryStatus:
    """静的コンテナ境界を実測する。静的境界を受け入れていなければ測らず UNVERIFIED（ADR-028）。"""

    if not settings.accept_static_container_boundary:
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
