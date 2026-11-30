"""隔離境界の状態提供（AL-007 で参照、実測は AL-009）。

現時点では境界の実検証機構が無いため、既定で全境界 UNVERIFIED を返す。
静的コンテナ境界のみ、利用者が設定 `accept_container_test_boundary=true` で
明示的に受け入れた場合に VERIFIED とする（ADR-009）。動的 VM は常に UNVERIFIED
（AL-009 の実装まで動的・能動機能は無効）。
"""

from __future__ import annotations

from collections.abc import Mapping

from aegis_core.safety import BoundaryKind, BoundaryStatus

from .settings import Settings


def current_boundaries(settings: Settings) -> Mapping[BoundaryKind, BoundaryStatus]:
    static = (
        BoundaryStatus.VERIFIED
        if settings.accept_container_test_boundary
        else BoundaryStatus.UNVERIFIED
    )
    return {
        BoundaryKind.STATIC_CONTAINER: static,
        BoundaryKind.DYNAMIC_VM: BoundaryStatus.UNVERIFIED,
    }
