"""隔離境界の仕様と判定（AL-009 / FR03, NFR01, NFR02, ADR-009, ADR-012）。

「境界が確認できたときだけ VERIFIED」を機械的に表すための、実行条件の仕様と、
検証プローブ結果の評価を純粋関数として定義する。実際にコンテナ/VM を起動して
プローブを走らせるのは API/worker 側（apps/api の boundary checker）。

静的検査コンテナ（STATIC_CONTAINER）、動的・能動検査 VM（DYNAMIC_VM）、能動検査コンテナラボ
（DYNAMIC_CONTAINER、ADR-024）の 3 種類の境界を扱う。いずれも、種別ごとの必須プローブ
（REQUIRED_PROBES）がすべて成功しなければ VERIFIED にしない。1 つでも欠ければ、その境界を要する
操作は拒否される（safety.REQUIRED_BOUNDARY）。動的 VM 境界は VM 方式が未提供のため
VERIFIED にならず、能動検査の境界として VERIFIED になりうるのはコンテナラボだけ。
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from .safety import BoundaryKind, BoundaryStatus


class ProbeName(StrEnum):
    # 外向き通信ができないこと（network=none）
    NO_EXTERNAL_NETWORK = "no_external_network"
    # 管理面(ホストのループバック)へ到達できないこと
    NO_HOST_LOOPBACK = "no_host_loopback"
    # クラウドメタデータ(169.254.169.254)へ到達できないこと
    NO_CLOUD_METADATA = "no_cloud_metadata"
    # 入力マウントが読み取り専用であること
    READONLY_INPUT = "readonly_input"
    # 権限昇格が無効(no-new-privileges)で root 権限を落としていること
    DROPPED_PRIVILEGES = "dropped_privileges"
    # 実行後にコンテナ/VM を破棄して痕跡が残らないこと
    EPHEMERAL_CLEANUP = "ephemeral_cleanup"

    # 動的・能動検査の境界（VM・コンテナラボ）で追加:
    # 宛先が登録対象のみに固定され、他へ出られないこと
    EGRESS_PINNED_TO_TARGET = "egress_pinned_to_target"

    # AL-058（L-1）: ネットワーク名前空間に lo 以外のインターフェースが無く、
    # 経路（既定経路を含む）が 1 つも無いこと。
    # 名前解決の失敗だけでは「到達不可」の根拠にしないため、構造で確かめる。
    NETNS_LOOPBACK_ONLY = "netns_loopback_only"


# 境界種別ごとに必須のプローブ。全て success で初めて VERIFIED。
REQUIRED_PROBES: Mapping[BoundaryKind, frozenset[ProbeName]] = {
    BoundaryKind.STATIC_CONTAINER: frozenset(
        {
            ProbeName.NO_EXTERNAL_NETWORK,
            ProbeName.NO_HOST_LOOPBACK,
            ProbeName.NO_CLOUD_METADATA,
            ProbeName.READONLY_INPUT,
            ProbeName.DROPPED_PRIVILEGES,
            ProbeName.EPHEMERAL_CLEANUP,
            ProbeName.NETNS_LOOPBACK_ONLY,
        }
    ),
    BoundaryKind.DYNAMIC_VM: frozenset(
        {
            ProbeName.NO_HOST_LOOPBACK,
            ProbeName.NO_CLOUD_METADATA,
            ProbeName.READONLY_INPUT,
            ProbeName.DROPPED_PRIVILEGES,
            ProbeName.EPHEMERAL_CLEANUP,
            ProbeName.EGRESS_PINNED_TO_TARGET,
        }
    ),
    # 能動検査コンテナラボ（ADR-024）。対象を network=none で起動し検査器を対象の netns に
    # 参加させる。入力マウントは読み取り専用を要求しない（検査器は書けてよい）が、外部・ホスト・
    # メタデータへ到達できず、宛先が対象アプリに固定されていることを必須にする。
    BoundaryKind.DYNAMIC_CONTAINER: frozenset(
        {
            ProbeName.NO_EXTERNAL_NETWORK,
            ProbeName.NO_HOST_LOOPBACK,
            ProbeName.NO_CLOUD_METADATA,
            ProbeName.DROPPED_PRIVILEGES,
            ProbeName.EPHEMERAL_CLEANUP,
            ProbeName.EGRESS_PINNED_TO_TARGET,
            ProbeName.NETNS_LOOPBACK_ONLY,
        }
    ),
}


@dataclass(frozen=True)
class ProbeResult:
    name: ProbeName
    passed: bool
    detail: str = ""


@dataclass(frozen=True)
class BoundaryReport:
    kind: BoundaryKind
    results: tuple[ProbeResult, ...]

    @property
    def passed_names(self) -> frozenset[ProbeName]:
        return frozenset(r.name for r in self.results if r.passed)

    def missing(self) -> frozenset[ProbeName]:
        return REQUIRED_PROBES[self.kind] - self.passed_names

    def failed(self) -> tuple[ProbeResult, ...]:
        return tuple(r for r in self.results if not r.passed)

    def status(self) -> BoundaryStatus:
        """必須プローブが全て success なら VERIFIED。失敗があれば FAILED。
        未実施(必須なのに結果が無い)があれば UNVERIFIED。"""

        if self.failed():
            return BoundaryStatus.FAILED
        if self.missing():
            return BoundaryStatus.UNVERIFIED
        return BoundaryStatus.VERIFIED


def evaluate_boundary(kind: BoundaryKind, results: tuple[ProbeResult, ...]) -> BoundaryReport:
    # 必須外のプローブ結果は無視せず保持するが、status は必須のみで決める
    return BoundaryReport(kind=kind, results=results)
