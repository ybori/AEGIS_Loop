"""受動 HTTP 検査アダプター（AL-015 / FR07, T07）。

固定の合成 HTTP テスト（正常系）を対象アプリに流し、その応答を受動的に観察した結果を
取り込む。能動的な探索・攻撃は行わない（受動のみ）。

安全境界（最重要）:
- 動的検査は専用 VM 境界が VERIFIED のときだけ実行できる。境界が未確認なら実行せず、
  status=not_run（または error）を返す。この判定は呼び出し側（ポリシー評価 AL-007）でも
  行うが、アダプター自身も境界状態を受け取り、未確認なら何もしない（多重防御）。
- 送信先は登録済み対象アプリのみ（ZAP 側の設定と egress 制御で固定）。本アダプターは
  その結果の取り込みに責務を限定する。
"""

from __future__ import annotations

from dataclasses import dataclass

from aegis_core.isolation import BoundaryReport
from aegis_core.safety import BoundaryStatus
from aegis_core.scanning import (
    Observation,
    ScannerKind,
    ScannerResult,
)
from aegis_core.states import ScannerRunStatus

from .base import validate_result

PASSIVE_SCANNER = "zap-passive"
PASSIVE_VERSION = "2.17.1"
RULE_NAMESPACE = "zap"


@dataclass(frozen=True)
class PassiveHttpResult:
    """ZAP 受動検査の生結果（取り込み対象）。VM 側で生成されマスク済み。"""

    status: ScannerRunStatus
    observations: tuple[Observation, ...]
    coverage: str
    duration_ms: int | None = None


class PassiveHttpAdapter:
    name = PASSIVE_SCANNER

    def capabilities(self) -> frozenset[str]:
        return frozenset({"passive_http"})

    def version(self) -> str:
        return PASSIVE_VERSION

    def ingest(self, boundary: BoundaryReport, result: PassiveHttpResult | None) -> ScannerResult:
        """VM 境界が VERIFIED のときのみ結果を取り込む。未確認なら not_run。"""

        if boundary.status() is not BoundaryStatus.VERIFIED:
            return ScannerResult(
                scanner=self.name,
                kind=ScannerKind.PASSIVE_HTTP,
                version=self.version(),
                rule_namespace=RULE_NAMESPACE,
                status=ScannerRunStatus.NOT_RUN,
                observations=(),
                coverage="",
                notes=("dynamic VM boundary not verified; passive HTTP scan disabled",),
            )
        if result is None:
            return ScannerResult(
                scanner=self.name,
                kind=ScannerKind.PASSIVE_HTTP,
                version=self.version(),
                rule_namespace=RULE_NAMESPACE,
                status=ScannerRunStatus.ERROR,
                observations=(),
                coverage="",
                error_code="no_result",
            )
        return validate_result(
            ScannerResult(
                scanner=self.name,
                kind=ScannerKind.PASSIVE_HTTP,
                version=self.version(),
                rule_namespace=RULE_NAMESPACE,
                status=result.status,
                observations=result.observations,
                coverage=result.coverage,
                duration_ms=result.duration_ms,
            )
        )
