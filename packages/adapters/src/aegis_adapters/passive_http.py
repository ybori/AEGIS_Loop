"""受動 HTTP 検査アダプター（AL-015 / FR07, T07）。

固定の合成 HTTP テスト（正常系）を対象アプリに流し、その応答を受動的に観察した結果を
取り込む。能動的な探索・攻撃は行わない（受動のみ）。

安全境界（最重要）:
- 動的検査は動的検査の境界（DYNAMIC_VM か、ADR-024 のコンテナラボ DYNAMIC_CONTAINER）が
  VERIFIED のときだけ実行できる。この判定は呼び出し側（ポリシー評価 AL-007、
  safety.REQUIRED_BOUNDARY）が行い、アダプター自身も渡された境界の報告を受け取って、
  VERIFIED でなければ取り込まず status=not_run を返す（多重防御）。アダプターは報告の
  種別は確かめず、状態だけを見る。
- 送信先は登録済み対象アプリのみ（ZAP 側の設定と egress 制御で固定する想定）。本アダプターは
  その結果の取り込みに責務を限定する。ZAP を起動する実行コードは無く（AL-052 の記録）、
  本アダプターは製品の経路から呼ばれない（取り込みの契約と試験だけ）。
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
# AL-078: 境界が VERIFIED でないときの注記。境界の種別は VM に限らない（ADR-024 のコンテナラボも
# ある）ことと、このアダプターは取り込むだけで ZAP を起動しないことを事実どおりに書く。
NOT_VERIFIED_NOTE = (
    "dynamic-test boundary (VM or ADR-024 container lab) not VERIFIED; passive HTTP results "
    "not ingested (this adapter only ingests results and does not start ZAP)"
)


@dataclass(frozen=True)
class PassiveHttpResult:
    """ZAP 受動検査の生結果（取り込み対象）。隔離境界の中で生成されマスク済みであることが前提。"""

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
        """渡された動的検査の境界が VERIFIED のときのみ結果を取り込む。未確認なら not_run。"""

        if boundary.status() is not BoundaryStatus.VERIFIED:
            return ScannerResult(
                scanner=self.name,
                kind=ScannerKind.PASSIVE_HTTP,
                version=self.version(),
                rule_namespace=RULE_NAMESPACE,
                status=ScannerRunStatus.NOT_RUN,
                observations=(),
                coverage="",
                notes=(NOT_VERIFIED_NOTE,),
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
