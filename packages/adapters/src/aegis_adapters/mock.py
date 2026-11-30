"""固定プロファイルのモックアダプター（AL-011 / T04, T08）。

決定的な合成結果を返す。契約テストと、実アダプター未導入時の開発に使う。
固定フィクスチャ（fixtures/expected）と対応する。
"""

from __future__ import annotations

from aegis_core.scanning import (
    Category,
    Observation,
    ScannerKind,
    ScannerResult,
)
from aegis_core.states import Confidence, ScannerRunStatus, Severity

from .base import ScanRequest, validate_result

_FIXED = (
    Observation(
        rule_id="aegis.python.subprocess-shell-true",
        relative_path="app/tasks.py",
        line=42,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.INPUT,
        safe_summary="subprocess called with shell=True",
        evidence_digest="a" * 64,
    ),
    Observation(
        rule_id="aegis.python.yaml-unsafe-load",
        relative_path="app/config.py",
        line=17,
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        category=Category.INPUT,
        safe_summary="yaml.load used without SafeLoader",
        evidence_digest="b" * 64,
    ),
)


class MockScanner:
    name = "mock"

    def capabilities(self) -> frozenset[str]:
        return frozenset({"static"})

    def version(self) -> str:
        return "mock-1"

    def scan(self, request: ScanRequest) -> ScannerResult:
        return validate_result(
            ScannerResult(
                scanner=self.name,
                kind=ScannerKind.STATIC,
                version=self.version(),
                rule_namespace="aegis",
                status=ScannerRunStatus.SUCCESS,
                observations=_FIXED,
                coverage="python files under app/",
                duration_ms=5,
                rules_digest="c" * 64,
            )
        )
