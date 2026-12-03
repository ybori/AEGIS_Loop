"""ADR-019: Opengrep の有効化設定、検査・再検証の検査器構成と重複除去の配線（Docker 不要）。"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_adapters.opengrep import ENABLE_OPENGREP_DEFAULT
from aegis_api import scan_worker
from aegis_api.routes.repairs import _default_verify_scanners
from aegis_api.scan_worker import PYTHON_STATIC_V1, scanners_for_profile
from aegis_api.settings import Settings, load_settings
from aegis_core.scanning import Category, Observation, ScannerKind, ScannerResult
from aegis_core.states import Confidence, ScannerRunStatus, Severity

pytestmark = pytest.mark.safety


def test_enable_opengrep_default_and_strict(tmp_path: Path) -> None:
    assert load_settings(tmp_path).enable_opengrep is ENABLE_OPENGREP_DEFAULT
    assert Settings(data_dir=tmp_path).enable_opengrep is ENABLE_OPENGREP_DEFAULT
    (tmp_path / "config.toml").write_text("enable_opengrep = true\n")
    assert load_settings(tmp_path).enable_opengrep is True
    (tmp_path / "config.toml").write_text("enable_opengrep = 1\n")
    with pytest.raises(ValueError, match="enable_opengrep"):
        load_settings(tmp_path)


def test_profile_with_opengrep_when_enabled(tmp_path: Path) -> None:
    names = [s.name for s in scanners_for_profile(PYTHON_STATIC_V1, trivy_db_dir=tmp_path)]
    assert "opengrep" not in names
    got = scanners_for_profile(
        PYTHON_STATIC_V1, trivy_db_dir=tmp_path, enable_bandit=True, enable_opengrep=True
    )
    assert [s.name for s in got] == ["semgrep", "gitleaks", "trivy", "bandit", "opengrep"]
    assert scanners_for_profile("other", trivy_db_dir=tmp_path, enable_opengrep=True) == []


def test_verify_scanners_follow_the_same_setting() -> None:
    assert "opengrep" not in [s.name for s in _default_verify_scanners()]
    assert [s.name for s in _default_verify_scanners(enable_opengrep=True)] == [
        "semgrep",
        "gitleaks",
        "opengrep",
    ]


def _obs(rule_id: str, path: str, line: int) -> Observation:
    return Observation(
        rule_id=rule_id,
        relative_path=path,
        line=line,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        category=Category.INPUT,
        safe_summary="fixed summary",
        evidence_digest="0" * 64,
    )


class _Fixed:
    def __init__(self, name: str, namespace: str, *obs: Observation) -> None:
        self.name = name
        self._result = ScannerResult(
            scanner=name,
            kind=ScannerKind.STATIC,
            version="1",
            rule_namespace=namespace,
            status=ScannerRunStatus.SUCCESS,
            observations=obs,
        )

    def capabilities(self) -> frozenset[str]:
        return frozenset({"static"})

    def version(self) -> str:
        return "1"

    def scan(self, request: ScanRequest) -> ScannerResult:
        return self._result


def test_scan_worker_drops_opengrep_duplicates_of_semgrep(tmp_path: Path) -> None:
    sg = _Fixed("semgrep", "aegis", _obs("aegis.python.subprocess-shell-true", "a.py", 3))
    og = _Fixed(
        "opengrep",
        "aegis-interfile",
        _obs("aegis.interfile.command", "a.py", 3),
        _obs("aegis.interfile.command", "views.py", 9),
    )
    # AL-117: _scan_all は（結果, 停止の理由）を返す。停止の確認を渡さないので理由は空
    results, stop = scan_worker._scan_all(
        [sg, og], tmp_path, profile=PYTHON_STATIC_V1, project_id="p"
    )
    assert stop == []
    by_name = {r.scanner: r for r in results}
    assert len(by_name["semgrep"].observations) == 1
    assert [(o.relative_path, o.line) for o in by_name["opengrep"].observations] == [
        ("views.py", 9)
    ]
    # 落としても状態は変えない（重複は検査範囲の欠けではない）
    assert by_name["opengrep"].status is ScannerRunStatus.SUCCESS
