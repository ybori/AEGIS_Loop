"""AL-013 / T05: Trivy 依存・設定アダプターの契約テスト（Docker 非依存・safety）。

FakeRunner が記録済み Trivy JSON を返し、固定の DB metadata で鮮度を制御する。
受入: 古い/欠落 DB を success（＝安全）と誤認しない（partial + 鮮度ノート）。
"""

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aegis_adapters.base import ScannerAdapter, ScanRequest, UnsafeObservation
from aegis_adapters.trivy import (
    DbFreshness,
    TrivyScanner,
    read_db_freshness,
)
from aegis_core.scanning import Category
from aegis_core.states import ScannerRunStatus, Severity

pytestmark = pytest.mark.safety


# 記録済み Trivy 出力（trivy fs --scanners vuln --format json）。合成・固定。
_RECORDED_JSON = json.dumps(
    {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "/input/requirements.txt",
                "Type": "pip",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2018-18074",
                        "PkgName": "requests",
                        "InstalledVersion": "2.19.0",
                        "FixedVersion": "2.20.0",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2023-32681",
                        "PkgName": "requests",
                        "InstalledVersion": "2.19.0",
                        "FixedVersion": "2.31.0",
                        "Severity": "MEDIUM",
                    },
                ],
            }
        ],
    }
)

_CONFIG_JSON = json.dumps(
    {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "/input/Dockerfile",
                "Class": "config",
                "Type": "dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Title": "Image user should not be 'root'",
                        "Severity": "HIGH",
                    }
                ],
            }
        ],
    }
)

_NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)
_FRESH_META = {
    "Version": 2,
    "UpdatedAt": "2026-11-30T06:00:00Z",
    "NextUpdate": "2026-12-01T06:00:00Z",
}
_STALE_META = {
    "Version": 2,
    "UpdatedAt": "2026-11-20T06:00:00Z",
    "NextUpdate": "2026-11-21T06:00:00Z",
}


class FakeRunner:
    """記録済み stdout を返すランナー。実行引数も記録する。"""

    def __init__(self, stdout: str, returncode: int = 0, stderr: str = "") -> None:
        self._stdout = stdout
        self._returncode = returncode
        self._stderr = stderr
        self.calls: list[tuple[Path, Path]] = []

    def run(self, snapshot_dir: Path, cache_dir: Path) -> subprocess.CompletedProcess[str]:
        self.calls.append((snapshot_dir, cache_dir))
        return subprocess.CompletedProcess(
            args=["trivy"], returncode=self._returncode, stdout=self._stdout, stderr=self._stderr
        )


def _cache_with_meta(tmp_path: Path, meta: dict[str, object] | None) -> Path:
    cache = tmp_path / "cache"
    (cache / "db").mkdir(parents=True, exist_ok=True)
    if meta is not None:
        (cache / "db" / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    return cache


def _request(tmp_path: Path) -> ScanRequest:
    snap = tmp_path / "snap"
    snap.mkdir(exist_ok=True)
    return ScanRequest(snapshot_dir=snap, profile="deps-v1", project_id="proj-1")


def _scanner(tmp_path: Path, runner: FakeRunner, meta: dict[str, object] | None) -> TrivyScanner:
    return TrivyScanner(
        db_cache_dir=_cache_with_meta(tmp_path, meta), runner=runner, now=lambda: _NOW
    )


def test_satisfies_protocol(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path, FakeRunner(_RECORDED_JSON), _FRESH_META)
    assert isinstance(scanner, ScannerAdapter)
    assert scanner.capabilities() == frozenset({"dependency", "config"})
    assert scanner.version() == "0.76.2"


def test_maps_vulnerabilities_and_strips_input_prefix(tmp_path: Path) -> None:
    result = _scanner(tmp_path, FakeRunner(_RECORDED_JSON), _FRESH_META).scan(_request(tmp_path))
    assert result.status is ScannerRunStatus.SUCCESS and result.is_usable()
    assert len(result.observations) == 2
    first = result.observations[0]
    assert first.rule_id == "CVE-2018-18074"
    assert first.relative_path == "requirements.txt"  # /input/ 接頭辞を除去
    assert first.line is None
    assert first.severity is Severity.HIGH
    assert first.category is Category.COMPONENTS
    assert first.safe_summary == "requests 2.19.0 affected by CVE-2018-18074"
    assert len(first.evidence_digest) == 64


def test_fresh_db_is_success_with_db_updated_at(tmp_path: Path) -> None:
    result = _scanner(tmp_path, FakeRunner(_RECORDED_JSON), _FRESH_META).scan(_request(tmp_path))
    assert result.status is ScannerRunStatus.SUCCESS
    assert result.db_updated_at == "2026-11-30T06:00:00Z"
    assert result.notes == ()


def test_stale_db_is_partial_not_success(tmp_path: Path) -> None:
    result = _scanner(tmp_path, FakeRunner(_RECORDED_JSON), _STALE_META).scan(_request(tmp_path))
    # 受入基準: 古い DB を success（＝安全）と誤認しない。
    assert result.status is ScannerRunStatus.PARTIAL
    assert result.status is not ScannerRunStatus.SUCCESS
    assert result.is_usable()
    assert result.notes and "古い" in result.notes[0]
    assert result.db_updated_at == "2026-11-20T06:00:00Z"
    # 観測自体は依然として返る。
    assert len(result.observations) == 2


def test_missing_db_is_partial_with_note(tmp_path: Path) -> None:
    result = _scanner(tmp_path, FakeRunner(_RECORDED_JSON), None).scan(_request(tmp_path))
    assert result.status is ScannerRunStatus.PARTIAL
    assert result.db_updated_at is None
    assert result.notes and "未取得" in result.notes[0]


def test_misconfig_mapped_to_config_category(tmp_path: Path) -> None:
    result = _scanner(tmp_path, FakeRunner(_CONFIG_JSON), _FRESH_META).scan(_request(tmp_path))
    assert len(result.observations) == 1
    obs = result.observations[0]
    assert obs.category is Category.CONFIG
    assert obs.rule_id == "DS002"
    assert obs.relative_path == "Dockerfile"


def test_deterministic(tmp_path: Path) -> None:
    a = _scanner(tmp_path, FakeRunner(_RECORDED_JSON), _FRESH_META).scan(_request(tmp_path))
    b = _scanner(tmp_path, FakeRunner(_RECORDED_JSON), _FRESH_META).scan(_request(tmp_path))
    assert a.observations == b.observations


def test_nonzero_exit_is_error_not_clean(tmp_path: Path) -> None:
    runner = FakeRunner("", returncode=1, stderr="FATAL unable to open DB")
    result = _scanner(tmp_path, runner, _FRESH_META).scan(_request(tmp_path))
    assert result.status is ScannerRunStatus.ERROR
    assert not result.is_usable()
    assert result.error_code == "trivy_nonzero_exit"
    assert result.observations == ()


def test_planted_secret_summary_rejected(tmp_path: Path) -> None:
    # PkgName に秘密らしき値を仕込む → safe_summary に混入 → validate_result が拒否。
    planted = json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "/input/requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2000-0001",
                            "PkgName": "ghp_" + "A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUv1234",
                            "InstalledVersion": "1.0.0",
                            "FixedVersion": "1.0.1",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
    )
    with pytest.raises(UnsafeObservation):
        _scanner(tmp_path, FakeRunner(planted), _FRESH_META).scan(_request(tmp_path))


def test_runner_receives_snapshot_and_cache(tmp_path: Path) -> None:
    runner = FakeRunner(_RECORDED_JSON)
    scanner = _scanner(tmp_path, runner, _FRESH_META)
    request = _request(tmp_path)
    scanner.scan(request)
    assert runner.calls == [(request.snapshot_dir, scanner.db_cache_dir)]


# --- read_db_freshness 単体 -------------------------------------------------------


def test_read_db_freshness_fresh(tmp_path: Path) -> None:
    cache = _cache_with_meta(tmp_path, _FRESH_META)
    fresh = read_db_freshness(cache, _NOW)
    assert fresh == DbFreshness(
        updated_at="2026-11-30T06:00:00Z",
        next_update="2026-12-01T06:00:00Z",
        stale=False,
        reason="",
    )


def test_read_db_freshness_stale_past_next_update(tmp_path: Path) -> None:
    cache = _cache_with_meta(tmp_path, _STALE_META)
    stale = read_db_freshness(cache, _NOW)
    assert stale.stale is True and stale.updated_at == "2026-11-20T06:00:00Z"


def test_read_db_freshness_missing(tmp_path: Path) -> None:
    cache = _cache_with_meta(tmp_path, None)
    missing = read_db_freshness(cache, _NOW)
    assert missing.stale is True and missing.updated_at is None
