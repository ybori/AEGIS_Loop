"""AL-011 / T04, T08: スキャナー契約とモックの契約テスト、指紋の安定性。"""

import json
from pathlib import Path

import pytest

from aegis_adapters.base import (
    ScannerAdapter,
    ScanRequest,
    UnsafeObservation,
    assert_observation_safe,
    validate_result,
)
from aegis_adapters.mock import MockScanner
from aegis_core.scanning import (
    Category,
    Observation,
    ScannerResult,
    fingerprint,
    normalize_path,
)
from aegis_core.states import Confidence, ScannerRunStatus, Severity

pytestmark = pytest.mark.safety


@pytest.fixture
def request_(tmp_path: Path) -> ScanRequest:
    return ScanRequest(snapshot_dir=tmp_path, profile="python-static-v1", project_id="proj-1")


def test_mock_satisfies_protocol() -> None:
    assert isinstance(MockScanner(), ScannerAdapter)


def test_mock_contract_matches_expected(request_: ScanRequest, repo_root: Path) -> None:
    result = MockScanner().scan(request_)
    assert result.status is ScannerRunStatus.SUCCESS and result.is_usable()
    expected = json.loads((repo_root / "fixtures" / "expected" / "mock.json").read_text())
    got = [
        {
            "rule_id": o.rule_id,
            "relative_path": o.relative_path,
            "line": o.line,
            "severity": o.severity.value,
            "category": o.category.value,
        }
        for o in result.observations
    ]
    assert got == expected["observations"]


def test_mock_is_deterministic(request_: ScanRequest) -> None:
    a = MockScanner().scan(request_)
    b = MockScanner().scan(request_)
    assert a == b


def test_validate_result_rejects_unsafe_summary() -> None:
    bad = Observation(
        rule_id="r",
        relative_path="a.py",
        line=1,
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        category=Category.OTHER,
        safe_summary="token=" + "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0KlMnOpQr",
        evidence_digest="a" * 64,
    )
    with pytest.raises(UnsafeObservation):
        assert_observation_safe(bad)
    from aegis_core.scanning import ScannerKind

    with pytest.raises(UnsafeObservation):
        validate_result(
            ScannerResult(
                scanner="x",
                kind=ScannerKind.STATIC,
                version="1",
                rule_namespace="aegis",
                status=ScannerRunStatus.SUCCESS,
                observations=(bad,),
            )
        )


def test_multiline_summary_rejected() -> None:
    bad = Observation(
        rule_id="r",
        relative_path="a.py",
        line=1,
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        category=Category.OTHER,
        safe_summary="line1\nline2",
        evidence_digest="a" * 64,
    )
    with pytest.raises(UnsafeObservation):
        assert_observation_safe(bad)


# --- 指紋・正規化（T08） ---------------------------------------------------------


def test_same_observation_same_fingerprint() -> None:
    fp1 = fingerprint("p", "aegis", "rule-x", "app/tasks.py", 42)
    fp2 = fingerprint("p", "aegis", "rule-x", "./app/tasks.py", 44)  # 同ブロック(40-49)
    assert fp1 == fp2 and len(fp1) == 64


def test_different_rule_or_path_different_fingerprint() -> None:
    base = fingerprint("p", "aegis", "rule-x", "app/tasks.py", 42)
    assert base != fingerprint("p", "aegis", "rule-y", "app/tasks.py", 42)
    assert base != fingerprint("p", "aegis", "rule-x", "app/other.py", 42)
    assert base != fingerprint("q", "aegis", "rule-x", "app/tasks.py", 42)
    assert base != fingerprint("p", "aegis", "rule-x", "app/tasks.py", 52)  # 別ブロック


def test_line_none_is_stable() -> None:
    assert fingerprint("p", "aegis", "r", "a.py", None) == fingerprint(
        "p", "aegis", "r", "a.py", None
    )


@pytest.mark.parametrize("bad", ["/etc/passwd", "../x", "app/../../x", ".."])
def test_normalize_rejects_escape(bad: str) -> None:
    with pytest.raises(ValueError, match="relative"):
        normalize_path(bad)


def test_normalize_collapses() -> None:
    assert normalize_path("app/./sub/../tasks.py") == "app/tasks.py"
    assert normalize_path("app\\tasks.py") == "app/tasks.py"
