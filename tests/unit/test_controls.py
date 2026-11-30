"""AL-028 / T16: ASVS 要件対応。未対応を合格にしない。"""

from pathlib import Path

import pytest

from aegis_core.controls import ControlStandard, evaluate_controls
from aegis_core.scanning import Category
from aegis_core.states import ControlStatus

pytestmark = pytest.mark.safety


@pytest.fixture
def std(repo_root: Path) -> ControlStandard:
    return ControlStandard.load(repo_root / "config" / "standards" / "asvs-5.0.0-subset.json")


def test_loads(std: ControlStandard) -> None:
    assert std.standard == "OWASP ASVS" and len(std.controls) >= 8


def test_unscanned_is_not_verified(std: ControlStandard) -> None:
    results = evaluate_controls(
        std, scanned_categories=frozenset(), categories_with_findings=frozenset()
    )
    assert all(r.status is ControlStatus.NOT_VERIFIED for r in results if r.title != "対象分類なし")
    # 未検査は合格扱いにしない（verified が無い）
    assert not any(r.status is ControlStatus.VERIFIED for r in results)


def test_scanned_without_findings_is_verified_not_pass(std: ControlStandard) -> None:
    results = evaluate_controls(
        std,
        scanned_categories=frozenset({Category.SECRETS}),
        categories_with_findings=frozenset(),
    )
    secrets = next(r for r in results if r.control_id == "V6.2.1")
    assert secrets.status is ControlStatus.VERIFIED and "合格の意味ではない" in secrets.detail


def test_scanned_with_findings(std: ControlStandard) -> None:
    results = evaluate_controls(
        std,
        scanned_categories=frozenset({Category.INPUT}),
        categories_with_findings=frozenset({Category.INPUT}),
    )
    inp = next(r for r in results if r.control_id == "V5.1.3")
    assert inp.status is ControlStatus.VERIFIED and "指摘あり" in inp.detail


def test_no_status_means_compliant() -> None:
    # ControlStatus に「適合」を意味する値が無いことを確認（FR16: 適合保証しない）
    assert {s.value for s in ControlStatus} == {"verified", "not_verified", "not_applicable"}
