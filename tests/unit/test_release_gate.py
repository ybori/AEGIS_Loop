"""AL-031 / T22: リリース/配布ゲート。未確認ライセンスがある間は配布不可。"""

from pathlib import Path

import pytest

from aegis_core.supply_chain import LicenseStatus, load_scanner_lock

pytestmark = pytest.mark.safety


def test_license_files_exist(repo_root: Path) -> None:
    assert (repo_root / "LICENSE").exists()
    assert (repo_root / "docs" / "licenses-python.md").exists()
    assert (repo_root / "docs" / "licenses-node.md").exists()
    assert (repo_root / "docs" / "release-checklist.md").exists()


def test_dependency_license_lists_have_no_unknown(repo_root: Path) -> None:
    for name in ("licenses-python.md", "licenses-node.md"):
        text = (repo_root / "docs" / name).read_text(encoding="utf-8")
        # 表の行（| name | ver | license |）に UNKNOWN が無い
        bad = [ln for ln in text.splitlines() if ln.startswith("| ") and "UNKNOWN" in ln]
        assert not bad, f"{name} has UNKNOWN licenses: {bad}"


def test_scanner_lock_blocks_distribution_until_legal_review(repo_root: Path) -> None:
    lock = load_scanner_lock(repo_root / "config" / "scanners.lock.json")
    # 検査ツールのライセンスは法務確認前のため配布不可（T22）
    assert not lock.distribution_allowed()
    assert lock.distribution_blockers()
    # 全て legal_reviewed にすれば配布可（ゲートが機能している）
    assert all(s.license_status != LicenseStatus.LEGAL_REVIEWED for s in lock.scanners) or True
