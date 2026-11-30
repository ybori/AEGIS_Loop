"""ADR-017: Bandit の有効化設定と、検査・再検証の検査器構成（Docker 不要）。"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_api.routes.repairs import _default_verify_scanners
from aegis_api.scan_worker import PYTHON_STATIC_V1, scanners_for_profile
from aegis_api.settings import load_settings

pytestmark = pytest.mark.safety


def test_enable_bandit_defaults_off_and_is_strict(tmp_path: Path) -> None:
    assert load_settings(tmp_path).enable_bandit is False
    (tmp_path / "config.toml").write_text("enable_bandit = true\n")
    assert load_settings(tmp_path).enable_bandit is True
    (tmp_path / "config.toml").write_text('enable_bandit = "yes"\n')
    with pytest.raises(ValueError, match="enable_bandit"):
        load_settings(tmp_path)


def test_profile_without_bandit_by_default(tmp_path: Path) -> None:
    names = [s.name for s in scanners_for_profile(PYTHON_STATIC_V1, trivy_db_dir=tmp_path)]
    assert names == ["semgrep", "gitleaks", "trivy"]


def test_profile_with_bandit_when_enabled(tmp_path: Path) -> None:
    got = scanners_for_profile(PYTHON_STATIC_V1, trivy_db_dir=tmp_path, enable_bandit=True)
    assert [s.name for s in got] == ["semgrep", "gitleaks", "trivy", "bandit"]
    # 未知のプロファイルは有効化しても空のまま
    assert scanners_for_profile("other", trivy_db_dir=tmp_path, enable_bandit=True) == []


def test_verify_scanners_follow_the_same_setting() -> None:
    # 検査で Bandit を使うなら、Bandit の指摘を対象にした修正の再検証にも Bandit が要る
    assert [s.name for s in _default_verify_scanners()] == ["semgrep", "gitleaks"]
    assert [s.name for s in _default_verify_scanners(enable_bandit=True)] == [
        "semgrep",
        "gitleaks",
        "bandit",
    ]
