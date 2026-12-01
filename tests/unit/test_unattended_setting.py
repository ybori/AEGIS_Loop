"""無人能動検査の設定フラグ（AL-037）。既定は無効、config.toml から bool のみ。"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_api.settings import Settings, load_settings


def test_unattended_default_off(tmp_path: Path) -> None:
    assert load_settings(tmp_path).unattended_active_testing is False
    assert Settings(data_dir=tmp_path).unattended_active_testing is False


def test_unattended_can_be_enabled(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text("unattended_active_testing = true\n", encoding="utf-8")
    assert load_settings(tmp_path).unattended_active_testing is True


def test_unattended_rejects_non_bool(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text("unattended_active_testing = 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unattended_active_testing"):
        load_settings(tmp_path)
