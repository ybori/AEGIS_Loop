"""ADR-016: 手入力の検証 API は製品では使えない（試験コードのみ明示的に有効化できる）。"""

from pathlib import Path

import pytest

from aegis_api.settings import load_settings
from tests.api_support import make_harness

pytestmark = pytest.mark.safety


def test_manual_verify_is_disabled_by_default(tmp_path: Path) -> None:
    for h in make_harness(tmp_path):
        csrf = h.login()
        body = {
            "baseline_run_id": "00000000-0000-0000-0000-000000000001",
            "candidate_run_id": "00000000-0000-0000-0000-000000000002",
            "target_fingerprint": "1" * 64,
            "baseline_scan_succeeded": True,
            "candidate_scan_succeeded": True,
            "baseline_tests": "passed",
            "candidate_tests": "passed",
            "test_manifest_digest": "2" * 64,
        }
        r = h.client.post(
            "/api/v1/repairs/00000000-0000-0000-0000-000000000000/verify",
            json=body,
            headers=h.write_headers(csrf),
        )
        # 形式の正しい「成功」申告でも、内容を見る前に拒否する
        assert r.status_code == 404
        assert r.json()["code"] == "manual_verify_removed"
        break


def test_manual_verify_cannot_be_enabled_from_config(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text("test_only_manual_verify = true\n")
    with pytest.raises(ValueError, match="ADR-016"):
        load_settings(tmp_path)


def test_default_settings_disable_manual_verify(tmp_path: Path) -> None:
    assert load_settings(tmp_path).test_only_manual_verify is False
