"""AL-077: 対象が不正な UTF-8 を出力しても verify-run はエラーで止まらず unknown を返す。

製品のテスト実行器（ContainerUnittestRunner）を docker の代役（tests/invalid_utf8_support.py）で
動かし、API の verify-run を通す。代役は合言葉付きの正しい結果行（全件合格）に加えて不正な
バイトを書く。修正前は ``UnicodeDecodeError`` が API まで上がっていた。
対照として、不正なバイトが無ければ同じ構成で pass（verified）になることも確かめる。
実コンテナでの確認は tests/security/test_invalid_utf8_docker.py。合成リポジトリのみ。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_api.test_runner import ContainerUnittestRunner
from tests.integration.test_verify_worker import FILES, FIX, _approve, _setup, _verify
from tests.integration.test_verify_worker_repro import REPRO_FILES, _audits
from tests.invalid_utf8_support import CONTROL_MODES, INVALID_MODES, FakeDocker

pytestmark = pytest.mark.safety


@pytest.mark.parametrize("mode", ["before", "after", "same_line", "stderr_only"])
def test_verify_run_with_invalid_utf8_test_output_is_unknown(tmp_path: Path, mode: str) -> None:
    fake = FakeDocker(tmp_path, INVALID_MODES[mode])
    for c in _setup(tmp_path, files=FILES):
        c.h.client.app.state.verify_test_runner = ContainerUnittestRunner(  # type: ignore[attr-defined]
            binary=fake.binary, timeout=30
        )
        _approve(c, FIX)
        r = _verify(c)
        assert r.status_code == 200, r.text  # エラーで止まらない
        body = r.json()
        assert body["result"] == "unknown" and body["status"] != "verified", body
        assert "baseline_tests_not_passed" in body["reasons"]
        assert "candidate_tests_not_passed" in body["reasons"]
        # 元・候補の 2 回とも起動し、どちらも AL-066 の停止処理（kill → rm -f → 確認）が走った
        runs = [call for call in fake.calls() if call[0] == "run"]
        assert len(runs) == 2
        for run in runs:
            name = run[3]
            assert ["kill", name] in fake.calls()
            assert ["rm", "-f", name] in fake.calls()
        assert not any(c.h.settings.work_dir.glob("verify-*"))  # 作業ディレクトリは消える


def test_verify_run_with_valid_output_still_passes(tmp_path: Path) -> None:
    """対照: 同じ代役・同じ結果行で、不正なバイトが無ければ従来どおり pass（verified）。"""

    fake = FakeDocker(tmp_path, CONTROL_MODES["valid"])
    for c in _setup(tmp_path, files=FILES):
        c.h.client.app.state.verify_test_runner = ContainerUnittestRunner(  # type: ignore[attr-defined]
            binary=fake.binary, timeout=30
        )
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "pass" and body["status"] == "verified", body
        assert all(call[0] == "run" for call in fake.calls())  # 停止処理は呼ばない


def test_verify_run_repro_with_invalid_utf8_is_unknown(tmp_path: Path) -> None:
    """再現テスト（security_tests/）の出力が不正な UTF-8 でも、repro_unknown でエラーにならない。"""

    fake = FakeDocker(tmp_path, INVALID_MODES["before"])
    for c in _setup(tmp_path, files=REPRO_FILES):
        c.h.client.app.state.verify_test_runner = ContainerUnittestRunner(  # type: ignore[attr-defined]
            binary=fake.binary, timeout=30
        )
        _approve(c, FIX)
        r = _verify(c)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["result"] == "unknown" and body["status"] != "verified", body
        ((outcome, meta),) = _audits(c, "repair.repro_tests")
        assert outcome == "error"
        assert (meta["baseline"], meta["candidate"]) == ("unknown", "unknown")
