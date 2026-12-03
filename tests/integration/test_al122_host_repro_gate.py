"""AL-122（AL-101 G6-F5）: ホスト判定の再現テスト（AL-073）は設定で受け入れたときだけ使う。

外部の指摘（元の検査に対象が無い）が「確かめた」になる唯一の経路なので、設定
`accept_host_judged_repro`（既定は無効）で明示的に有効にしない限り、仕様があっても実行せず、
判定の材料にもしない。外部の指摘は unknown（target_not_in_baseline）のまま。

合成リポジトリと決定的な代役（検査器・テスト実行器）だけを使う。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_api.settings import Settings, load_settings
from aegis_core.states import VerificationResult
from aegis_core.verification import ResultBasis, VerificationInput, VerificationReason, verify
from tests.integration.test_verify_worker import FIX, Ctx, _approve, _setup, _verify
from tests.integration.test_verify_worker_host_repro import HOST_FILES, HostFakeRunner
from tests.integration.test_verify_worker_repro import _audits, _use
from tests.unit.test_host_repro_verification import TARGET, F, P, _side

pytestmark = pytest.mark.safety

R = VerificationReason


# --- 設定 ---------------------------------------------------------------------------------


def test_setting_defaults_to_off(tmp_path: Path) -> None:
    assert load_settings(tmp_path).accept_host_judged_repro is False
    assert Settings(data_dir=tmp_path).accept_host_judged_repro is False


@pytest.mark.parametrize("value", ['"yes"', "1", '"true"', "[]"])
def test_non_boolean_setting_refuses_start(tmp_path: Path, value: str) -> None:
    (tmp_path / "config.toml").write_text(f"accept_host_judged_repro = {value}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="accept_host_judged_repro must be boolean"):
        load_settings(tmp_path)


def test_setting_can_be_enabled_explicitly(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text("accept_host_judged_repro = true\n", encoding="utf-8")
    assert load_settings(tmp_path).accept_host_judged_repro is True


# --- 判定（純粋）--------------------------------------------------------------------------


def _vin(**kw: bool) -> VerificationInput:
    return VerificationInput(_side(F), _side(P), TARGET, True, host_repro_present=True, **kw)


def test_core_default_does_not_use_host_judged_results() -> None:
    # 受け入れの既定は偽。元で不一致・候補で全件一致でも、外部の指摘は unknown のまま。
    v = verify(_vin())
    assert v.result is VerificationResult.UNKNOWN
    assert R.TARGET_NOT_IN_BASELINE in v.reasons
    assert v.basis is not ResultBasis.HOST_JUDGED


def test_core_uses_host_judged_results_only_when_accepted() -> None:
    v = verify(_vin(host_repro_accepted=True))
    assert v.result is VerificationResult.PASS and v.basis is ResultBasis.HOST_JUDGED


# --- ワーカー経由 -------------------------------------------------------------------------


@pytest.fixture
def off(tmp_path: Path):  # type: ignore[no-untyped-def]
    yield from _setup(tmp_path, files=HOST_FILES)  # host_repro は既定（無効）


def test_worker_with_setting_off_does_not_run_host_repro_and_stays_unknown(off: Ctx) -> None:
    runner = HostFakeRunner()
    _use(off, runner)
    _approve(off, FIX)
    body = _verify(off).json()
    assert body["result"] == "unknown" and body["status"] != "verified", body
    assert "target_not_in_baseline" in body["reasons"]
    assert body["test_basis"] != "host_judged"
    # 固定テストだけ実行し、ホスト判定の再現テストは呼ばない
    assert all(kind == "tests" for kind, _ in runner.calls)
    assert sorted(runner.calls) == [("tests", "base"), ("tests", "candidate")]
    ((outcome, meta),) = _audits(off, "repair.host_repro_tests")
    assert outcome == "denied"
    assert meta == {"skipped": "not_accepted"}
