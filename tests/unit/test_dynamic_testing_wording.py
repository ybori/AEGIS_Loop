"""AL-078 / T25: 動的検査・能動検査についての利用者に見える文言が現状と一致すること。

現状（ADR-024・AL-067 の記録）: 能動検査はライブラリのみで API・CLI に未配線、ZAP を起動する
実行コードは無い、動的検査の境界は VM（未提供）か ADR-024 のコンテナラボ。文言が
「VM の境界が確認されれば行う」（VM だけが要件）と読めないこと、禁止語を含まないことを確かめる。
挙動（状態・判定）が変わっていないことも併せて確かめる。
"""

from pathlib import Path

import pytest

from aegis_adapters.passive_http import NOT_VERIFIED_NOTE, PassiveHttpAdapter, PassiveHttpResult
from aegis_api.boundary_check import VM_BOUNDARY_UNAVAILABLE_DETAIL, check_dynamic_vm_boundary
from aegis_api.reporting import DYNAMIC_TESTING_NOT_PERFORMED
from aegis_core.explanations import FORBIDDEN_TERMS
from aegis_core.isolation import evaluate_boundary
from aegis_core.safety import BoundaryKind, BoundaryStatus
from aegis_core.states import ScannerRunStatus
from aegis_core.supply_chain import load_scanner_lock

pytestmark = pytest.mark.safety

# 古い文言に含まれていた「VM の境界が確かめられれば行う」と読める言い回し
_VM_ONLY_PHRASES_JA = ("VM", "未確認のため", "境界が未確認")
_VM_ONLY_PHRASES_EN = (
    "dynamic VM boundary not verified",
    "until AL-009",
    "verifies the VM boundary",
    "active testing disabled",
)


def _zap_notes(repo_root: Path) -> str:
    return load_scanner_lock(repo_root / "config" / "scanners.lock.json").get("zap").notes


def test_report_and_digest_text_states_fact_without_vm_requirement() -> None:
    text = DYNAMIC_TESTING_NOT_PERFORMED
    assert "動的検査" in text and "能動検査" in text and "行っていません" in text
    # 理由は「製品から起動できない」（未配線）であって、VM の境界ではない
    assert "起動できない" in text
    assert not any(p in text for p in _VM_ONLY_PHRASES_JA)
    assert not any(t in text for t in FORBIDDEN_TERMS)


def test_passive_http_note_does_not_claim_vm_only() -> None:
    # コンテナラボ（DYNAMIC_CONTAINER）の境界が未確認でも、VM だけを理由にしない注記が付く
    report = evaluate_boundary(BoundaryKind.DYNAMIC_CONTAINER, ())
    out = PassiveHttpAdapter().ingest(
        report, PassiveHttpResult(ScannerRunStatus.SUCCESS, (), "synthetic", 1)
    )
    # 挙動は不変: 取り込まず not_run
    assert out.status is ScannerRunStatus.NOT_RUN and out.observations == ()
    assert out.notes == (NOT_VERIFIED_NOTE,)
    assert "VM or ADR-024 container lab" in NOT_VERIFIED_NOTE
    assert "does not start ZAP" in NOT_VERIFIED_NOTE
    assert not any(p in NOT_VERIFIED_NOTE for p in _VM_ONLY_PHRASES_EN)


def test_vm_boundary_detail_points_to_container_lab() -> None:
    report = check_dynamic_vm_boundary(runner=None)  # type: ignore[arg-type]
    # 挙動は不変: VM の境界は VERIFIED にならない
    assert report.status() is not BoundaryStatus.VERIFIED
    assert [r.detail for r in report.results] == [VM_BOUNDARY_UNAVAILABLE_DETAIL]
    assert "container lab" in VM_BOUNDARY_UNAVAILABLE_DETAIL
    assert not any(p in VM_BOUNDARY_UNAVAILABLE_DETAIL for p in _VM_ONLY_PHRASES_EN)


def test_zap_lock_note_matches_current_state(repo_root: Path) -> None:
    notes = _zap_notes(repo_root)
    assert "no code that starts ZAP" in notes
    assert "VM or ADR-024 container lab" in notes
    assert not any(p in notes for p in _VM_ONLY_PHRASES_EN)
