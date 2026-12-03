"""AL-122（AL-101 G7-F2 / AL-054 H-1 の残り）: 能動検査の再検証の PASS 条件（純粋な判定）。

修正後が「応答はあるが、対象のコードを通っていない」（全要求に 5xx・404、入口が消えた）なら、
確認済み所見が無くても PASS にしない（UNKNOWN）。`verify_active_fix` の `_liveness_reasons`。
"""

from __future__ import annotations

import pytest

from aegis_core.states import VerificationResult
from aegis_core.verification import ActiveFixInput, VerificationReason, verify_active_fix

pytestmark = pytest.mark.safety

T = ("/go", "to", "open-redirect")
E = (T[0], T[1])
OTHER = ("/x", "q")
DIG = "probe-digest-v1"

R = VerificationReason


def _in(**kw: object) -> ActiveFixInput:
    base: dict[str, object] = {
        "target_key": T,
        "baseline_confirmed": frozenset({T}),
        "candidate_confirmed": frozenset(),
        "probe_manifest_digest_baseline": DIG,
        "probe_manifest_digest_candidate": DIG,
        "patch_approved": True,
        "baseline_probes_sent": 2,
        "baseline_probes_reached": 2,
        "candidate_probes_sent": 2,
        "candidate_probes_reached": 2,
        "baseline_control_statuses": ((E, 200),),
        "candidate_control_statuses": ((E, 200),),
        "baseline_target_statuses": (302,),
        "candidate_target_statuses": (400,),
    }
    base.update(kw)
    return ActiveFixInput(**base)  # type: ignore[arg-type]


def _unknown(v: object, reason: VerificationReason) -> None:
    assert v.result is VerificationResult.UNKNOWN  # type: ignore[attr-defined]
    assert reason in v.reasons  # type: ignore[attr-defined]


def test_reference_input_passes() -> None:
    v = verify_active_fix(_in())
    assert v.result is VerificationResult.PASS and v.reasons == (R.OK,)


def test_defaults_without_control_evidence_are_not_pass() -> None:
    # 対照の記録を渡さない（旧来の呼び出し）なら PASS にならない。
    v = verify_active_fix(
        _in(
            baseline_control_statuses=(),
            candidate_control_statuses=(),
            baseline_target_statuses=(),
            candidate_target_statuses=(),
        )
    )
    _unknown(v, R.CONTROL_NOT_COMPARABLE)
    assert R.CANDIDATE_TARGET_ERROR in v.reasons


@pytest.mark.parametrize("status", [500, 502, 503, 404, 400, 302])
def test_control_status_class_changed_is_not_pass(status: int) -> None:
    # 入口が消えた（200→404）、全要求が 5xx（200→500）、拒否・転送に変わった、のいずれも不可。
    _unknown(
        verify_active_fix(_in(candidate_control_statuses=((E, status),))),
        R.CANDIDATE_CONTROL_MISMATCH,
    )


@pytest.mark.parametrize("status", [200, 201, 204, 299])
def test_control_same_class_is_comparable(status: int) -> None:
    v = verify_active_fix(_in(candidate_control_statuses=((E, status),)))
    assert v.result is VerificationResult.PASS


@pytest.mark.parametrize(
    "kw",
    [
        {"candidate_control_statuses": ()},
        {"baseline_control_statuses": ()},
        {"candidate_control_statuses": ((E, None),)},
        {"baseline_control_statuses": ((E, None),)},
        # 対象の入口が対照に無い
        {
            "baseline_control_statuses": ((OTHER, 200),),
            "candidate_control_statuses": ((OTHER, 200),),
        },
        # 入口の集合が違う
        {"candidate_control_statuses": ((E, 200), (OTHER, 200))},
        # 重複（同じ入口に 2 つの値）
        {"candidate_control_statuses": ((E, 200), (E, 500))},
        {"baseline_control_statuses": ((E, 200), (E, 200))},
    ],
)
def test_incomparable_controls_are_not_pass(kw: dict[str, object]) -> None:
    _unknown(verify_active_fix(_in(**kw)), R.CONTROL_NOT_COMPARABLE)


def test_mismatch_on_any_entry_is_not_pass() -> None:
    v = verify_active_fix(
        _in(
            baseline_control_statuses=((E, 200), (OTHER, 200)),
            candidate_control_statuses=((E, 200), (OTHER, 500)),
        )
    )
    _unknown(v, R.CANDIDATE_CONTROL_MISMATCH)


@pytest.mark.parametrize(
    "targets",
    [(), (None,), (500,), (503,), (599,), (404,), (400, 500), (400, None)],
)
def test_candidate_target_error_is_not_pass(targets: tuple[int | None, ...]) -> None:
    _unknown(verify_active_fix(_in(candidate_target_statuses=targets)), R.CANDIDATE_TARGET_ERROR)


def test_404_already_in_baseline_is_not_a_new_404() -> None:
    v = verify_active_fix(_in(baseline_target_statuses=(404,), candidate_target_statuses=(404,)))
    assert v.result is VerificationResult.PASS


@pytest.mark.parametrize("status", [200, 302, 400, 403, 422])
def test_candidate_target_2xx_3xx_4xx_is_accepted(status: int) -> None:
    v = verify_active_fix(_in(candidate_target_statuses=(status,)))
    assert v.result is VerificationResult.PASS


def test_definite_failure_still_dominates() -> None:
    # 修正後に悪用が成立していれば、到達の振る舞いが崩れていても FAIL（UNKNOWN に逃げない）。
    v = verify_active_fix(
        _in(candidate_confirmed=frozenset({T}), candidate_control_statuses=((E, 500),))
    )
    assert v.result is VerificationResult.FAIL
    assert R.REPRO_STILL_FAILS in v.reasons and R.CANDIDATE_CONTROL_MISMATCH in v.reasons
