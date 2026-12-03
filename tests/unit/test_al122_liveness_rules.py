"""AL-122（AL-101 G7-F2 / AL-054 H-1 の残り）: 能動検査の再検証の PASS 条件（純粋な判定）。

修正後が「応答はあるが、対象のコードを通っていない」（全要求に 5xx・404、入口が消えた）なら、
確認済み所見が無くても PASS にしない（UNKNOWN）。`verify_active_fix` の `_liveness_reasons`。

AL-122 再レビュー（2026-12-03、R5 の N1）: 対照は入口ごとに 2 つの値（実行ごとの乱数、両側で
同じ）で、状態コードの百の位ではなく、状態コードの完全一致と応答の要約（本文のダイジェスト・値を返したか・
Location など）の一致を求める。旧来の「百の位が同じなら比べられる」を固定していた試験は、
厳しくする方向に改めた（`test_control_status_must_match_exactly`）。応答の要約の規則そのものは
`test_al122_control_summary_rules.py`。
"""

from __future__ import annotations

import pytest

from aegis_core.states import VerificationResult
from aegis_core.verification import (
    ActiveFixInput,
    ControlObservation,
    VerificationReason,
    verify_active_fix,
)

pytestmark = pytest.mark.safety

T = ("/go", "to", "open-redirect")
E = (T[0], T[1])
OTHER = ("/x", "q")
DIG = "probe-digest-v1"
V1, V2 = "123456789012", "987654321098"
BODY = "a" * 32

R = VerificationReason


def ctl(entry: tuple[str, str], status: int | None, **kw: object) -> tuple[ControlObservation, ...]:
    """入口ごとの対照（2 つの値）。既定は値を本文に返す HTML の応答。"""

    base: dict[str, object] = {
        "content_type": "text/html",
        "body_digest": BODY,
        "body_empty": False,
        "body_reflected": True,
    }
    base.update(kw)
    return tuple(
        ControlObservation(entry=entry, value=v, status=status, **base)  # type: ignore[arg-type]
        for v in (V1, V2)
    )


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
        "baseline_controls": ctl(E, 200),
        "candidate_controls": ctl(E, 200),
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
    assert v.control_values == (V1, V2)


def test_defaults_without_control_evidence_are_not_pass() -> None:
    # 対照の記録を渡さない（旧来の呼び出し）なら PASS にならない。
    v = verify_active_fix(
        _in(
            baseline_controls=(),
            candidate_controls=(),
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
        verify_active_fix(_in(candidate_controls=ctl(E, status))),
        R.CANDIDATE_CONTROL_MISMATCH,
    )


@pytest.mark.parametrize("status", [201, 204, 299])
def test_control_status_must_match_exactly(status: int) -> None:
    # AL-122 再レビュー（N1）で厳しくした: 修正前は「百の位が同じ（200・201・204・299）なら
    # 比べられる」で PASS だった。いまは状態コードの完全一致を求める（204 は全要求に 204 の
    # 修正後）。
    _unknown(
        verify_active_fix(_in(candidate_controls=ctl(E, status))),
        R.CANDIDATE_CONTROL_MISMATCH,
    )


def test_control_same_status_and_summary_is_comparable() -> None:
    v = verify_active_fix(_in(candidate_controls=ctl(E, 200)))
    assert v.result is VerificationResult.PASS


@pytest.mark.parametrize(
    "kw",
    [
        {"candidate_controls": ()},
        {"baseline_controls": ()},
        {"candidate_controls": ctl(E, None)},
        {"baseline_controls": ctl(E, None)},
        # 対象の入口が対照に無い
        {"baseline_controls": ctl(OTHER, 200), "candidate_controls": ctl(OTHER, 200)},
        # 入口の集合が違う
        {"candidate_controls": ctl(E, 200) + ctl(OTHER, 200)},
        # 重複（同じ入口・同じ値に 2 つの応答）
        {"candidate_controls": ctl(E, 200) + ctl(E, 500)[:1]},
        {"baseline_controls": ctl(E, 200) + ctl(E, 200)[:1]},
    ],
)
def test_incomparable_controls_are_not_pass(kw: dict[str, object]) -> None:
    _unknown(verify_active_fix(_in(**kw)), R.CONTROL_NOT_COMPARABLE)


def test_mismatch_on_any_entry_is_not_pass() -> None:
    v = verify_active_fix(
        _in(
            baseline_controls=ctl(E, 200) + ctl(OTHER, 200),
            candidate_controls=ctl(E, 200) + ctl(OTHER, 500),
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


@pytest.mark.parametrize("status", [200, 302, 400, 422])
def test_candidate_target_2xx_3xx_4xx_is_accepted(status: int) -> None:
    # 対照が修正前と同じに処理されている（既定値）うえで、確認の要求を拒んだ・無害に扱った修正。
    # T は open-redirect（修正前の確認も 302）なので 302 も認める。他のクラスの新たな 3xx・410 は
    # `test_al122_control_summary_rules.py` で unknown を確かめる。
    # AL-122 再々レビュー（L2）で 403 を下の試験に移した（pass → unknown の厳しくする方向だけ）。
    v = verify_active_fix(_in(candidate_target_statuses=(status,)))
    assert v.result is VerificationResult.PASS


def test_candidate_target_new_403_is_not_accepted() -> None:
    # AL-122 再々レビュー（L2）: 修正前の確認（302）に無かった 403 は、入力と関係なく返りうる
    # （権限・設定の変更）ので「入力を拒んだ」修正と認めない。修正前は上の試験で PASS を
    # 固定していた。
    # 規則の全体は `test_al122_target_probe_rules.py`。
    _unknown(verify_active_fix(_in(candidate_target_statuses=(403,))), R.CANDIDATE_TARGET_ERROR)


def test_definite_failure_still_dominates() -> None:
    # 修正後に悪用が成立していれば、到達の振る舞いが崩れていても FAIL（UNKNOWN に逃げない）。
    v = verify_active_fix(_in(candidate_confirmed=frozenset({T}), candidate_controls=ctl(E, 500)))
    assert v.result is VerificationResult.FAIL
    assert R.REPRO_STILL_FAILS in v.reasons and R.CANDIDATE_CONTROL_MISMATCH in v.reasons
