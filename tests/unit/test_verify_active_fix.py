"""能動検査での修正の再検証（AL-037 / ADR-020）。固定オラクルの前後比較だけで判定する。

AL-056: 対象に届いたこと（送信ごとの応答の有無）が示せない再検証は PASS にしない。
AL-122: 修正後が修正前と同じ到達の振る舞い（無害な対照の要求に同じ応答、対象の入口への
確認が 5xx・新たな 404 でない）を示せない再検証も PASS にしない。PASS を期待する入力（`_in` の
既定値）には、その根拠（対照の応答・対象の入口の状態コード）を明示的に入れた。
AL-122 再レビュー（N1）: 対照は入口ごとに 2 つの値の応答の要約（状態コードだけではない）。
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

T = ("/go", "to", "open-redirect")
OTHER = ("/x", "q", "reflected-xss")
DIG = "probe-digest-v1"

pytestmark = pytest.mark.safety

# AL-122: 対象の入口への無害な対照（2 つの値）。両側とも 200 で、値を返す同じページ。
CONTROLS = tuple(
    ControlObservation(
        entry=(T[0], T[1]),
        value=v,
        status=200,
        content_type="text/html",
        body_digest="a" * 32,
        body_empty=False,
        body_reflected=True,
    )
    for v in ("123456789012", "987654321098")
)


def _in(**kw: object) -> ActiveFixInput:
    base: dict[str, object] = {
        "target_key": T,
        "baseline_confirmed": frozenset({T}),
        "candidate_confirmed": frozenset(),
        "probe_manifest_digest_baseline": DIG,
        "probe_manifest_digest_candidate": DIG,
        "patch_approved": True,
        # AL-056: 両側とも 1 本送り、応答を受け取れた（到達の根拠あり）。
        "baseline_probes_sent": 1,
        "baseline_probes_reached": 1,
        "candidate_probes_sent": 1,
        "candidate_probes_reached": 1,
        # AL-122: 両側とも対象の入口に無害な対照を送り、同じ応答（200、値を返す同じページ）を
        # 受け取った。修正後の対象の入口への確認は 4xx（入力を拒んだ）で、5xx・新たな 404 ではない。
        "baseline_controls": CONTROLS,
        "candidate_controls": CONTROLS,
        "baseline_target_statuses": (302,),
        "candidate_target_statuses": (400,),
    }
    base.update(kw)
    return ActiveFixInput(**base)  # type: ignore[arg-type]


def test_pass_when_exploit_gone_after_fix() -> None:
    v = verify_active_fix(_in())
    assert v.result is VerificationResult.PASS and v.reasons == (VerificationReason.OK,)


def test_fail_when_still_exploitable() -> None:
    v = verify_active_fix(_in(candidate_confirmed=frozenset({T})))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.REPRO_STILL_FAILS in v.reasons


def test_unknown_when_not_reproduced_in_baseline() -> None:
    v = verify_active_fix(_in(baseline_confirmed=frozenset()))
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.REPRO_DOES_NOT_REPRODUCE in v.reasons


def test_fail_on_new_confirmed_exploit() -> None:
    v = verify_active_fix(_in(candidate_confirmed=frozenset({OTHER})))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.NEW_FINDINGS in v.reasons


def test_unknown_on_manifest_mismatch() -> None:
    v = verify_active_fix(_in(probe_manifest_digest_candidate="other"))
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.REPRO_MANIFEST_MISMATCH in v.reasons


def test_fail_when_patch_not_approved() -> None:
    v = verify_active_fix(_in(patch_approved=False))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.PATCH_NOT_APPROVED in v.reasons


def test_still_fails_dominates_over_approval_unknown() -> None:
    # 確定的な不合格（まだ悪用可）があれば、不明理由が混じっても FAIL。
    v = verify_active_fix(
        _in(candidate_confirmed=frozenset({T}), probe_manifest_digest_candidate="x")
    )
    assert v.result is VerificationResult.FAIL


# --- AL-056: 到達できない対象を合格にしない -------------------------------------------------

UNREACH = {
    VerificationReason.BASELINE_UNREACHABLE,
    VerificationReason.CANDIDATE_UNREACHABLE,
    VerificationReason.NO_PROBES_REPLAYED,
}


def test_unknown_when_candidate_unreachable() -> None:
    # 修正後に 1 本も応答が無い（接続拒否・タイムアウト）→ 所見なしでも PASS にしない。
    v = verify_active_fix(_in(candidate_probes_reached=0))
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_UNREACHABLE in v.reasons
    assert VerificationReason.OK not in v.reasons


def test_unknown_when_baseline_unreachable() -> None:
    # 元に届かなければ、元で悪用が成立したという材料も信用できない（確認済みでも unknown）。
    v = verify_active_fix(_in(baseline_probes_reached=0))
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.BASELINE_UNREACHABLE in v.reasons


def test_unknown_when_partially_reachable() -> None:
    # 一部の送信だけ応答が無い（3 本中 2 本）も PASS にしない。どちらの側でも同じ。
    v = verify_active_fix(_in(candidate_probes_sent=3, candidate_probes_reached=2))
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_UNREACHABLE in v.reasons
    v = verify_active_fix(_in(baseline_probes_sent=3, baseline_probes_reached=2))
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.BASELINE_UNREACHABLE in v.reasons


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_unknown_when_a_side_sent_no_probes(side: str) -> None:
    v = verify_active_fix(_in(**{f"{side}_probes_sent": 0, f"{side}_probes_reached": 0}))
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.NO_PROBES_REPLAYED in v.reasons


def test_reached_count_must_equal_sent_count() -> None:
    # 送信数を超える「到達」は不整合。届いたとはみなさない（入力の取り違えを PASS にしない）。
    v = verify_active_fix(_in(candidate_probes_sent=1, candidate_probes_reached=2))
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_UNREACHABLE in v.reasons


def test_reachability_defaults_are_fail_closed() -> None:
    # 到達の情報を渡さない（既定値）入力は PASS にならない。
    v = verify_active_fix(
        ActiveFixInput(
            target_key=T,
            baseline_confirmed=frozenset({T}),
            candidate_confirmed=frozenset(),
            probe_manifest_digest_baseline=DIG,
            probe_manifest_digest_candidate=DIG,
            patch_approved=True,
        )
    )
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.NO_PROBES_REPLAYED in v.reasons


def test_unknown_when_probe_sets_differ_even_if_reached() -> None:
    v = verify_active_fix(_in(probe_manifest_digest_candidate="probe-other"))
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.REPRO_MANIFEST_MISMATCH in v.reasons


def test_reachable_and_fixed_still_passes() -> None:
    v = verify_active_fix(
        _in(
            baseline_probes_sent=5,
            baseline_probes_reached=5,
            candidate_probes_sent=5,
            candidate_probes_reached=5,
        )
    )
    assert v.result is VerificationResult.PASS and v.reasons == (VerificationReason.OK,)


def test_reachable_and_still_exploitable_still_fails() -> None:
    v = verify_active_fix(_in(candidate_confirmed=frozenset({T})))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.REPRO_STILL_FAILS in v.reasons
    assert not UNREACH & set(v.reasons)


@pytest.mark.parametrize(
    ("kw", "definite"),
    [
        ({"candidate_confirmed": frozenset({T})}, VerificationReason.REPRO_STILL_FAILS),
        ({"candidate_confirmed": frozenset({OTHER})}, VerificationReason.NEW_FINDINGS),
        ({"patch_approved": False}, VerificationReason.PATCH_NOT_APPROVED),
    ],
)
def test_definite_fail_keeps_priority_over_unreachable(
    kw: dict[str, object], definite: VerificationReason
) -> None:
    # 一部に届かなくても、届いた送信で悪用が成立した・未承認なら確定的な不合格（FAIL）のまま。
    v = verify_active_fix(_in(candidate_probes_sent=2, candidate_probes_reached=1, **kw))
    assert v.result is VerificationResult.FAIL
    assert definite in v.reasons and VerificationReason.CANDIDATE_UNREACHABLE in v.reasons
