"""能動検査での修正の再検証（AL-037 / ADR-020）。固定オラクルの前後比較だけで判定する。"""

from __future__ import annotations

from aegis_core.states import VerificationResult
from aegis_core.verification import ActiveFixInput, VerificationReason, verify_active_fix

T = ("/go", "to", "open-redirect")
OTHER = ("/x", "q", "reflected-xss")
DIG = "probe-digest-v1"


def _in(**kw: object) -> ActiveFixInput:
    base: dict[str, object] = {
        "target_key": T,
        "baseline_confirmed": frozenset({T}),
        "candidate_confirmed": frozenset(),
        "probe_manifest_digest_baseline": DIG,
        "probe_manifest_digest_candidate": DIG,
        "patch_approved": True,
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
