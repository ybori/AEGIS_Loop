"""AL-021 / T11: 独立再検証。失敗・不明を verified にしない。"""

import pytest

from aegis_core.states import VerificationResult
from aegis_core.verification import (
    SideResult,
    TestOutcome,
    VerificationInput,
    VerificationReason,
    verify,
)

pytestmark = pytest.mark.safety

TARGET = "t" * 64
MANIFEST = "m" * 64


def _side(
    tests: TestOutcome = TestOutcome.PASSED,
    scan: bool = True,
    severe: frozenset[str] = frozenset(),
    manifest: str = MANIFEST,
) -> SideResult:
    return SideResult(
        scan_succeeded=scan, tests=tests, test_manifest_digest=manifest, severe_fingerprints=severe
    )


def _vin(**kw: object) -> VerificationInput:
    base: dict[str, object] = {
        "baseline": _side(severe=frozenset({TARGET})),
        "candidate": _side(),
        "target_fingerprint": TARGET,
        "patch_approved": True,
    }
    base.update(kw)
    return VerificationInput(**base)  # type: ignore[arg-type]


def test_pass_when_all_good() -> None:
    v = verify(_vin())
    assert v.result is VerificationResult.PASS and v.reasons == (VerificationReason.OK,)


def test_target_still_present_fails() -> None:
    v = verify(_vin(candidate=_side(severe=frozenset({TARGET}))))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.TARGET_FINDING_STILL_PRESENT in v.reasons


def test_candidate_tests_failed_not_verified() -> None:
    v = verify(_vin(candidate=_side(tests=TestOutcome.FAILED)))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.CANDIDATE_TESTS_NOT_PASSED in v.reasons


def test_baseline_tests_failed_not_verified() -> None:
    v = verify(_vin(baseline=_side(tests=TestOutcome.FAILED, severe=frozenset({TARGET}))))
    assert v.result is VerificationResult.FAIL


def test_unknown_tests_yield_unknown_not_fail() -> None:
    v = verify(_vin(candidate=_side(tests=TestOutcome.UNKNOWN)))
    assert v.result is VerificationResult.UNKNOWN  # unknown も verified にしない


def test_manifest_mismatch_fails() -> None:
    v = verify(_vin(candidate=_side(manifest="x" * 64)))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.MANIFEST_MISMATCH in v.reasons


def test_new_severe_finding_fails() -> None:
    v = verify(_vin(candidate=_side(severe=frozenset({"n" * 64}))))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.NEW_SEVERE_FINDINGS in v.reasons


def test_scan_incomplete_fails() -> None:
    v = verify(_vin(candidate=_side(scan=False)))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.SCAN_INCOMPLETE in v.reasons


def test_patch_not_approved_fails() -> None:
    v = verify(_vin(patch_approved=False))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.PATCH_NOT_APPROVED in v.reasons


def test_preexisting_severe_not_counted_as_new() -> None:
    shared = "s" * 64
    v = verify(
        _vin(
            baseline=_side(severe=frozenset({TARGET, shared})),
            candidate=_side(severe=frozenset({shared})),
        )
    )
    assert v.result is VerificationResult.PASS


def test_medium_target_still_present_fails() -> None:
    """PyGoat 検証で判明: 対象が medium でも、候補に残っていれば不合格。"""
    target = "9" * 64
    cand = SideResult(True, TestOutcome.PASSED, "2" * 64, frozenset(), frozenset({target}))
    base = SideResult(True, TestOutcome.PASSED, "2" * 64, frozenset(), frozenset({target}))
    v = verify(VerificationInput(base, cand, target, True))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.TARGET_FINDING_STILL_PRESENT in v.reasons


def test_definite_failure_is_fail_even_if_tests_unknown() -> None:
    target = "9" * 64
    cand = SideResult(True, TestOutcome.UNKNOWN, "2" * 64, frozenset(), frozenset({target}))
    base = SideResult(True, TestOutcome.UNKNOWN, "2" * 64, frozenset(), frozenset({target}))
    v = verify(VerificationInput(base, cand, target, True))
    assert v.result is VerificationResult.FAIL


def test_target_missing_from_baseline_is_never_verified() -> None:
    """元の検査に対象が無い（再検証で動かさない検査器の指摘など）なら直ったか判断できない。"""
    v = verify(_vin(baseline=_side(severe=frozenset())))
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.TARGET_NOT_IN_BASELINE in v.reasons
