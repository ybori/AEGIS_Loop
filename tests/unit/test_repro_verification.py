"""AL-045 / ADR-020 §3: 再現テスト（security_tests/）による判定の真理値表。

再現テストが「元で失敗し、候補で合格」したときだけ直った根拠になる。元で合格・実行不能は unknown、
候補で失敗・マニフェスト不一致は fail。どの組み合わせでも、
通常の固定テスト・新規指摘の条件は従来どおり。
"""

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
REPRO = "r" * 64
P, F, U = TestOutcome.PASSED, TestOutcome.FAILED, TestOutcome.UNKNOWN
R = VerificationReason


def _side(
    repro: TestOutcome,
    *,
    target: bool = False,
    tests: TestOutcome = P,
    repro_manifest: str = REPRO,
    extra: frozenset[str] = frozenset(),
) -> SideResult:
    fps = (frozenset({TARGET}) if target else frozenset()) | extra
    return SideResult(
        scan_succeeded=True,
        tests=tests,
        test_manifest_digest=MANIFEST,
        severe_fingerprints=fps,
        all_fingerprints=fps,
        repro=repro,
        repro_manifest_digest=repro_manifest,
    )


def _vin(
    base: SideResult, cand: SideResult, *, present: bool = True, approved: bool = True
) -> VerificationInput:
    return VerificationInput(base, cand, TARGET, approved, repro_present=present)


# --- 対象が元の検査に無い（外部の指摘など） -----------------------------------------------

# (元の再現, 候補の再現) → (結果, 含むべき理由)
# AL-072 / ADR-026 Q2: 失敗→合格でも、同じプロセスで動く再現テストだけが根拠なら unknown
# （従来は pass。判定をテストの外に置く形式（AL-073）ができるまで verified にしない）。
EXTERNAL_TABLE = [
    (F, P, VerificationResult.UNKNOWN, {R.REPRO_ONLY_IN_PROCESS}),
    (P, P, VerificationResult.UNKNOWN, {R.REPRO_DOES_NOT_REPRODUCE, R.TARGET_NOT_IN_BASELINE}),
    (P, F, VerificationResult.FAIL, {R.REPRO_DOES_NOT_REPRODUCE, R.REPRO_STILL_FAILS}),
    (P, U, VerificationResult.UNKNOWN, {R.REPRO_DOES_NOT_REPRODUCE, R.REPRO_UNKNOWN}),
    (F, F, VerificationResult.FAIL, {R.REPRO_STILL_FAILS, R.TARGET_NOT_IN_BASELINE}),
    (F, U, VerificationResult.UNKNOWN, {R.REPRO_UNKNOWN, R.TARGET_NOT_IN_BASELINE}),
    (U, P, VerificationResult.UNKNOWN, {R.REPRO_UNKNOWN, R.TARGET_NOT_IN_BASELINE}),
    (U, F, VerificationResult.FAIL, {R.REPRO_UNKNOWN, R.REPRO_STILL_FAILS}),
    (U, U, VerificationResult.UNKNOWN, {R.REPRO_UNKNOWN, R.TARGET_NOT_IN_BASELINE}),
]


@pytest.mark.parametrize(("base", "cand", "result", "reasons"), EXTERNAL_TABLE)
def test_external_target_truth_table(
    base: TestOutcome, cand: TestOutcome, result: VerificationResult, reasons: set[R]
) -> None:
    v = verify(_vin(_side(base), _side(cand)))
    assert v.result is result, v
    assert reasons <= set(v.reasons), v
    # AL-072: 対象が元の検査に無い場合、再現テストの結果だけでは pass にならない
    assert v.result is not VerificationResult.PASS, v


def test_external_target_without_repro_stays_unknown() -> None:
    """再現テストが無ければ、外部の指摘は従来どおり判断できない（unknown）。"""
    v = verify(_vin(_side(U, repro_manifest=""), _side(U, repro_manifest=""), present=False))
    assert v.result is VerificationResult.UNKNOWN
    assert v.reasons == (R.TARGET_NOT_IN_BASELINE,)


def test_repro_results_ignored_when_not_present() -> None:
    """repro_present=False なら再現テストの値は判定に使わない（後方互換）。"""
    v = verify(_vin(_side(F), _side(P), present=False))
    assert v.result is VerificationResult.UNKNOWN
    assert v.reasons == (R.TARGET_NOT_IN_BASELINE,)


# --- 対象が元の検査にあり、再現テストもある（両方の条件を求める） --------------------------

PRESENT_TABLE = [
    (F, P, VerificationResult.PASS, {R.OK}),
    (P, P, VerificationResult.UNKNOWN, {R.REPRO_DOES_NOT_REPRODUCE}),
    (P, F, VerificationResult.FAIL, {R.REPRO_STILL_FAILS}),
    (F, F, VerificationResult.FAIL, {R.REPRO_STILL_FAILS}),
    (F, U, VerificationResult.UNKNOWN, {R.REPRO_UNKNOWN}),
    (U, P, VerificationResult.UNKNOWN, {R.REPRO_UNKNOWN}),
    (U, U, VerificationResult.UNKNOWN, {R.REPRO_UNKNOWN}),
    (U, F, VerificationResult.FAIL, {R.REPRO_STILL_FAILS}),
    (P, U, VerificationResult.UNKNOWN, {R.REPRO_DOES_NOT_REPRODUCE, R.REPRO_UNKNOWN}),
]


@pytest.mark.parametrize(("base", "cand", "result", "reasons"), PRESENT_TABLE)
def test_target_in_baseline_truth_table(
    base: TestOutcome, cand: TestOutcome, result: VerificationResult, reasons: set[R]
) -> None:
    v = verify(_vin(_side(base, target=True), _side(cand)))
    assert v.result is result, v
    assert reasons <= set(v.reasons), v
    assert R.TARGET_NOT_IN_BASELINE not in v.reasons


@pytest.mark.parametrize(("base", "cand"), [(F, P), (P, P), (U, U)])
def test_target_still_present_fails_even_if_repro_passes(
    base: TestOutcome, cand: TestOutcome
) -> None:
    """再現テストが合格しても、元にあった対象が候補に残っていれば fail。"""
    v = verify(_vin(_side(base, target=True), _side(cand, target=True)))
    assert v.result is VerificationResult.FAIL
    assert R.TARGET_FINDING_STILL_PRESENT in v.reasons


# --- マニフェスト ---------------------------------------------------------------------------


@pytest.mark.parametrize("target", [True, False])
def test_repro_manifest_mismatch_fails(target: bool) -> None:
    v = verify(_vin(_side(F, target=target), _side(P, repro_manifest="x" * 64)))
    assert v.result is VerificationResult.FAIL
    assert R.REPRO_MANIFEST_MISMATCH in v.reasons


@pytest.mark.parametrize(("base_m", "cand_m"), [("", ""), ("", REPRO), (REPRO, "")])
def test_empty_repro_manifest_is_never_evidence(base_m: str, cand_m: str) -> None:
    v = verify(_vin(_side(F, repro_manifest=base_m), _side(P, repro_manifest=cand_m)))
    assert v.result is VerificationResult.FAIL
    assert R.REPRO_MANIFEST_MISMATCH in v.reasons
    assert R.TARGET_NOT_IN_BASELINE in v.reasons


# --- 再現テストが合格でも、他の条件は従来どおり -------------------------------------------


@pytest.mark.parametrize(
    ("base_tests", "cand_tests", "result", "reason"),
    [
        (P, F, VerificationResult.FAIL, R.CANDIDATE_TESTS_NOT_PASSED),
        (F, P, VerificationResult.FAIL, R.BASELINE_TESTS_NOT_PASSED),
        (P, U, VerificationResult.UNKNOWN, R.CANDIDATE_TESTS_NOT_PASSED),
        (U, P, VerificationResult.UNKNOWN, R.BASELINE_TESTS_NOT_PASSED),
    ],
)
def test_regular_tests_still_required(
    base_tests: TestOutcome, cand_tests: TestOutcome, result: VerificationResult, reason: R
) -> None:
    v = verify(_vin(_side(F, tests=base_tests), _side(P, tests=cand_tests)))
    assert v.result is result
    assert reason in v.reasons


def test_new_findings_still_fail_with_repro_fixed() -> None:
    v = verify(_vin(_side(F), _side(P, extra=frozenset({"n" * 64}))))
    assert v.result is VerificationResult.FAIL
    assert R.NEW_SEVERE_FINDINGS in v.reasons


def test_unapproved_patch_fails_with_repro_fixed() -> None:
    v = verify(_vin(_side(F), _side(P), approved=False))
    assert v.result is VerificationResult.FAIL
    assert R.PATCH_NOT_APPROVED in v.reasons


def test_regular_manifest_mismatch_still_fails() -> None:
    cand = SideResult(True, P, "x" * 64, repro=P, repro_manifest_digest=REPRO)
    v = verify(_vin(_side(F), cand))
    assert v.result is VerificationResult.FAIL
    assert R.MANIFEST_MISMATCH in v.reasons


def test_defaults_are_backward_compatible() -> None:
    side = SideResult(True, P, MANIFEST)
    assert side.repro is U and side.repro_manifest_digest == ""
    vin = VerificationInput(side, side, TARGET, True)
    assert vin.repro_present is False
