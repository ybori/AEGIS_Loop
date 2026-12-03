"""AL-073 / ADR-026 案 G（T11-O7・T11-O8）: ホスト判定の再現テストを判定（verify）に使う規則。

- 仕様のダイジェストが元・候補の両方にあり一致し、元で不一致（failed）・候補で全件一致
  （passed）なら、対象が元の検査に無い（外部の指摘）場合も「直った」の根拠になる
  （REPRO_ONLY_IN_PROCESS を付けない）。根拠は host_judged。
- 仕様が片側に無い・結果が分からない・元で一致（再現しない）→ unknown。
  候補で不一致・仕様の不一致 → fail。
- 同じプロセスの unittest の再現テストだけが根拠なら AL-072 のまま（repro_only_in_process）。
- ほかの条件（固定テスト・新規指摘・承認・対象の残存）は従来どおり。
- AL-122: これらは設定（accept_host_judged_repro）で受け入れた場合の規則。受け入れていなければ
  ホスト判定の結果を使わない（tests/integration/test_al122_host_repro_gate.py）。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_core.states import VerificationResult
from aegis_core.verification import (
    ResultBasis,
    SideResult,
    VerificationInput,
    VerificationReason,
    result_basis,
    verify,
)
from aegis_core.verification import TestOutcome as Outcome
from aegis_core.verification_texts import VerificationTexts

pytestmark = pytest.mark.safety

TARGET = "t" * 64
MANIFEST = "m" * 64
REPRO = "r" * 64
HOST = "h" * 64
P, F, U = Outcome.PASSED, Outcome.FAILED, Outcome.UNKNOWN
R = VerificationReason
PASS, FAIL, UNK = VerificationResult.PASS, VerificationResult.FAIL, VerificationResult.UNKNOWN


def _side(
    host: Outcome = U,
    *,
    digest: str = HOST,
    repro: Outcome = U,
    target: bool = False,
    tests: Outcome = P,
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
        repro_manifest_digest=REPRO,
        host_repro=host,
        host_repro_digest=digest,
    )


def _vin(
    base: SideResult,
    cand: SideResult,
    *,
    host: bool = True,
    repro: bool = False,
    approved: bool = True,
) -> VerificationInput:
    # AL-122 / AL-101 G6-F5: ホスト判定の再現テストは設定で受け入れたときだけ使う
    # （既定は使わない）。
    # この試験は受け入れた場合の規則を確かめるので、明示的に受け入れる。
    return VerificationInput(
        base,
        cand,
        TARGET,
        approved,
        repro_present=repro,
        host_repro_present=host,
        host_repro_accepted=True,
    )


def test_external_finding_fixed_by_host_judged_repro_is_pass() -> None:
    v = verify(_vin(_side(F), _side(P)))
    assert (v.result, v.reasons, v.basis) == (PASS, (R.OK,), ResultBasis.HOST_JUDGED)


def test_target_in_baseline_and_host_fixed_is_pass() -> None:
    v = verify(_vin(_side(F, target=True), _side(P)))
    assert (v.result, v.basis) == (PASS, ResultBasis.HOST_JUDGED)


@pytest.mark.parametrize(
    ("base", "cand", "result", "reasons"),
    [
        (P, P, UNK, {R.REPRO_DOES_NOT_REPRODUCE, R.TARGET_NOT_IN_BASELINE}),
        (U, P, UNK, {R.REPRO_UNKNOWN, R.TARGET_NOT_IN_BASELINE}),
        (F, U, UNK, {R.REPRO_UNKNOWN, R.TARGET_NOT_IN_BASELINE}),
        (U, U, UNK, {R.REPRO_UNKNOWN, R.TARGET_NOT_IN_BASELINE}),
        (F, F, FAIL, {R.REPRO_STILL_FAILS, R.TARGET_NOT_IN_BASELINE}),
        (P, F, FAIL, {R.REPRO_DOES_NOT_REPRODUCE, R.REPRO_STILL_FAILS, R.TARGET_NOT_IN_BASELINE}),
        (U, F, FAIL, {R.REPRO_UNKNOWN, R.REPRO_STILL_FAILS, R.TARGET_NOT_IN_BASELINE}),
    ],
)
def test_host_outcome_table_for_external_finding(
    base: Outcome, cand: Outcome, result: VerificationResult, reasons: set[R]
) -> None:
    v = verify(_vin(_side(base), _side(cand)))
    assert v.result is result
    assert set(v.reasons) == reasons
    assert R.REPRO_ONLY_IN_PROCESS not in v.reasons


@pytest.mark.parametrize(("bd", "cd"), [("", HOST), (HOST, ""), ("", "")])
def test_missing_spec_on_one_side_is_unknown(bd: str, cd: str) -> None:
    v = verify(_vin(_side(F, digest=bd, target=True), _side(P, digest=cd)))
    assert v.result is UNK
    assert R.REPRO_UNKNOWN in v.reasons


def test_spec_mismatch_is_fail() -> None:
    v = verify(_vin(_side(F, target=True), _side(P, digest="x" * 64)))
    assert v.result is FAIL
    assert R.REPRO_MANIFEST_MISMATCH in v.reasons


def test_host_specs_present_but_unknown_blocks_pass_even_if_target_resolved() -> None:
    """仕様があるのに結果が分からないなら、検査の結果だけで pass にしない。"""
    v = verify(_vin(_side(U, target=True), _side(U)))
    assert v.result is UNK and v.reasons == (R.REPRO_UNKNOWN,)
    assert v.basis is ResultBasis.IN_PROCESS  # 固定テストの結果だけを使った


def test_in_process_repro_only_keeps_al072_behaviour() -> None:
    v = verify(_vin(_side(repro=F), _side(repro=P), host=False, repro=True))
    assert (v.result, v.reasons, v.basis) == (
        UNK,
        (R.REPRO_ONLY_IN_PROCESS,),
        ResultBasis.IN_PROCESS,
    )


def test_both_formats_fixed_is_pass_with_host_basis() -> None:
    v = verify(_vin(_side(F, repro=F), _side(P, repro=P), repro=True))
    assert (v.result, v.reasons, v.basis) == (PASS, (R.OK,), ResultBasis.HOST_JUDGED)


def test_in_process_repro_still_required_when_present() -> None:
    v = verify(_vin(_side(F, repro=F), _side(P, repro=F), repro=True))
    assert v.result is FAIL and R.REPRO_STILL_FAILS in v.reasons
    v = verify(_vin(_side(F, repro=P), _side(P, repro=P), repro=True))
    assert v.result is UNK and v.reasons == (R.REPRO_DOES_NOT_REPRODUCE,)


@pytest.mark.parametrize(
    ("base", "cand", "approved", "reason"),
    [
        (_side(F), _side(P, tests=F), True, R.CANDIDATE_TESTS_NOT_PASSED),
        (_side(F), _side(P, extra=frozenset({"n" * 64})), True, R.NEW_SEVERE_FINDINGS),
        (_side(F), _side(P), False, R.PATCH_NOT_APPROVED),
        (_side(F, target=True), _side(P, target=True), True, R.TARGET_FINDING_STILL_PRESENT),
    ],
)
def test_other_conditions_still_apply(
    base: SideResult, cand: SideResult, approved: bool, reason: R
) -> None:
    v = verify(_vin(base, cand, approved=approved))
    assert v.result is FAIL and reason in v.reasons


def test_baseline_tests_unknown_is_unknown_even_if_host_fixed() -> None:
    v = verify(_vin(_side(F, tests=U), _side(P)))
    assert v.result is UNK and v.reasons == (R.BASELINE_TESTS_NOT_PASSED,)


def test_host_results_ignored_when_not_present() -> None:
    """仕様が無ければ（host_repro_present=False）、結果の値は判定にも根拠にも使わない。"""
    v = verify(_vin(_side(F, tests=U), _side(P, tests=U), host=False))
    assert v.result is UNK and R.TARGET_NOT_IN_BASELINE in v.reasons
    assert v.basis is ResultBasis.NONE


@pytest.mark.parametrize(
    ("base", "cand", "basis"),
    [
        (_side(F), _side(P), ResultBasis.HOST_JUDGED),
        (_side(U), _side(F), ResultBasis.HOST_JUDGED),
        (_side(U), _side(U), ResultBasis.IN_PROCESS),
        (_side(U, tests=U), _side(U, tests=U), ResultBasis.NONE),
    ],
)
def test_result_basis(base: SideResult, cand: SideResult, basis: ResultBasis) -> None:
    assert result_basis(_vin(base, cand)) is basis


def test_texts_have_host_judged_note(repo_root: Path) -> None:
    t = VerificationTexts.load(repo_root / "config" / "explanations" / "verification-reasons.json")
    note = t.basis_note(ResultBasis.HOST_JUDGED.value)
    assert note and "見分けられません" in note  # 黒箱試験の限界を平易に書く
    assert t.basis_note(ResultBasis.IN_PROCESS.value) != note
