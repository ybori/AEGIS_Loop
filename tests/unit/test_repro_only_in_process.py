"""AL-072 / ADR-026 Q2・推奨 3（T11-O3）: 同じプロセスの再現テストだけを根拠に verified にしない。

対象の指摘が元の検査に無い（外部の指摘など）とき、再現テストの「元で失敗・候補で合格」だけで
pass にしていた（AL-045 / ADR-020 §3）。再現テストは対象コードと同じプロセスで動き、作り込んだ
コードで合格を装える（AL-071 の実験 E1）ため、判定をテストの外に置く新しい形式（AL-073）ができるまで
unknown（理由 `repro_only_in_process`）にする。対象が元の検査にあり、候補で消えた場合は従来どおり。
"""

import json
from pathlib import Path

import pytest

from aegis_core.explanations import ForbiddenTermError
from aegis_core.states import VerificationResult
from aegis_core.verification import (
    ResultBasis,
    SideResult,
    VerificationInput,
    VerificationReason,
    result_basis,
    verify,
)
from aegis_core.verification import (
    TestOutcome as Outcome,
)
from aegis_core.verification_texts import VerificationTexts

pytestmark = pytest.mark.safety

TARGET = "t" * 64
MANIFEST = "m" * 64
REPRO = "r" * 64
P, F, U = Outcome.PASSED, Outcome.FAILED, Outcome.UNKNOWN
R = VerificationReason


def _side(
    repro: Outcome = U,
    *,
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
    )


def _vin(
    base: SideResult, cand: SideResult, *, present: bool = True, approved: bool = True
) -> VerificationInput:
    return VerificationInput(base, cand, TARGET, approved, repro_present=present)


def test_repro_only_fail_to_pass_is_unknown_with_reason() -> None:
    v = verify(_vin(_side(F), _side(P)))
    assert v.result is VerificationResult.UNKNOWN
    assert v.reasons == (R.REPRO_ONLY_IN_PROCESS,)
    assert R.OK not in v.reasons


def test_target_in_baseline_and_resolved_keeps_pass() -> None:
    """対象が元の検査にあり候補で消えた場合は、検査の結果も根拠になるため従来どおり pass。"""
    v = verify(_vin(_side(F, target=True), _side(P)))
    assert v.result is VerificationResult.PASS
    assert v.reasons == (R.OK,)


def test_target_in_baseline_without_repro_keeps_pass() -> None:
    v = verify(_vin(_side(target=True), _side(), present=False))
    assert v.result is VerificationResult.PASS


@pytest.mark.parametrize(
    ("cand", "reason"),
    [
        (_side(P, tests=F), R.CANDIDATE_TESTS_NOT_PASSED),
        (_side(P, extra=frozenset({"n" * 64})), R.NEW_SEVERE_FINDINGS),
    ],
)
def test_definite_failures_still_fail(cand: SideResult, reason: R) -> None:
    """確定的な不合格理由があれば従来どおり fail（unknown に和らげない）。"""
    v = verify(_vin(_side(F), cand))
    assert v.result is VerificationResult.FAIL
    assert reason in v.reasons
    assert R.REPRO_ONLY_IN_PROCESS in v.reasons


def test_unapproved_patch_still_fails() -> None:
    v = verify(_vin(_side(F), _side(P), approved=False))
    assert v.result is VerificationResult.FAIL
    assert R.PATCH_NOT_APPROVED in v.reasons


def test_not_reproducing_keeps_previous_reasons() -> None:
    """再現テストで直ったと示せない場合の理由は従来どおり（新しい理由は付けない）。"""
    v = verify(_vin(_side(P), _side(P)))
    assert v.result is VerificationResult.UNKNOWN
    assert set(v.reasons) == {R.REPRO_DOES_NOT_REPRODUCE, R.TARGET_NOT_IN_BASELINE}


# --- 判定の根拠（推奨 3） -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("base", "cand", "present", "basis"),
    [
        (_side(tests=U), _side(tests=U), False, ResultBasis.NONE),
        (_side(F, tests=U), _side(P, tests=U), False, ResultBasis.NONE),  # 未使用の再現は見ない
        (_side(tests=P), _side(tests=U), False, ResultBasis.IN_PROCESS),
        (_side(tests=U), _side(tests=F), False, ResultBasis.IN_PROCESS),
        (_side(F, tests=U), _side(U, tests=U), True, ResultBasis.IN_PROCESS),
        (_side(U, tests=U), _side(U, tests=U), True, ResultBasis.NONE),
    ],
)
def test_test_basis(base: SideResult, cand: SideResult, present: bool, basis: ResultBasis) -> None:
    """テストの結果（合格・不合格）を 1 つでも使ったなら、根拠は同じプロセスで動くテスト。"""
    assert result_basis(_vin(base, cand, present=present)) is basis


def test_test_basis_values_are_stable() -> None:
    # AL-073 で host_judged（ホスト側で判定する再現テスト）を追加
    assert {b.value for b in ResultBasis} == {"in_process", "host_judged", "none"}


# --- 平易な説明文（ADR-011） ----------------------------------------------------------------


def test_texts_have_repro_only_reason_and_basis_note(repo_root: Path) -> None:
    path = repo_root / "config" / "explanations" / "verification-reasons.json"
    t = VerificationTexts.load(path)
    r = t.reason(R.REPRO_ONLY_IN_PROCESS.value)
    assert r.known and r.text and r.action
    note = t.basis_note(ResultBasis.IN_PROCESS.value)
    assert note and "同じ" in note
    assert t.basis_note(ResultBasis.NONE.value) is None
    assert t.basis_note(None) is None
    assert t.basis_note("something_else") is None  # 推測で文を出さない


def test_texts_without_basis_note_are_rejected(repo_root: Path) -> None:
    path = repo_root / "config" / "explanations" / "verification-reasons.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    del raw["test_basis"]["in_process"]
    with pytest.raises(ValueError, match="in_process"):
        VerificationTexts.from_dict(raw)
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["test_basis"]["in_process"] += "完全に"
    with pytest.raises(ForbiddenTermError):
        VerificationTexts.from_dict(raw)


def test_verdict_carries_basis() -> None:
    assert verify(_vin(_side(F, target=True), _side(P))).basis is ResultBasis.IN_PROCESS
    v = verify(_vin(_side(tests=U), _side(tests=U), present=False))
    assert v.basis is ResultBasis.NONE
