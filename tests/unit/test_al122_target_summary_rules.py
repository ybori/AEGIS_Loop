"""AL-122 3 回目の再レビュー（2026-12-03、ADR-034 条件 4）の N-A・N-B: 確認の応答の要約の規則。

純粋な判定（`verify_active_fix`）の試験。
- 判定（オラクル）が応答に出る表示に頼り、悪用がその表示より前に成立するクラス
  （`ERROR_OBSERVED_CLASSES`: sql-injection・command-injection・ssti・xxe）では、修正後の
  対象の入口への確認の応答の要約（状態コード・Content-Type・本文と Location のダイジェスト・
  空か・値を返したか）が、同じ入口の修正後の対照の要約と**完全に一致**しなければ unknown
  （`candidate_target_unobservable`）。
- 対照が 2 つとも同じ要約でなければ（送った値を置き換えても応答が値によって変わる入口）、
  「普通の入力への応答」が 1 つに決まらないので unknown（どちらか一方との一致では足りない）。
- 確認の要約が無い・送信の数と合わない・状態コードが記録と違う場合も unknown
  （検査不能を合格にしない）。
- reflected-xss・path-traversal・open-redirect・ssrf には掛けない
  （悪用そのものが応答・おとりに現れる）。
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from aegis_core.states import VerificationResult
from aegis_core.verification import (
    ERROR_OBSERVED_CLASSES,
    ActiveFixInput,
    ControlObservation,
    TargetObservation,
    verify_active_fix,
)

pytestmark = pytest.mark.safety

SQLI = ("/sqli", "id", "sql-injection")
CMD = ("/ping", "host", "command-injection")
SSTI = ("/ssti", "tpl", "ssti")
XXE = ("/xml", "doc", "xxe")
XSS = ("/xss", "q", "reflected-xss")
PT = ("/read", "name", "path-traversal")
V1, V2 = "123456789012", "987654321098"
PAGE = "1" * 32
OTHER = "2" * 32

UNOBSERVABLE = "candidate_target_unobservable"

_NORMAL = {
    "content_type": "text/html",
    "body_digest": PAGE,
    "body_empty": False,
    "body_reflected": False,
    "location_digest": "",
    "location_reflected": False,
}


def _controls(
    entry: tuple[str, str], *, second: dict[str, object] | None = None, status: int = 200
):
    first = ControlObservation(entry=entry, value=V1, status=status, **_NORMAL)  # type: ignore[arg-type]
    other = {**_NORMAL, **(second or {})}
    return (first, ControlObservation(entry=entry, value=V2, status=status, **other))  # type: ignore[arg-type]


def _target(status: int | None = 200, **kw: object) -> TargetObservation:
    return TargetObservation(status=status, **{**_NORMAL, **kw})  # type: ignore[arg-type]


def _in(
    key: tuple[str, str, str],
    *responses: TargetObservation,
    statuses: tuple[int | None, ...] | None = None,
    second: dict[str, object] | None = None,
    control_status: int = 200,
) -> ActiveFixInput:
    entry = (key[0], key[1])
    controls = _controls(entry, second=second, status=control_status)
    return ActiveFixInput(
        target_key=key,
        baseline_confirmed=frozenset({key}),
        candidate_confirmed=frozenset(),
        probe_manifest_digest_baseline="d",
        probe_manifest_digest_candidate="d",
        patch_approved=True,
        baseline_probes_sent=3,
        baseline_probes_reached=3,
        candidate_probes_sent=3,
        candidate_probes_reached=3,
        baseline_controls=controls,
        candidate_controls=controls,
        baseline_target_statuses=(500,),
        candidate_target_statuses=(
            statuses if statuses is not None else tuple(r.status for r in responses)
        ),
        candidate_target_responses=responses,
    )


def _reasons(vin: ActiveFixInput) -> set[str]:
    return {r.value for r in verify_active_fix(vin).reasons}


def _assert_unobservable(vin: ActiveFixInput) -> None:
    v = verify_active_fix(vin)
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    assert UNOBSERVABLE in _reasons(vin)


COVERED = [SQLI, CMD, SSTI, XXE]


def test_covered_classes() -> None:
    assert {"sql-injection", "command-injection", "ssti", "xxe"} <= ERROR_OBSERVED_CLASSES
    assert not {"reflected-xss", "path-traversal", "open-redirect", "ssrf"} & ERROR_OBSERVED_CLASSES


@pytest.mark.parametrize("key", COVERED, ids=lambda k: k[2])
def test_probe_answered_exactly_like_the_controls_passes(key: tuple[str, str, str]) -> None:
    v = verify_active_fix(_in(key, _target()))
    assert v.result is VerificationResult.PASS, v.reasons


@pytest.mark.parametrize("key", COVERED, ids=lambda k: k[2])
@pytest.mark.parametrize(
    "diff",
    [
        {"body_digest": OTHER},  # 200 のエラー本文・JSON のエラー
        {"body_empty": True},  # 本文が空の 200
        {"content_type": "application/json"},
        {"content_type": ""},
        {"body_reflected": True},
        {"location_digest": OTHER},
        {"location_reflected": True},
    ],
    ids=["body", "empty", "json-type", "no-type", "reflected", "location", "location-reflected"],
)
def test_same_status_but_different_summary_is_unobservable(
    key: tuple[str, str, str], diff: dict[str, object]
) -> None:
    _assert_unobservable(_in(key, _target(**diff)))


@pytest.mark.parametrize("key", COVERED, ids=lambda k: k[2])
@pytest.mark.parametrize("status", [201, 204, 400, 422])
def test_different_status_with_same_summary_is_unobservable(
    key: tuple[str, str, str], status: int
) -> None:
    _assert_unobservable(_in(key, _target(status)))


@pytest.mark.parametrize("key", COVERED, ids=lambda k: k[2])
def test_missing_probe_summary_is_unobservable(key: tuple[str, str, str]) -> None:
    # 状態コードは対照と同じ 200 だが、確認の応答の要約が無い（比べられない）
    _assert_unobservable(_in(key, statuses=(200,)))
    # 要約の欄が空（届かなかった・読めなかった送信）
    _assert_unobservable(_in(key, _target(body_digest="")))


def test_probe_summaries_must_cover_every_target_send() -> None:
    # 確認の送信が 2 本、要約は 1 本分だけ
    _assert_unobservable(_in(SQLI, _target(), statuses=(200, 200)))
    # 要約の状態コードが記録と違う
    _assert_unobservable(_in(SQLI, _target(200), statuses=(204,)))
    # 2 本のうち 1 本だけ違う
    _assert_unobservable(_in(SQLI, _target(), _target(body_digest=OTHER)))


def test_every_matching_probe_passes() -> None:
    v = verify_active_fix(_in(SQLI, _target(), _target()))
    assert v.result is VerificationResult.PASS, v.reasons


@pytest.mark.parametrize(
    "second",
    [{"body_digest": OTHER}, {"content_type": "text/plain"}, {"body_reflected": True}],
    ids=["body", "type", "reflected"],
)
def test_controls_that_differ_from_each_other_are_unobservable(second: dict[str, object]) -> None:
    # 送った値を置き換えても、対照の応答が値によって変わる入口。確認が一方の対照と同じでも、
    # 「普通の入力への応答」が 1 つに決まらないので判断しない（どちらとの一致でも PASS にしない）。
    _assert_unobservable(_in(SQLI, _target(), second=second))
    _assert_unobservable(_in(SQLI, _target(**{**_NORMAL, **second}), second=second))


@pytest.mark.parametrize("status", [400, 404, 302])
def test_non_2xx_controls_are_unobservable_even_if_the_probe_matches(status: int) -> None:
    _assert_unobservable(_in(SQLI, _target(status), control_status=status))


@pytest.mark.parametrize("key", [XSS, PT], ids=lambda k: k[2])
def test_response_observed_classes_do_not_need_a_probe_summary(key: tuple[str, str, str]) -> None:
    # XSS・path-traversal は悪用そのものが応答に現れる。確認の要約が無くても、
    # 対照と違っても従来どおり。
    v = verify_active_fix(replace(_in(key, statuses=(400,)), baseline_target_statuses=(200,)))
    assert v.result is VerificationResult.PASS, v.reasons
    v = verify_active_fix(
        replace(_in(key, _target(body_digest=OTHER)), baseline_target_statuses=(200,))
    )
    assert v.result is VerificationResult.PASS, v.reasons


def test_still_exploitable_is_fail_not_unknown() -> None:
    vin = replace(_in(SQLI, _target(500), statuses=(500,)), candidate_confirmed=frozenset({SQLI}))
    assert verify_active_fix(vin).result is VerificationResult.FAIL
