"""AL-122 再々レビュー（2026-12-03、ADR-034 条件 4）: 対象の入口への確認の応答の規則。

純粋な判定（`verify_active_fix`）の試験。
- M1（medium）: sql-injection の判定（オラクル）は「5xx かつ SQL のエラー文字列」だけを見る。
  修正後の確認の応答がエラーを表に出さない形（4xx・対照と違う状態コード）なら、エラーを
  隠しただけで注入が残る修正後と区別できない（検査できない）。PASS ではなく unknown
  （`candidate_target_unobservable`）にする。確認の応答が対照と同じ 2xx（入力を普通の
  データとして扱った形）のときだけ、従来どおり判断する。
- L2（low）: 429 などの入力と関係しない 4xx を「入力を拒んだ」修正として認めていた。
  4xx で認めるのは、入力そのものを拒んだと読める 400・422 だけ。他の 4xx は、修正前の確認にも
  同じ状態コードがあったときだけ認める（ただし 408・423・425・429 の時間・回数・ロックの
  制限は修正前にあっても認めない）。

理由は文字列の値で比べる（修正前のコードには無い理由もあるため、修正前のコードでも読み込める）。
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from aegis_core.states import VerificationResult
from aegis_core.verification import (
    ActiveFixInput,
    ControlObservation,
    TargetObservation,
    verify_active_fix,
)

pytestmark = pytest.mark.safety

SQLI = ("/sqli", "id", "sql-injection")
XSS = ("/xss", "q", "reflected-xss")
V1, V2 = "123456789012", "987654321098"
PAGE = "1" * 32

UNOBSERVABLE = "candidate_target_unobservable"
TARGET_ERROR = "candidate_target_error"


def _both(entry: tuple[str, str], status: int = 200) -> tuple[ControlObservation, ...]:
    return tuple(
        ControlObservation(
            entry=entry,
            value=v,
            status=status,
            content_type="text/html",
            body_digest=PAGE,
            body_empty=False,
            body_reflected=False,
        )
        for v in (V1, V2)
    )


def _in(
    key: tuple[str, str, str],
    *,
    base_target: tuple[int | None, ...],
    cand_target: tuple[int | None, ...],
    control_status: int = 200,
) -> ActiveFixInput:
    entry = (key[0], key[1])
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
        baseline_controls=_both(entry, control_status),
        candidate_controls=_both(entry, control_status),
        baseline_target_statuses=base_target,
        candidate_target_statuses=cand_target,
    )


def _reasons(vin: ActiveFixInput) -> set[str]:
    return {r.value for r in verify_active_fix(vin).reasons}


# --- M1: エラーの表示に頼る判定（sql-injection） -----------------------------------------------


@pytest.mark.parametrize("status", [400, 403, 422, 409, 418])
def test_sqli_target_answered_with_4xx_is_unobservable(status: int) -> None:
    # 修正前は 500 と SQL のエラー（悪用が成立）。修正後は確認に 4xx: 入力を検査で拒んだ
    # （正しい修正）のか、注入されたまま SQL のエラーを捕まえて 4xx を返した（直っていない）のか、
    # 応答からは区別できない。
    vin = _in(SQLI, base_target=(500,), cand_target=(status,))
    v = verify_active_fix(vin)
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    assert UNOBSERVABLE in _reasons(vin)


@pytest.mark.parametrize("status", [201, 204, 202])
def test_sqli_target_2xx_different_from_control_is_unobservable(status: int) -> None:
    # 対照（普通の入力）は 200。確認だけ別の 2xx（空の 204 など）: 普通のデータとして
    # 扱ったと言えない。
    vin = _in(SQLI, base_target=(500,), cand_target=(status,))
    assert verify_active_fix(vin).result is VerificationResult.UNKNOWN
    assert UNOBSERVABLE in _reasons(vin)


def test_sqli_target_4xx_equal_to_4xx_control_is_still_unobservable() -> None:
    # 対照にも 400 を返す入口（12 桁の数字を範囲外として拒むなど）。確認の 400 は対照と同じだが、
    # エラーを隠した形と区別できないので、2xx でなければ判断しない。
    vin = _in(SQLI, base_target=(500,), cand_target=(400,), control_status=400)
    assert verify_active_fix(vin).result is VerificationResult.UNKNOWN
    assert UNOBSERVABLE in _reasons(vin)


def test_sqli_target_handled_like_the_control_passes() -> None:
    # 確認の値を、対照と同じ 2xx の通常の応答で返した（パラメータ化した問い合わせで、
    # 値をデータとして扱った形）。
    # AL-122 3 回目の再レビュー（N-A）: 状態コードだけでなく、確認の応答の要約も対照と
    # 同じであることを入力に足した（要約が無い・違う場合は unknown。
    # `test_al122_target_summary_rules.py`）。
    same = TargetObservation(
        status=200,
        content_type="text/html",
        body_digest=PAGE,
        body_empty=False,
        body_reflected=False,
    )
    vin = replace(
        _in(SQLI, base_target=(500,), cand_target=(200,)), candidate_target_responses=(same,)
    )
    v = verify_active_fix(vin)
    assert v.result is VerificationResult.PASS, v.reasons
    # 同じ状態コードでも、確認の応答の要約が無ければ判断しない（N-A）
    v = verify_active_fix(_in(SQLI, base_target=(500,), cand_target=(200,)))
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    assert UNOBSERVABLE in {r.value for r in v.reasons}


def test_sqli_every_target_send_must_be_observable() -> None:
    vin = _in(SQLI, base_target=(500, 500), cand_target=(200, 400))
    assert verify_active_fix(vin).result is VerificationResult.UNKNOWN
    assert UNOBSERVABLE in _reasons(vin)


def test_sqli_still_exploitable_is_fail_not_unknown() -> None:
    # 確定的な不合格（修正後も悪用が成立）は従来どおり優先する。
    vin = replace(
        _in(SQLI, base_target=(500,), cand_target=(500,)), candidate_confirmed=frozenset({SQLI})
    )
    assert verify_active_fix(vin).result is VerificationResult.FAIL


@pytest.mark.parametrize("status", [200, 400, 422])
def test_response_observed_classes_keep_accepting_rejection(status: int) -> None:
    # reflected-xss は応答そのものに悪用が現れる（隠せば悪用も成立しない）ので、
    # M1 の規則は掛けない。
    v = verify_active_fix(_in(XSS, base_target=(200,), cand_target=(status,)))
    assert v.result is VerificationResult.PASS, v.reasons


# --- L2: 入力と関係しない 4xx -----------------------------------------------------------------


@pytest.mark.parametrize("status", [408, 423, 425, 429])
def test_rate_time_or_lock_4xx_is_not_an_input_rejection(status: int) -> None:
    vin = _in(XSS, base_target=(200,), cand_target=(status,))
    assert verify_active_fix(vin).result is VerificationResult.UNKNOWN
    assert TARGET_ERROR in _reasons(vin)


@pytest.mark.parametrize("status", [408, 423, 425, 429])
def test_rate_time_or_lock_4xx_is_not_accepted_even_if_seen_at_baseline(status: int) -> None:
    vin = _in(XSS, base_target=(status, 200), cand_target=(status,))
    assert verify_active_fix(vin).result is VerificationResult.UNKNOWN
    assert TARGET_ERROR in _reasons(vin)


@pytest.mark.parametrize("status", [401, 403, 405, 406, 407, 409, 411, 421, 451])
def test_other_new_4xx_is_not_accepted(status: int) -> None:
    # 認証・権限・メソッド・ネゴシエーションなどは、入力の値と関係なく返る
    # （入口の設定が変わった形）。
    vin = _in(XSS, base_target=(200,), cand_target=(status,))
    assert verify_active_fix(vin).result is VerificationResult.UNKNOWN
    assert TARGET_ERROR in _reasons(vin)


@pytest.mark.parametrize("status", [401, 403])
def test_auth_4xx_already_seen_at_baseline_is_accepted(status: int) -> None:
    v = verify_active_fix(_in(XSS, base_target=(status,), cand_target=(status,)))
    assert v.result is VerificationResult.PASS, v.reasons


@pytest.mark.parametrize("status", [400, 422])
def test_input_rejection_4xx_is_accepted(status: int) -> None:
    v = verify_active_fix(_in(XSS, base_target=(200,), cand_target=(status,)))
    assert v.result is VerificationResult.PASS, v.reasons


@pytest.mark.parametrize("status", [100, 101, 199])
def test_informational_status_is_not_accepted(status: int) -> None:
    vin = _in(XSS, base_target=(200,), cand_target=(status,))
    assert verify_active_fix(vin).result is VerificationResult.UNKNOWN
    assert TARGET_ERROR in _reasons(vin)
