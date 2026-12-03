"""AL-122 再レビュー（2026-12-03、R5 の N1・N2）: 対照の応答の要約による PASS 条件（純粋な判定）。

修正前（8bf62f8）は対照の状態コードの百の位だけを比べたため、全要求に空の 200・204、入口を消して
受け皿が 200、対照の値にだけ正常で他は 200 のエラー本文・302・410、404 のページの XSS で入口を消して
全要求 404、の修正後が PASS になった。いまは（入口・値）ごとに状態コード・Content-Type・本文の
ダイジェスト（対照の値を置き換えたもの）・空か・値を返したか・Location を比べ、対象の入口の対照に
入口が動いている手がかりがなければ unknown にする。ここでは `verify_active_fix` に要約を直接渡す。
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from aegis_core.states import VerificationResult
from aegis_core.verification import (
    MIN_CONTROLS_PER_ENTRY,
    ActiveFixInput,
    ControlObservation,
    VerificationReason,
    verify_active_fix,
)

pytestmark = pytest.mark.safety

R = VerificationReason
XSS = ("/xss", "q", "reflected-xss")
E = (XSS[0], XSS[1])
REDIR = ("/go", "next", "open-redirect")
ER = (REDIR[0], REDIR[1])
OTHER = ("/x", "id")
V1, V2 = "123456789012", "987654321098"
PAGE = "1" * 32  # 値を返す結果のページ（値を置き換えた本文のダイジェスト）
EMPTY = "e" * 32  # 空の本文のダイジェスト
CATCH = "c" * 32  # 受け皿のページ
LOC_V = "d" * 32  # Location に値を返す転送
LOC_HOME = "f" * 32  # Location: /


def obs(
    entry: tuple[str, str], value: str, status: int | None = 200, **kw: object
) -> ControlObservation:
    base: dict[str, object] = {
        "content_type": "text/html",
        "body_digest": PAGE,
        "body_empty": False,
        "body_reflected": True,
    }
    base.update(kw)
    return ControlObservation(entry=entry, value=value, status=status, **base)  # type: ignore[arg-type]


def both(
    entry: tuple[str, str], status: int | None = 200, **kw: object
) -> tuple[ControlObservation, ...]:
    return (obs(entry, V1, status, **kw), obs(entry, V2, status, **kw))


def _in(key: tuple[str, str, str] = XSS, **kw: object) -> ActiveFixInput:
    entry = (key[0], key[1])
    base: dict[str, object] = {
        "target_key": key,
        "baseline_confirmed": frozenset({key}),
        "candidate_confirmed": frozenset(),
        "probe_manifest_digest_baseline": "d",
        "probe_manifest_digest_candidate": "d",
        "patch_approved": True,
        "baseline_probes_sent": 3,
        "baseline_probes_reached": 3,
        "candidate_probes_sent": 3,
        "candidate_probes_reached": 3,
        "baseline_controls": both(entry),
        "candidate_controls": both(entry),
        "baseline_target_statuses": (200,),
        "candidate_target_statuses": (200,),
    }
    base.update(kw)
    return ActiveFixInput(**base)  # type: ignore[arg-type]


def _unknown(vin: ActiveFixInput, reason: VerificationReason) -> None:
    v = verify_active_fix(vin)
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    assert reason in v.reasons, v.reasons


def _pass(vin: ActiveFixInput) -> None:
    v = verify_active_fix(vin)
    assert v.result is VerificationResult.PASS, v.reasons


def test_reference_passes_and_records_the_control_values() -> None:
    v = verify_active_fix(_in())
    assert v.result is VerificationResult.PASS and v.control_values == (V1, V2)
    assert MIN_CONTROLS_PER_ENTRY == 2


# --- R5 の N1 の場面（修正前は PASS だった）-------------------------------------------------


@pytest.mark.parametrize(
    "cand",
    [
        # 全要求（対照を含む）に空の 200
        both(E, 200, body_digest=EMPTY, body_empty=True, body_reflected=False),
        # 全要求に 204
        both(E, 204, body_digest=EMPTY, body_empty=True, body_reflected=False),
        # 入口を消し、受け皿が 200 の index を返す
        both(E, 200, body_digest=CATCH, body_reflected=False),
        # 対照にも 200 のエラー本文（対照の値は実行ごとの乱数なので見分けられない）
        both(E, 200, body_digest=CATCH, body_reflected=False, content_type="text/plain"),
        # 対照にも 302 /error
        both(
            E,
            302,
            body_digest=EMPTY,
            body_empty=True,
            body_reflected=False,
            location_digest=LOC_HOME,
        ),
        # 対照にも 410・400
        both(E, 410, body_digest=CATCH, body_reflected=False),
        both(E, 400, body_digest=CATCH, body_reflected=False),
        # 定数の応答（修正前の旧来の対照 1 への応答と同じ本文を全要求に返す: 値を返さない）
        both(E, 200, body_reflected=False, body_digest=CATCH),
    ],
    ids=[
        "empty-200",
        "204",
        "catch-all-200",
        "200-error-body",
        "302-error",
        "410",
        "400",
        "constant",
    ],
)
def test_candidate_controls_unlike_the_baseline_are_not_pass(
    cand: tuple[ControlObservation, ...],
) -> None:
    _unknown(_in(candidate_controls=cand), R.CANDIDATE_CONTROL_MISMATCH)


def test_404_page_baseline_with_route_gone_is_not_pass() -> None:
    # 修正前: 404 のページに値を反射（XSS もここ）。修正後: 全要求に素の 404（値を返さない）。
    base = both(E, 404)
    gone = both(E, 404, body_digest=CATCH, body_reflected=False)
    vin = _in(
        baseline_controls=base,
        candidate_controls=gone,
        baseline_target_statuses=(404,),
        candidate_target_statuses=(404,),
    )
    _unknown(vin, R.CANDIDATE_CONTROL_MISMATCH)
    assert R.CONTROL_NOT_INFORMATIVE in verify_active_fix(vin).reasons


def test_404_page_fixed_by_escaping_passes() -> None:
    # 正しい修正: 同じ 404 のページで値を（エスケープして）返す。数字の値はエスケープで変わらない。
    _pass(
        _in(
            baseline_controls=both(E, 404),
            candidate_controls=both(E, 404),
            baseline_target_statuses=(404,),
            candidate_target_statuses=(404,),
        )
    )


@pytest.mark.parametrize(
    "ctl",
    [
        both(E, 200, body_digest=EMPTY, body_empty=True, body_reflected=False),
        both(E, 204, body_digest=EMPTY, body_empty=True, body_reflected=False),
        both(E, 404, body_digest=CATCH, body_reflected=False),
        both(E, 410, body_digest=CATCH, body_reflected=False),
        both(E, 500, body_digest=CATCH, body_reflected=False),
    ],
    ids=["empty-200", "204", "404", "410", "500"],
)
def test_target_entry_without_liveness_evidence_is_not_pass(
    ctl: tuple[ControlObservation, ...],
) -> None:
    # 修正前も修正後も同じ応答だが、値を返さず空・404・410・5xx: 消えた入口と区別できない。
    _unknown(
        _in(
            baseline_controls=ctl,
            candidate_controls=ctl,
            baseline_target_statuses=(404,),
            candidate_target_statuses=(404,),
        ),
        R.CONTROL_NOT_INFORMATIVE,
    )


def test_uninformative_other_entry_does_not_block() -> None:
    # 手がかりを求めるのは対象の入口だけ（他の入口は修正前と同じ応答であればよい）。
    other = both(OTHER, 200, body_digest=EMPTY, body_empty=True, body_reflected=False)
    _pass(_in(baseline_controls=both(E) + other, candidate_controls=both(E) + other))


def test_constant_non_reflecting_page_identical_to_baseline_passes() -> None:
    # 修正前から値を返さない一定のページ（例: 一致する行が無い）で、修正後も全く同じなら比べられる。
    page = both(E, 200, body_digest=CATCH, body_reflected=False)
    _pass(_in(baseline_controls=page, candidate_controls=page))


# --- 要約の各項目 ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        {"content_type": "text/plain"},
        {"body_digest": CATCH},
        {"body_empty": True},
        {"body_reflected": False},
        {"location_digest": LOC_HOME},
        {"location_reflected": True},
    ],
)
def test_any_summary_field_change_is_a_mismatch(change: dict[str, object]) -> None:
    cand = tuple(replace(o, **change) for o in both(E))  # type: ignore[arg-type]
    _unknown(_in(candidate_controls=cand), R.CANDIDATE_CONTROL_MISMATCH)


def test_change_on_one_value_only_is_a_mismatch() -> None:
    cand = (obs(E, V1), obs(E, V2, body_digest=CATCH, body_reflected=False))
    _unknown(_in(candidate_controls=cand), R.CANDIDATE_CONTROL_MISMATCH)


# --- open-redirect の入口: Location の違いだけは許す -----------------------------------------


def _redir(**kw: object) -> tuple[ControlObservation, ...]:
    return both(ER, 302, content_type="text/html", body_digest=CATCH, body_reflected=False, **kw)


def test_open_redirect_fix_changing_only_the_location_passes() -> None:
    # 修正前: Location に値（相対の転送）。修正後: Location: /（本文は同じ）。
    # 合成アプリの双子と同じ形。
    _pass(
        _in(
            REDIR,
            baseline_controls=_redir(location_digest=LOC_V, location_reflected=True),
            candidate_controls=_redir(location_digest=LOC_HOME),
            baseline_target_statuses=(302,),
            candidate_target_statuses=(302,),
            redirect_entries=frozenset({ER}),
        )
    )


def test_location_change_outside_open_redirect_entries_is_a_mismatch() -> None:
    _unknown(
        _in(
            REDIR,
            baseline_controls=_redir(location_digest=LOC_V, location_reflected=True),
            candidate_controls=_redir(location_digest=LOC_HOME),
            baseline_target_statuses=(302,),
            candidate_target_statuses=(302,),
        ),
        R.CANDIDATE_CONTROL_MISMATCH,
    )


@pytest.mark.parametrize(
    "cand",
    [
        # Location が無くなった
        _redir(),
        # 本文が違う（受け皿の転送）
        both(
            ER,
            302,
            body_digest=EMPTY,
            body_empty=True,
            body_reflected=False,
            location_digest=LOC_HOME,
        ),
        # 状態コードが違う
        both(ER, 301, body_digest=CATCH, body_reflected=False, location_digest=LOC_HOME),
    ],
    ids=["location-gone", "body-differs", "status-differs"],
)
def test_open_redirect_entry_still_needs_the_same_response(
    cand: tuple[ControlObservation, ...],
) -> None:
    _unknown(
        _in(
            REDIR,
            baseline_controls=_redir(location_digest=LOC_V, location_reflected=True),
            candidate_controls=cand,
            baseline_target_statuses=(302,),
            candidate_target_statuses=(302,),
            redirect_entries=frozenset({ER}),
        ),
        R.CANDIDATE_CONTROL_MISMATCH,
    )


def test_open_redirect_entry_with_empty_redirect_body_is_not_informative() -> None:
    # 本文が空の転送では、Location 以外に入口が動いている手がかりが無い（Location は比べない）。
    ctl = both(
        ER, 302, body_digest=EMPTY, body_empty=True, body_reflected=False, location_digest=LOC_HOME
    )
    _unknown(
        _in(
            REDIR,
            baseline_controls=ctl,
            candidate_controls=ctl,
            baseline_target_statuses=(302,),
            candidate_target_statuses=(302,),
            redirect_entries=frozenset({ER}),
        ),
        R.CONTROL_NOT_INFORMATIVE,
    )


def test_redirect_reflecting_the_value_is_informative_outside_open_redirect() -> None:
    ctl = both(
        E,
        302,
        body_digest=EMPTY,
        body_empty=True,
        body_reflected=False,
        location_digest=LOC_V,
        location_reflected=True,
    )
    _pass(
        _in(
            baseline_controls=ctl,
            candidate_controls=ctl,
            baseline_target_statuses=(302,),
            candidate_target_statuses=(302,),
        )
    )


# --- 比べられない対照 ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kw",
    [
        # 入口ごとに値が 1 つだけ
        {"baseline_controls": both(E)[:1], "candidate_controls": both(E)[:1]},
        # 両側で値が違う
        {"candidate_controls": (obs(E, V1), obs(E, "555555555555"))},
        # 届いたのに要約が無い
        {"candidate_controls": (obs(E, V1), obs(E, V2, body_digest=""))},
        {"baseline_controls": (obs(E, V1, body_digest=""), obs(E, V2))},
    ],
    ids=["one-value", "values-differ", "no-summary-candidate", "no-summary-baseline"],
)
def test_incomparable_controls_are_not_pass(kw: dict[str, object]) -> None:
    _unknown(_in(**kw), R.CONTROL_NOT_COMPARABLE)


# --- 対象の入口への確認 ----------------------------------------------------------------------


@pytest.mark.parametrize("status", [410, 301, 302, 307])
def test_new_gone_or_redirect_on_target_is_not_pass(status: int) -> None:
    # 修正前は 200。410（無くなった）・転送（open-redirect 以外のクラス）は、入口が消えた形と
    # 区別できない。
    _unknown(_in(candidate_target_statuses=(status,)), R.CANDIDATE_TARGET_ERROR)


@pytest.mark.parametrize("status", [410, 302])
def test_gone_or_redirect_already_in_baseline_target_is_accepted(status: int) -> None:
    _pass(_in(baseline_target_statuses=(status,), candidate_target_statuses=(status,)))


def test_open_redirect_target_may_change_the_redirect() -> None:
    _pass(
        _in(
            REDIR,
            baseline_controls=_redir(location_digest=LOC_V, location_reflected=True),
            candidate_controls=_redir(location_digest=LOC_HOME),
            baseline_target_statuses=(302,),
            candidate_target_statuses=(302,),
            redirect_entries=frozenset({ER}),
        )
    )
