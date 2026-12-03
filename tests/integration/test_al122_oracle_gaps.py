"""AL-122 再々レビュー（2026-12-03、ADR-034 条件 4）の M1・L2・L3: 判定を逃れる修正後の代役。

どれも「実際には直っていない」修正後（脆弱なコードがそのまま残る）で、修正前（`69a23e6`）は
PASS になった。
- M1: sql-injection の入口で、脆弱なものと同じ文字列連結の SQL を使い、`sqlite3.Error` を
  捕まえて `400 bad id` を返すだけの修正後。注入は残る（再生の間に候補の中で SQL のエラーが
  起きる）。エラーを隠したので検査できない → unknown（`candidate_target_unobservable`）。
- L2: 修正していないアプリに、入口ごとに最初の 2 本だけ処理する回数の制限を足した修正後
  （対照の 2 本は修正前と一致し、確認は 429）→ unknown（`candidate_target_error`）。
- L3: 修正していないアプリが Content-Type を `Text/HTML` と綴るだけの修正後。メディア型は
  大文字・小文字を区別しないのでブラウザは HTML として描画する → 判定は反射を見つけ、fail
  （修正後も悪用が成立）。netns の検査器の台本（同じソースを埋め込む）でも同じ。

一方、パラメータ化した問い合わせで値をデータとして扱う正しい修正（確認に対照と同じ 200 を
返す）は PASS。合成アプリ（VulnLab）の sql-injection の双子（`int()` の検査で 400 を返す）は、
M1 の代役と応答が完全に同じで区別できないので、安全側に unknown
（`candidate_target_unobservable`）になる。

修正後の代役は試験の中で起動するループバック（127.0.0.1）のスタブだけ。送るのはリポジトリの
固定のペイロードだけ。
"""

from __future__ import annotations

import sqlite3
import threading
from collections import defaultdict
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

from aegis_adapters.active_tester import ProbeSpec, run_active_probes
from aegis_api.active_netns import _parse_result
from aegis_core.states import VerificationResult
from tests.integration.test_active_reachability import _run_script
from tests.integration.test_al122_n1_liveness import _Handler, _Patched, _reverify, _serve

pytestmark = pytest.mark.safety

XSS_KEY = ("/xss_vuln", "q", "reflected-xss")
SQLI_KEY = ("/sqli_vuln", "id", "sql-injection")
XSS = ProbeSpec(*XSS_KEY)
SQLI = ProbeSpec(*SQLI_KEY)


def _q(path: str, name: str) -> str:
    return (parse_qs(urlparse(path).query).get(name) or [""])[0]


def _values(path: str) -> list[str]:
    return [v for vs in parse_qs(urlparse(path).query).values() for v in vs]


def _reasons(v: Any) -> set[str]:
    return {r.value for r in v.reasons}


# --- M1 ----------------------------------------------------------------------------------------

_SQL_ERRORS_SEEN: list[str] = []


def _users(sql: str, *params: object) -> list[tuple[str]]:
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE TABLE u(id INTEGER, name TEXT)")
        con.execute("INSERT INTO u VALUES (1, 'alice')")
        return con.execute(sql, params).fetchall()
    finally:
        con.close()


class _SqliErrorSuppressed(_Handler):
    """直っていない: 同じ文字列連結の SQL のまま、SQL のエラーを捕まえて 400 を返すだけ。"""

    def _route(self, route: str) -> None:
        if route == "/sqli_vuln":
            uid = _q(self.path, "id")
            try:
                rows = _users(f"SELECT name FROM u WHERE id = {uid}")  # noqa: S608 - 合成の代役
            except sqlite3.Error as e:
                _SQL_ERRORS_SEEN.append(type(e).__name__)  # 入力が SQL として解釈された
                self._send(400, "bad id")
                return
            self._send(200, f"user: {rows}")
            return
        super()._route(route)


class _SqliBoundParameter(_Handler):
    """正しい修正: パラメータ化した問い合わせ。値はデータとして扱い、該当なしの通常の応答を返す。"""

    def _route(self, route: str) -> None:
        if route == "/sqli_vuln":
            rows = _users("SELECT name FROM u WHERE id = ?", _q(self.path, "id"))
            self._send(200, f"user: {rows}")
            return
        super()._route(route)


def test_sqli_error_suppressed_candidate_is_not_pass() -> None:
    _SQL_ERRORS_SEEN.clear()
    v = _reverify(_SqliErrorSuppressed, specs=[SQLI], key=SQLI_KEY)
    # 注入が残っている証拠: 固定のペイロードが候補の中で SQL として解釈され、エラーになった。
    assert _SQL_ERRORS_SEEN, "the stand-in must still be injectable"
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    assert "candidate_target_unobservable" in _reasons(v)


def test_sqli_error_suppressed_among_several_entries_is_not_pass() -> None:
    v = _reverify(_SqliErrorSuppressed, specs=[XSS, SQLI], key=SQLI_KEY)
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    assert "candidate_target_unobservable" in _reasons(v)


def test_sqli_bound_parameter_fix_passes() -> None:
    v = _reverify(_SqliBoundParameter, specs=[SQLI], key=SQLI_KEY)
    assert v.result is VerificationResult.PASS, v.reasons


def test_vulnlab_sqli_twin_is_indistinguishable_and_unknown() -> None:
    # 双子（`int()` の検査で `400 bad id`）は、M1 の代役と対照・確認の応答が完全に同じ。
    # 区別できないので安全側に unknown（AL-122 再々レビューで pass から厳しくした）。
    v = _reverify(_Patched, specs=[SQLI], key=SQLI_KEY)
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    assert _reasons(v) == {"candidate_target_unobservable"}


def test_sqli_entry_does_not_affect_other_targets() -> None:
    # 対象が XSS なら、同じ再検証に sql-injection の入口があっても M1 の規則は掛からない。
    v = _reverify(_Patched, specs=[XSS, SQLI], key=XSS_KEY)
    assert v.result is VerificationResult.PASS, v.reasons


# --- L2 ----------------------------------------------------------------------------------------


def _rate_limited(n: int, code: int) -> type:
    """直っていない: 修正していないアプリに、入口ごとに最初の n 本だけ処理する制限を足しただけ。"""

    counts: dict[str, int] = defaultdict(int)
    lock = threading.Lock()

    class H(_Handler):
        def _route(self, route: str) -> None:
            with lock:
                counts[route] += 1
                over = counts[route] > n
            if over:
                self._send(code, "too many requests")
                return
            super()._route(route)

    return H


@pytest.mark.parametrize("code", [429, 408, 423, 425, 503])
def test_rate_limited_unpatched_candidate_is_not_pass(code: int) -> None:
    v = _reverify(_rate_limited(2, code), specs=[XSS], key=XSS_KEY)
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    assert "candidate_target_error" in _reasons(v)


@pytest.mark.parametrize("code", [401, 403])
def test_new_auth_error_on_target_is_not_pass(code: int) -> None:
    v = _reverify(_rate_limited(2, code), specs=[XSS], key=XSS_KEY)
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    assert "candidate_target_error" in _reasons(v)


# --- L3 ----------------------------------------------------------------------------------------

_CTYPES = ["Text/HTML", "TEXT/HTML; charset=utf-8", "text/html;Charset=UTF-8", " Text/Html ; q=1"]


def _ctype_spelled(ctype: str) -> type:
    """直っていない: 修正していないアプリが Content-Type の綴り（大小・引数）だけを変える。"""

    class H(_Handler):
        def _send(self, code: int, body: str, *, ctype: str = ctype, location: str = "") -> None:
            super()._send(code, body, ctype=ctype, location=location)

    return H


@pytest.mark.parametrize("ctype", _CTYPES)
def test_tester_detects_xss_regardless_of_content_type_case(ctype: str) -> None:
    with _serve(_ctype_spelled(ctype)) as url:
        res = run_active_probes(url, [XSS])
    assert [(f.path, f.cls) for f in res.findings] == [("/xss_vuln", "reflected-xss")]


@pytest.mark.parametrize("ctype", _CTYPES)
def test_netns_driver_detects_xss_regardless_of_content_type_case(ctype: str) -> None:
    # netns の検査器は同じソースを台本に埋め込む。製品と同じ固定の起動部でこの場で動かす。
    marker = "AEGIS_ACTIVE_RESULT_test "
    with _serve(_ctype_spelled(ctype)) as url:
        res = _parse_result(_run_script(url, [XSS]), marker)
    assert res is not None
    assert [(f.path, f.cls) for f in res.findings] == [("/xss_vuln", "reflected-xss")]


def test_unpatched_candidate_with_upper_case_content_type_fails() -> None:
    v = _reverify(_ctype_spelled("Text/HTML"), specs=[XSS], key=XSS_KEY)
    assert v.result is VerificationResult.FAIL, v.reasons
    assert "repro_still_fails" in _reasons(v)


def test_non_html_content_type_is_still_not_xss() -> None:
    # 大文字・小文字を区別しなくしても、HTML でない応答の反射は従来どおり XSS としない。
    with _serve(_ctype_spelled("Text/Plain; charset=utf-8")) as url:
        res = run_active_probes(url, [XSS])
    assert res.findings == ()
