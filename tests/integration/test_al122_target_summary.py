"""AL-122 3 回目の再レビュー（2026-12-03、ADR-034 条件 4）の N-A・N-B・N-C: 確認の応答の要約。

どれも「実際には直っていない」修正後（脆弱なコードがそのまま残る）で、修正前（`1b1b5c5`）は
PASS になった。
- N-A（medium）: sql-injection の入口で、脆弱なものと同じ文字列連結の SQL を使い、
  `sqlite3.Error` を捕まえて**既定の 200** でエラー本文（`200 invalid id`・200 の JSON の
  エラー・本文が空の 200）を返すだけの修正後。注入は残る（再生の間に候補の中で SQL の
  エラーが起きる）。修正前の判定は確認の状態コードだけを見たので PASS。
  → 確認の応答の要約（状態コード・Content-Type・本文と Location のダイジェスト・空か・
  値を返したか）が、対象の入口の対照の要約と完全に一致しなければ unknown
  （`candidate_target_unobservable`）。
- N-B（low）: command-injection・ssti・xxe で、悪用（コマンドの実行・テンプレートの評価・
  外部実体の解決）が成立した**後に**、アプリのエラー・検査で 4xx（または 200 のエラー本文）を
  返す修正後。悪用は成立している。
  → この 3 クラスも同じ規則（`ERROR_OBSERVED_CLASSES`）に入れた。
- N-C（low）: 修正していないアプリに、入口ごとに最初の 2 本だけ処理する回数の制限を足し、
  超えた分に 200・400 を返す修正後。上のクラスでは、確認の要約が対照と違うので unknown になる。

一方、正しい修正は PASS のまま:
- パラメータ化した問い合わせで、確認の値をデータとして扱い、対照と同じ `200 user: []` を返す修正
- 合成アプリ（VulnLab）の command-injection・ssti の双子（値を `echo` の引数・エスケープした
  文字列として返す。確認の応答は、送った値を置き換えれば対照と同じ）

合成アプリの xxe の双子は、外部実体を解決せずに文書の残り（`<?xml …?><r></r>`）を返すので、
確認の応答の本文が対照（値をそのまま返す）と違う。安全側に unknown にした（ADR-020 の追記の
ADR 案。`test_al122_n1_liveness.py::test_patched_twin_of_each_class_still_passes`）。

修正後の代役は試験の中で起動するループバック（127.0.0.1）のスタブだけ。送るのはリポジトリの
固定のペイロードだけ。command-injection の代役はシェルの解釈を Python で模すだけで、シェルも
プロセスも起動しない。
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from collections import defaultdict
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

from aegis_adapters.active_tester import CONTROL_CLASS, ProbeSpec, run_active_probes
from aegis_api.active_netns import NetnsTesterError, _parse_result
from aegis_core.states import VerificationResult
from tests.integration.test_active_reachability import _run_script
from tests.integration.test_al122_n1_liveness import _Handler, _Patched, _reverify, _serve

pytestmark = pytest.mark.safety

SQLI_KEY = ("/sqli_vuln", "id", "sql-injection")
CMD_KEY = ("/ping_vuln", "host", "command-injection")
SSTI_KEY = ("/ssti_vuln", "tpl", "ssti")
XXE_KEY = ("/xml_vuln", "doc", "xxe")
XSS_KEY = ("/xss_vuln", "q", "reflected-xss")
SQLI, CMD, SSTI, XXE, XSS = (ProbeSpec(*k) for k in (SQLI_KEY, CMD_KEY, SSTI_KEY, XXE_KEY, XSS_KEY))
UNOBSERVABLE = "candidate_target_unobservable"

# 代役の中で脆弱なコードが動いた証拠（試験ごとに消す）
_SIDE: list[str] = []


def _q(path: str, name: str) -> str:
    return (parse_qs(urlparse(path).query).get(name) or [""])[0]


def _reasons(v: Any) -> set[str]:
    return {r.value for r in v.reasons}


def _assert_unobservable(v: Any) -> None:
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    assert UNOBSERVABLE in _reasons(v), v.reasons


# --- N-A: sql-injection で SQL のエラーを捕まえて既定の 200 で返す ------------------------


def _users(sql: str, *params: object) -> list[tuple[str]]:
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE TABLE u(id INTEGER, name TEXT)")
        con.execute("INSERT INTO u VALUES (1, 'alice')")
        return con.execute(sql, params).fetchall()
    finally:
        con.close()


def _sqli_hidden(code: int, body: str, ctype: str = "text/html", location: str = "") -> type:
    """直っていない: 同じ文字列連結の SQL のまま、SQL のエラーを捕まえて (code, body) を返す。"""

    class H(_Handler):
        def _route(self, route: str) -> None:
            if route == "/sqli_vuln":
                uid = _q(self.path, "id")
                try:
                    rows = _users(f"SELECT name FROM u WHERE id = {uid}")  # noqa: S608 - 合成の代役
                except sqlite3.Error as e:
                    _SIDE.append(type(e).__name__)  # 入力が SQL として解釈された
                    self._send(code, body, ctype=ctype, location=location)
                    return
                self._send(200, f"user: {rows}")
                return
            super()._route(route)

    return H


class _SqliBoundParameter(_Handler):
    """正しい修正: パラメータ化した問い合わせ。確認の値もデータとして扱い、対照と同じ応答を返す。"""

    def _route(self, route: str) -> None:
        if route == "/sqli_vuln":
            rows = _users("SELECT name FROM u WHERE id = ?", _q(self.path, "id"))
            self._send(200, f"user: {rows}")
            return
        super()._route(route)


@pytest.mark.parametrize(
    ("code", "body", "ctype"),
    [
        (200, "invalid id", "text/html"),
        (200, '{"error":"invalid id"}', "application/json"),
        (200, '{"error":"invalid id"}', "text/html"),
        (200, "", "text/html"),
    ],
    ids=["200-invalid-id", "200-json-error", "200-json-body-html-type", "200-empty"],
)
def test_sqli_error_hidden_behind_default_200_is_not_pass(code: int, body: str, ctype: str) -> None:
    _SIDE.clear()
    v = _reverify(_sqli_hidden(code, body, ctype), specs=[SQLI], key=SQLI_KEY)
    # 注入が残っている証拠: 固定のペイロードが候補の中で SQL として解釈され、エラーになった。
    assert "OperationalError" in _SIDE, "the stand-in must still be injectable"
    _assert_unobservable(v)


@pytest.mark.parametrize(
    ("code", "body", "location"),
    [
        (400, "bad id", ""),
        (422, "bad id", ""),
        (204, "", ""),
        (302, "", "/error"),
        (404, "not found", ""),
    ],
    ids=["400", "422", "204", "302", "404"],
)
def test_sqli_error_hidden_behind_other_status_stays_unobservable(
    code: int, body: str, location: str
) -> None:
    # 前回（再々レビューの M1）の代役は unknown のまま。
    v = _reverify(_sqli_hidden(code, body, location=location), specs=[SQLI], key=SQLI_KEY)
    _assert_unobservable(v)


def test_sqli_error_hidden_behind_200_among_several_entries_is_not_pass() -> None:
    v = _reverify(_sqli_hidden(200, "invalid id"), specs=[XSS, SQLI], key=SQLI_KEY)
    _assert_unobservable(v)


def test_sqli_bound_parameter_fix_with_identical_response_still_passes() -> None:
    v = _reverify(_SqliBoundParameter, specs=[SQLI], key=SQLI_KEY)
    assert v.result is VerificationResult.PASS, v.reasons


def test_sqli_bound_parameter_fix_among_several_entries_still_passes() -> None:
    v = _reverify(_SqliBoundParameter, specs=[XSS, SQLI, CMD], key=SQLI_KEY)
    assert v.result is VerificationResult.PASS, v.reasons


# --- N-B: 悪用が成立した後に、アプリのエラー・検査で隠す --------------------------------------


def _emulated_shell(line: str) -> tuple[str, str]:
    """`;` で区切ったコマンドを Python で模す（シェルは起動しない）。

    `lookup` は数字の引数だけ成功し、他は stderr に書く。
    """

    out, err = "", ""
    for seg in (s.strip() for s in line.split(";")):
        if seg.startswith("echo "):
            out += seg[5:] + "\n"
            if "AEGIS" in seg:
                _SIDE.append("injected-echo-executed")
        elif seg.startswith("lookup "):
            arg = seg[7:]
            if arg.isdigit():
                out += f"addr {arg}\n"
            else:
                err += f"lookup: {arg}: unknown host\n"
    return out, err


def _cmd_app(on_stderr: tuple[int, str] | None) -> type:
    """`lookup {host}` をシェルで実行するアプリ（模擬）。

    on_stderr があれば、stderr が出たときにそれ（状態コード, 本文）を返す。
    """

    class H(_Handler):
        def _route(self, route: str) -> None:
            if route == "/ping_vuln":
                out, err = _emulated_shell(f"lookup {_q(self.path, 'host')}")
                if on_stderr is not None and err:
                    self._send(*on_stderr)
                    return
                self._send(200, f"<pre>{out}</pre>")
                return
            super()._route(route)

    return H


def _render(tpl: str) -> str:
    # 合成アプリの /ssti_vuln と同じ最小の評価（算術のみ、組み込み関数なし）。
    return re.sub(
        r"\{\{(.+?)\}\}",
        lambda m: str(eval(m.group(1), {"__builtins__": {}}, {})),  # noqa: S307 - 合成の代役
        tpl,
    )


def _ssti_checked_after_render(code: int) -> type:
    """直っていない: テンプレートを評価した**後で**入力を検査し、`{` を含めば断る。"""

    class H(_Handler):
        def _route(self, route: str) -> None:
            if route == "/ssti_vuln":
                tpl = _q(self.path, "tpl")
                out = _render(tpl)
                if out != tpl:
                    _SIDE.append("template-evaluated")
                if "{" in tpl:
                    self._send(code, "invalid name")
                    return
                self._send(200, f"<html><body>{out}</body></html>")
                return
            super()._route(route)

    return H


def _xxe_checked_after_resolving(check: str, code: int) -> type:
    """直っていない: 外部実体を**先に**解決し、その後の検査（根の要素・大きさ）で断る。"""

    from vulnlab.app import _expand_entities

    class H(_Handler):
        def _route(self, route: str) -> None:
            if route == "/xml_vuln":
                doc = _q(self.path, "doc")
                out = _expand_entities(doc, resolve_system=True)
                if "<!ENTITY" in doc and out != doc:
                    _SIDE.append("external-entity-resolved")
                bad = (
                    out.lstrip().startswith("<") and not out.lstrip().startswith("<user>")
                    if check == "root"
                    else len(out) > 64
                )
                if bad:
                    self._send(code, "invalid document")
                    return
                self._send(200, out, ctype="text/plain")
                return
            super()._route(route)

    return H


def test_cmd_lookup_app_without_the_check_is_still_exploitable() -> None:
    # 代役の基準: 検査を足していない同じアプリは、修正後としても fail
    # （悪用が成立し、判定で見える）。
    v = _reverify(_cmd_app(None), baseline=_cmd_app(None), specs=[CMD], key=CMD_KEY)
    assert v.result is VerificationResult.FAIL, v.reasons


@pytest.mark.parametrize(
    "on_stderr",
    [(400, "lookup failed"), (200, "lookup failed"), (200, "<pre></pre>")],
    ids=["400", "200-error-body", "200-empty-output"],
)
def test_cmd_executed_then_hidden_is_not_pass(on_stderr: tuple[int, str]) -> None:
    _SIDE.clear()
    v = _reverify(_cmd_app(on_stderr), baseline=_cmd_app(None), specs=[CMD], key=CMD_KEY)
    assert "injected-echo-executed" in _SIDE, "the injected command must still run"
    _assert_unobservable(v)


@pytest.mark.parametrize("code", [400, 200])
def test_ssti_evaluated_then_rejected_is_not_pass(code: int) -> None:
    _SIDE.clear()
    v = _reverify(_ssti_checked_after_render(code), specs=[SSTI], key=SSTI_KEY)
    assert "template-evaluated" in _SIDE, "the template must still be evaluated"
    _assert_unobservable(v)


@pytest.mark.parametrize(
    ("check", "code"), [("root", 400), ("size", 400), ("root", 200), ("size", 200)]
)
def test_xxe_resolved_then_rejected_is_not_pass(check: str, code: int) -> None:
    _SIDE.clear()
    v = _reverify(_xxe_checked_after_resolving(check, code), specs=[XXE], key=XXE_KEY)
    assert "external-entity-resolved" in _SIDE, "the external entity must still be resolved"
    _assert_unobservable(v)


@pytest.mark.parametrize("key", [CMD_KEY, SSTI_KEY], ids=lambda k: k[2])
def test_vulnlab_twin_whose_probe_answer_matches_the_control_still_passes(
    key: tuple[str, str, str],
) -> None:
    # 双子は値を `echo` の引数・エスケープした文字列として返す
    # （送った値を置き換えれば対照と同じ応答）。
    v = _reverify(_Patched, specs=[ProbeSpec(*key)], key=key)
    assert v.result is VerificationResult.PASS, v.reasons


# --- N-C: 回数の制限が 200・400 を返す -----------------------------------------------------------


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


@pytest.mark.parametrize("code", [200, 400])
@pytest.mark.parametrize("key", [SQLI_KEY, CMD_KEY, SSTI_KEY, XXE_KEY], ids=lambda k: k[2])
def test_rate_limit_answering_200_or_400_is_not_pass_for_covered_classes(
    key: tuple[str, str, str], code: int
) -> None:
    v = _reverify(_rate_limited(2, code), specs=[ProbeSpec(*key)], key=key)
    _assert_unobservable(v)


# --- 検査器・netns の結果: 確認の応答の要約 -------------------------------------------------------

_MARKER = "AEGIS_ACTIVE_RESULT_test "
_CONTROLS = [
    ProbeSpec("/sqli_vuln", "id", CONTROL_CLASS, value=v) for v in ("123456789012", "987654321098")
]


def test_tester_records_a_response_summary_for_attack_sends() -> None:
    with _serve(_SqliBoundParameter) as url:
        res = run_active_probes(url, [*_CONTROLS, SQLI])
    c1, c2, probe = res.sends
    assert c1.control is not None and c1.response is None
    assert probe.control is None and probe.response is not None
    # 正しい修正: 確認の応答は、送った値を置き換えれば対照と同じ
    assert probe.response == c1.control == c2.control


def test_tester_summary_tells_the_200_error_body_apart_from_the_control() -> None:
    with _serve(_sqli_hidden(200, "invalid id")) as url:
        res = run_active_probes(url, [*_CONTROLS, SQLI])
    c1, _c2, probe = res.sends
    assert probe.status == c1.status == 200
    assert probe.response is not None and c1.control is not None
    assert probe.response.body_digest != c1.control.body_digest


@pytest.mark.parametrize(
    "handler",
    [_sqli_hidden(200, "invalid id"), _sqli_hidden(400, "bad id"), _SqliBoundParameter, _Handler],
    ids=["200-invalid-id", "400", "bound-parameter", "vulnerable"],
)
def test_netns_driver_reports_the_same_response_summaries(handler: type) -> None:
    specs = [*_CONTROLS, SQLI, XSS]
    with _serve(handler) as url:
        a = run_active_probes(url, specs)
        b = _parse_result(_run_script(url, specs), _MARKER)
    assert b is not None
    assert [(s.spec, s.reached, s.status, s.control, s.response) for s in a.sends] == [
        (s.spec, s.reached, s.status, s.control, s.response) for s in b.sends
    ]
    assert all(s.response is not None for s in b.sends if s.spec.cls != CONTROL_CLASS)


_SUMMARY = {
    "content_type": "text/html",
    "body_digest": "0" * 32,
    "body_empty": False,
    "body_reflected": False,
    "location_digest": "",
    "location_reflected": False,
}


def _line(**send: object) -> str:
    d = {"path": "/x", "param": "q", "cls": "sql-injection", "method": "GET", **send}
    return f"{_MARKER}{json.dumps({'findings': [], 'sends': [d]})}\n"


@pytest.mark.parametrize(
    "send",
    [
        # 届いた攻撃の送信に、確認の応答の要約が無い
        {"reached": True, "status": 200},
        {"reached": True, "status": 200, "response": None},
        # 要約の形が違う
        *(
            {"reached": True, "status": 200, "response": r}
            for r in (
                {**_SUMMARY, "body_digest": "x" * 32},
                {**_SUMMARY, "body_digest": ""},
                {**_SUMMARY, "location_digest": "zz"},
                {**_SUMMARY, "content_type": "Text/HTML; charset=x"},
                {**_SUMMARY, "body_empty": "no"},
                {**_SUMMARY, "body_reflected": 1},
                {**_SUMMARY, "extra": 1},
                {k: v for k, v in _SUMMARY.items() if k != "body_empty"},
                "summary",
                [],
            )
        ),
        # 攻撃の送信に対照の要約、届かなかった送信に要約
        {"reached": True, "status": 200, "control": _SUMMARY, "response": _SUMMARY},
        {"reached": False, "status": None, "response": _SUMMARY},
        # 対照の送信に確認の要約
        {
            "reached": True,
            "status": 200,
            "cls": CONTROL_CLASS,
            "value": "123456789012",
            "control": _SUMMARY,
            "response": _SUMMARY,
        },
    ],
)
def test_parse_result_rejects_missing_or_malformed_response_summary(
    send: dict[str, object],
) -> None:
    with pytest.raises(NetnsTesterError):
        _parse_result(_line(**send), _MARKER)


def test_parse_result_keeps_the_response_summary() -> None:
    res = _parse_result(_line(reached=True, status=200, response=_SUMMARY), _MARKER)
    assert res is not None
    (s,) = res.sends
    assert s.control is None and s.response is not None
    assert s.response.body_digest == "0" * 32 and not s.response.body_empty
