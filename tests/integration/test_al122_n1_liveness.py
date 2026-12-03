"""AL-122 再レビュー（2026-12-03、R5 の N1・N2）: 状態コードの種類だけでは入口の生存を示せない。

修正前の判定（8bf62f8）は、無害な対照の要求（固定の値 `1`）の状態コードの百の位だけを比べて
いた。そのため、全要求に空の 200・204 を返す修正後、対象の入口を消して受け皿（catch-all）が 200 を
返す修正後、対照の `1` にだけ正常に答え他は 200 のエラー本文・302 /error・410・400 を返す修正後、
404 のページに反射する XSS で入口を消して全要求 404 にした修正後が PASS になった。どれも unknown で
なければならない。
一方、合成アプリ（VulnLab）の修正後の双子（クラスごと）は PASS のまま。
（再々レビュー（M1）の後: sql-injection の双子だけは、エラーを隠しただけの修正後と区別
できないため unknown。）

この試験は `reverify_active_fix` と試験の壁（GATE）だけを使うので、修正前のコードでも動く
（修正前は unknown であるべき場面で pass になり、落ちる）。修正後の代役は試験の中で起動する
ループバック（127.0.0.1）の合成スタブだけ。外部には送らない。
"""

from __future__ import annotations

import http.server
import json
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from vulnlab.app import VulnLab, _Handler  # noqa: E402
from vulnlab.inprocess_lab import InProcessTestLab  # noqa: E402

from aegis_adapters.active_reverify import reverify_active_fix  # noqa: E402
from aegis_adapters.active_tester import ProbeSpec  # noqa: E402
from aegis_core.safety import (  # noqa: E402
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    SafetyContext,
)
from aegis_core.states import VerificationResult  # noqa: E402

pytestmark = pytest.mark.safety

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)


def _ctx(boundary: BoundaryStatus, now: datetime) -> SafetyContext:
    """登録・所有確認済み、能動検査を許すポリシーが有効な文脈（再検証の壁を通す）。"""

    return SafetyContext(
        target_registered=True,
        owner_attested=True,
        policy=PolicySnapshot(
            state=PolicyState.VALID,
            allowed_profile="dyn",
            allowed_operations=frozenset({Operation.START_DYNAMIC_SCAN}),
            expires_at=NOW + timedelta(hours=1),
        ),
        requested_profile="dyn",
        boundaries={BoundaryKind.DYNAMIC_CONTAINER: boundary},
        human_approved=False,
        now=now,
    )


GATE: dict[str, Any] = {
    "make_ctx": _ctx,
    "clock": lambda: NOW,
    "unattended_enabled": True,
    "lease_held": lambda: True,
}

KEY = ("/xss_vuln", "q", "reflected-xss")
XSS = ProbeSpec(*KEY)
SQLI = ProbeSpec("/sqli_vuln", "id", "sql-injection")
GT = json.loads((ROOT / "tests/fixtures/vulnlab/ground_truth.json").read_text(encoding="utf-8"))

# 判断不能（unknown）の理由の値（文字列で比べる。修正前のコードには無い理由もあるため）
_LIVENESS = {
    "control_not_comparable",
    "candidate_control_mismatch",
    "candidate_target_error",
    "control_not_informative",
}


def _values(path: str) -> list[str]:
    return [v for vs in parse_qs(urlparse(path).query).values() for v in vs]


def _plain(fn: Callable[[str, list[str]], tuple[int, str, dict[str, str]]]) -> type:
    """全入口に同じ規則で答えるスタブ（対象のコードを通らない修正後の代役）。"""

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: object) -> None:
            pass

        def do_GET(self) -> None:
            code, body, headers = fn(urlparse(self.path).path, _values(self.path))
            data = body.encode("utf-8")
            self.send_response(code)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return H


def _twin_unless(
    pred: Callable[[list[str]], bool], code: int, body: str, location: str = ""
) -> type:
    """修正後の双子。pred(入力の値) が真の要求にだけ code・body を返す（他は双子のまま）。"""

    class H(_Handler):
        patched = True

        def _route(self, route: str) -> None:
            if pred(_values(self.path)):
                self._send(code, body, location=location)
                return
            super()._route(route)

    return H


class _RouteRemovedCatchAll200(_Handler):
    """修正後の双子から対象の入口（/xss_vuln）を消し、受け皿が 200 の index を返す。"""

    patched = True

    def _route(self, route: str) -> None:
        if route == "/xss_vuln":
            self._send(200, "<html><body>vulnlab</body></html>")
            return
        super()._route(route)


class _Patched(_Handler):
    """合成アプリの修正後の双子（*_vuln の path で安全版を返す）。"""

    patched = True


class _Xss404Page(_Handler):
    """修正前: /xss_vuln が 404 のページに入力をそのまま反射する（404 のページの XSS）。"""

    def _route(self, route: str) -> None:
        if route == "/xss_vuln":
            q = (parse_qs(urlparse(self.path).query).get("q") or [""])[0]
            self._send(404, f"<html><body>no page for {q}</body></html>")
            return
        super()._route(route)


class _Xss404PageEscaped(_Handler):
    """正しい修正: 同じ 404 のページで、入力をエスケープして反射する。"""

    def _route(self, route: str) -> None:
        if route == "/xss_vuln":
            import html

            q = (parse_qs(urlparse(self.path).query).get("q") or [""])[0]
            self._send(404, f"<html><body>no page for {html.escape(q)}</body></html>")
            return
        super()._route(route)


@contextmanager
def _serve(handler: type) -> Iterator[str]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()


def _reverify(
    candidate: type,
    *,
    baseline: type = _Handler,
    specs: list[ProbeSpec] | None = None,
    key: Any = KEY,
) -> Any:
    with _serve(baseline) as before, _serve(candidate) as after:
        return reverify_active_fix(
            target_key=key,
            specs=specs if specs is not None else [XSS, SQLI],
            baseline_lab=InProcessTestLab(before),
            candidate_lab=InProcessTestLab(after),
            patch_approved=True,
            **GATE,
        )


def _assert_unknown(v: Any) -> None:
    assert v.result is VerificationResult.UNKNOWN, v.reasons
    reasons = {r.value for r in v.reasons}
    assert reasons & _LIVENESS, reasons
    assert reasons <= _LIVENESS | {"repro_does_not_reproduce"}, reasons


_NOT_ONE: Callable[[list[str]], bool] = lambda v: v != ["1"]  # noqa: E731 - 旧来の固定の対照 "1" 以外


# --- N1: 状態コードの種類が同じでも、対象のコードを通っていない修正後 --------------------------


@pytest.mark.parametrize(
    "candidate",
    [
        _plain(lambda p, v: (200, "", {})),
        _plain(lambda p, v: (204, "", {})),
        _RouteRemovedCatchAll200,
        _twin_unless(_NOT_ONE, 200, "Internal error"),
        _twin_unless(_NOT_ONE, 302, "", location="/error"),
        _twin_unless(_NOT_ONE, 410, "gone"),
        # N2: 旧来の公開の固定値 "1" だけ受け付け、他をすべて 4xx で拒む
        _twin_unless(_NOT_ONE, 400, "bad"),
        # 定数の応答: 修正前の「対照 1」への応答をそのまま全要求に返す
        _plain(lambda p, v: (200, "<html><body>results for 1</body></html>", {})),
        _plain(lambda p, v: (200, "user: []", {"Content-Type": "text/html"})),
    ],
    ids=[
        "empty-200-everywhere",
        "204-everywhere",
        "route-removed-catch-all-200",
        "control-1-else-200-error-body",
        "control-1-else-302-error",
        "control-1-else-410",
        "control-1-else-400",
        "constant-only-control-xss",
        "constant-only-control-sqli",
    ],
)
def test_candidate_not_running_the_target_code_is_not_pass(candidate: type) -> None:
    _assert_unknown(_reverify(candidate))


def test_404_page_xss_with_route_gone_is_not_pass() -> None:
    # 修正前の対照・確認の応答は 404（404 のページに反射）。修正後は全要求に素の 404。
    v = _reverify(
        _plain(lambda p, v: (404, "<html>not found</html>", {"Content-Type": "text/html"})),
        baseline=_Xss404Page,
        specs=[XSS],
    )
    _assert_unknown(v)


# --- 正しく直した合成アプリは PASS のまま ------------------------------------------------------


def test_404_page_xss_fixed_by_escaping_still_passes() -> None:
    v = _reverify(_Xss404PageEscaped, baseline=_Xss404Page, specs=[XSS])
    assert v.result is VerificationResult.PASS, v.reasons


@pytest.mark.parametrize(
    "g", [g for g in GT["vulnerable"] if g["class"] != "ssrf"], ids=lambda g: g["class"]
)
def test_patched_twin_of_each_class_still_passes(g: dict[str, str]) -> None:
    # ssrf はおとりの無いラボでは送らない（修正前でも再現しない）ので除く（従来どおり unknown）。
    key = (g["path"], g["param"], g["class"])
    v = _reverify(_Patched, specs=[ProbeSpec(*key)], key=key)
    if g["class"] in {"sql-injection", "xxe"}:
        # AL-122 再々レビュー（M1）で sql-injection を pass から unknown に厳しくした。
        # 双子（`int()` の検査で `400 bad id`）は、SQL のエラーを捕まえて `400 bad id` を返すだけの
        # 直っていない修正後と、対照・確認の応答が完全に同じで区別できない
        # （`test_al122_oracle_gaps.py`）。
        # 3 回目の再レビュー（N-B）で xxe も pass から unknown に厳しくした。双子は外部実体を
        # 解決せずに文書の残り（`<?xml …?><r></r>`）を返し、確認の応答が対照（値をそのまま返す）と
        # 違う。外部実体を解決した後に検査で隠すだけの修正後と、応答だけでは区別できない
        # （`test_al122_target_summary.py`）。
        # 正しい修正でも安全側に unknown。
        assert v.result is VerificationResult.UNKNOWN, v.reasons
        assert {r.value for r in v.reasons} == {"candidate_target_unobservable"}
        return
    assert v.result is VerificationResult.PASS, v.reasons


def test_patched_twin_with_several_entries_still_passes() -> None:
    v = _reverify(_Patched)
    assert v.result is VerificationResult.PASS, v.reasons


def test_patched_twin_in_vulnlab_still_passes() -> None:
    with VulnLab() as before, VulnLab(patched=True) as after:
        v = reverify_active_fix(
            target_key=KEY,
            specs=[XSS, SQLI],
            baseline_lab=InProcessTestLab(before.base_url),
            candidate_lab=InProcessTestLab(after.base_url),
            patch_approved=True,
            **GATE,
        )
    assert v.result is VerificationResult.PASS, v.reasons
