"""固定の能動検査器（DAST-lite、AL-034/AL-035 / ADR-012 §FR19, ADR-024）。

登録済みの対象アプリ（能動検査ラボ内ではループバックの固定アドレス）に対して、
クラスごとに**固定のペイロード**を送り、**固定の判定（オラクル）**で脆弱性の有無を決める。
AI の出力や任意 URL は使わない。宛先は base_url に固定し、リダイレクトは自動追跡しない。

黒箱で確度高く判定できるクラスのみ扱う: reflected-xss, sql-injection（エラーベース）,
open-redirect, path-traversal, command-injection（反射）。確認できたものだけを高確度で返す。
"""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Sequence
from dataclasses import dataclass

ACTIVE_CLASSES = (
    "reflected-xss",
    "sql-injection",
    "open-redirect",
    "path-traversal",
    "command-injection",
    "ssti",
    "xxe",
)

# SSTI の判定に使う、偶然一致しにくい算術（評価されれば積が本文に出る）。
_SSTI_A = 191
_SSTI_B = 193
_SSTI_PRODUCT = str(_SSTI_A * _SSTI_B)  # "36863"

# SQL エラーの指紋（エラーベース SQLi の判定）。
_SQL_ERRORS = (
    "sql syntax",
    "sqlite",
    "operationalerror",
    "unrecognized token",
    'near "',
    "incomplete input",
    "syntax error",
)
_REDIRECT_EVIL = "aegis.invalid"
_PASSWD_SIG = "root:x:0:0:"  # noqa: S105 - /etc/passwd signature, not a secret
_TIMEOUT = 5


@dataclass(frozen=True)
class ProbeSpec:
    """検査する箇所。path とパラメータ、狙うクラス。固定ツール側が組み立てる。"""

    path: str
    param: str
    cls: str
    method: str = "GET"


@dataclass(frozen=True)
class ActiveFinding:
    """黒箱で確認できた脆弱性。確認済みなので確度は high。evidence は短い固定文。"""

    path: str
    param: str
    cls: str
    evidence: str


@dataclass(frozen=True)
class _Resp:
    status: int
    headers: dict[str, str]
    body: str


def _fetch(base_url: str, path: str, param: str, value: str) -> _Resp:
    qs = urllib.parse.urlencode({param: value})
    url = f"{base_url}{path}?{qs}"
    req = urllib.request.Request(url, method="GET")  # noqa: S310 - base_url は固定の対象のみ
    try:
        # リダイレクトは追跡しない（open-redirect は Location を見る）
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(req, timeout=_TIMEOUT) as r:
            body = r.read(1_000_000).decode("utf-8", "replace")
            return _Resp(r.status, {k.lower(): v for k, v in r.headers.items()}, body)
    except urllib.error.HTTPError as e:
        body = e.read(1_000_000).decode("utf-8", "replace")
        return _Resp(e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, body)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: object, **k: object) -> None:
        return None


def _payload(cls: str, marker: str) -> str:
    if cls == "reflected-xss":
        return f'"><svg/onload=alert({marker})>'
    if cls == "sql-injection":
        return "1'"
    if cls == "open-redirect":
        return f"//{_REDIRECT_EVIL}/{marker}"
    if cls == "path-traversal":
        # 余分な ../ はルートで頭打ちになるため、対象の深さに依らず /etc/passwd に届く。
        return "../" * 16 + "etc/passwd"
    if cls == "command-injection":
        return f"x; echo {marker}"
    if cls == "ssti":
        # テンプレートとして評価されれば積（36863）が出る。素の文字列なら式のまま残る。
        return f"{{{{{_SSTI_A}*{_SSTI_B}}}}}"  # "{{191*193}}"
    if cls == "xxe":
        # 外部実体が解決されればローカルファイルの中身が本文に出る（隔離網なので file: のみ）。
        return (
            '<?xml version="1.0"?>'
            '<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            "<r>&xxe;</r>"
        )
    raise ValueError(f"unsupported class: {cls}")


def _hit(cls: str, marker: str, resp: _Resp) -> str | None:
    """判定（オラクル）。脆弱なら短い evidence 文、そうでなければ None。"""

    body = resp.body
    if cls == "reflected-xss":
        # 生の山括弧が残って初めて XSS。エスケープ版（&lt;svg…）は一致しない。
        raw = f"<svg/onload=alert({marker})>"
        if raw in body and "text/html" in resp.headers.get("content-type", ""):
            return "payload reflected unescaped in HTML body"
        return None
    if cls == "sql-injection":
        low = body.lower()
        if resp.status >= 500 and any(sig in low for sig in _SQL_ERRORS):
            return "single-quote caused a SQL error in the response"
        return None
    if cls == "open-redirect":
        loc = resp.headers.get("location", "")
        if _REDIRECT_EVIL in loc and (loc.startswith("//") or "://" in loc):
            return "Location header points to an attacker-controlled host"
        return None
    if cls == "path-traversal":
        if _PASSWD_SIG in body:
            return "traversal payload returned /etc/passwd contents"
        return None
    if cls == "command-injection":
        if marker in body and "echo" not in body:
            return "injected shell command output reflected in response"
        return None
    if cls == "ssti":
        # 評価された積が出て、かつ式がそのまま残っていなければテンプレート注入。
        if _SSTI_PRODUCT in body and f"{_SSTI_A}*{_SSTI_B}" not in body:
            return "template expression was evaluated server-side"
        return None
    if cls == "xxe":
        if _PASSWD_SIG in body:
            return "external XML entity resolved to local file contents"
        return None
    return None


def run_active_tester(base_url: str, specs: Sequence[ProbeSpec]) -> list[ActiveFinding]:
    """各 spec に固定ペイロードを送り、オラクルで確認できたものだけを返す。"""

    out: list[ActiveFinding] = []
    for spec in specs:
        if spec.cls not in ACTIVE_CLASSES:
            continue
        marker = "AEGIS" + uuid.uuid4().hex[:12]
        try:
            resp = _fetch(base_url, spec.path, spec.param, _payload(spec.cls, marker))
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
        ev = _hit(spec.cls, marker, resp)
        if ev is not None:
            out.append(ActiveFinding(spec.path, spec.param, spec.cls, ev))
    return out
