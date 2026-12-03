"""固定の能動検査器（DAST-lite、AL-034/AL-035 / ADR-012 §FR19, ADR-024）。

登録済みの対象アプリ（能動検査ラボ内ではループバックの固定アドレス）に対して、
クラスごとに**固定のペイロード**を送り、**固定の判定（オラクル）**で脆弱性の有無を決める。
AI の出力や任意 URL は使わない。宛先は base_url に固定し、リダイレクトは自動追跡しない。

黒箱で確度高く判定できるクラスのみ扱う: reflected-xss, sql-injection（エラーベース）,
open-redirect, path-traversal, command-injection（反射）, ssti, xxe, ssrf。ssrf だけは応答では
確証できないため、ラボ内ループバックに置いた「おとり（カナリア）」への被弾で判定する。
確認できたものだけを高確度で返す。
"""

from __future__ import annotations

import hashlib
import http.server
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol

ACTIVE_CLASSES = (
    "reflected-xss",
    "sql-injection",
    "open-redirect",
    "path-traversal",
    "command-injection",
    "ssti",
    "xxe",
    "ssrf",
)

# AL-122（AL-054 H-1 の残り）: 無害な対照の要求。攻撃のペイロードではなく無害な値を送り、
# 応答の状態コードと応答の要約（ControlResponse）を記録する（所見は出さない）。修正の再検証で、
# 修正後の入口が修正前と同じ応答を返すこと（入口が消えた・受け皿が答えた・全要求が同じ応答など
# でないこと）を確かめる。攻撃のクラスではないので ACTIVE_CLASSES には含めない（AI の計画・
# カタログからは選べない）。
# AL-122 再レビュー（R5 の N1・N2）: 値は公開の固定値（旧 "1"）ではなく、再検証ごとに `secrets` で
# 作る 12 桁の数字の列（new_control_values）。形だけを固定し、形に合わない値は送らない
# （ProbeSpec.value）。
CONTROL_CLASS = "control"
CONTROL_VALUE_PATTERN = r"[1-9][0-9]{11}"
_CONTROL_VALUE_RE = re.compile(CONTROL_VALUE_PATTERN)
# 応答の要約の形（ホストが netns の検査器の結果を読むときにも使う）
DIGEST_PATTERN = r"[0-9a-f]{32}"
CONTENT_TYPE_PATTERN = r"[a-z0-9!#$&^_.+/-]{0,64}"
_CONTROL_PLACEHOLDER = "\x00AEGIS-CONTROL\x00"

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
_SSRF_EVIDENCE = "server fetched an attacker-controlled URL (SSRF canary was hit)"
# AL-122 4 回目の再レビュー（R4-1）: 応答を返した後に URL を取得する対象（非同期の取得・
# 遅らせるだけの修正後）を見落とさないよう、再生の最後に、まだ被弾していない ssrf の送信を
# この秒数まで見直す。被弾しない（正しく直した）側は 1 回の再生でこの時間だけ長くなる。
# 猶予より後の取得は検知しない（既知の制限）
SSRF_GRACE_SECONDS = 2.0
_SSRF_POLL_SECONDS = 0.05


@dataclass(frozen=True)
class ProbeSpec:
    """検査する箇所。path とパラメータ、狙うクラス。固定ツール側が組み立てる。

    value は無害な対照の要求（CONTROL_CLASS）の値だけに使う（AL-122 再レビュー）。形は
    CONTROL_VALUE_PATTERN（数字の列）に限り、攻撃のクラスでは空でなければならない（spec_ok）。
    """

    path: str
    param: str
    cls: str
    method: str = "GET"
    value: str = ""


def is_control_value(value: object) -> bool:
    """対照の値の形（12 桁の数字の列、先頭は 0 でない）か。"""

    return isinstance(value, str) and _CONTROL_VALUE_RE.fullmatch(value) is not None


def spec_ok(spec: ProbeSpec) -> bool:
    """value の使い方が正しいか: 対照の要求は対照の値の形、それ以外は空。"""

    if spec.cls == CONTROL_CLASS:
        return is_control_value(spec.value)
    return spec.value == ""


def new_control_values(n: int = 2) -> tuple[str, ...]:
    """再検証ごとの対照の値（互いに異なる n 個）を `secrets` で作る（AL-122 再レビュー N1・N2）。"""

    if n < 1:
        raise ValueError("at least one control value is required")
    out: dict[str, None] = {}
    while len(out) < n:
        out[str(10**11 + secrets.randbelow(9 * 10**11))] = None
    return tuple(out)


@dataclass(frozen=True)
class ControlResponse:
    """応答の要約（AL-122 再レビュー N1）。本文・Location そのものは持たない。

    無害な対照の要求への応答（ProbeSend.control）と、攻撃のクラスの確認の応答
    （ProbeSend.response。AL-122 3 回目の再レビュー N-A）の両方に使う。「値」は送った値
    （対照の値、または固定のペイロード）。

    - content_type: Content-Type の主の型（小文字、引数なし、決まった文字だけ、64 文字まで）
    - body_digest: 本文の送った値を固定の印に置き換えたものの sha256（先頭 32 桁）
    - body_empty: 本文が空（空白だけを含む）
    - body_reflected: 本文に送った値が現れた
    - location_digest: Location の送った値を置き換えたものの sha256（32 桁）。Location が無ければ空
    - location_reflected: Location に対照の値が現れた
    """

    content_type: str
    body_digest: str
    body_empty: bool
    body_reflected: bool
    location_digest: str
    location_reflected: bool


def _digest(text: str, value: str) -> str:
    norm = text.replace(value, _CONTROL_PLACEHOLDER)
    return hashlib.sha256(norm.encode("utf-8", "replace")).hexdigest()[:32]


def summarize_control(headers: dict[str, str], body: str, value: str) -> ControlResponse:
    """応答を要約する（再検証で修正前・修正後、確認と対照を比べる材料）。状態コードは別に記録する。

    value は送った値（対照の値、または固定のペイロード）。本文・Location の value を固定の印に
    置き換えてからダイジェストにするので、値をそのまま返すだけのページは値に依らず同じ要約になる。
    """

    ctype = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    ctype = re.sub(r"[^a-z0-9!#$&^_.+/-]", "", ctype)[:64]
    location = headers.get("location", "")
    return ControlResponse(
        content_type=ctype,
        body_digest=_digest(body, value),
        body_empty=body.strip() == "",
        body_reflected=value in body,
        location_digest=_digest(location, value) if location else "",
        location_reflected=value in location,
    )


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


def _is_html(headers: dict[str, str]) -> bool:
    """Content-Type が HTML か。メディア型は大文字・小文字を区別しない（RFC 9110 §8.3.1）。

    AL-122 再々レビュー（L3）: 以前は大文字・小文字を区別して比べ、`Text/HTML` と綴るだけで反射を
    見逃した（ブラウザは HTML として描画する）。小文字にしてから比べる。引数（`; charset=…`）や
    前後の空白があっても、従来どおりヘッダーの中に `text/html` があれば HTML とみなす（安全側）。
    """

    return "text/html" in headers.get("content-type", "").lower()


def _hit(cls: str, marker: str, resp: _Resp) -> str | None:
    """判定（オラクル）。脆弱なら短い evidence 文、そうでなければ None。"""

    body = resp.body
    if cls == "reflected-xss":
        # 生の山括弧が残って初めて XSS。エスケープ版（&lt;svg…）は一致しない。
        raw = f"<svg/onload=alert({marker})>"
        if raw in body and _is_html(resp.headers):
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


class Canary(Protocol):
    """SSRF 判定用のおとり。ラボ内ループバックに置き、被弾を nonce で確認する。"""

    def url_for(self, nonce: str) -> str:
        """対象に踏ませる URL（この URL が取得されたら SSRF 成立）。"""
        ...

    def saw(self, nonce: str) -> bool:
        """nonce 付きのリクエストを受けたか。"""
        ...


class _CanaryHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a: object) -> None:
        pass

    def do_GET(self) -> None:
        server = self.server
        if isinstance(server, LocalCanary):
            server.record(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


class LocalCanary(http.server.ThreadingHTTPServer):
    """ループバックで待ち受け、受けたパスを記録するおとり（SSRF 検知用）。"""

    def __init__(self, host: str = "127.0.0.1") -> None:
        super().__init__((host, 0), _CanaryHandler)
        self._host = host
        self._port = int(self.server_address[1])
        self._hits: set[str] = set()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)

    @property
    def base(self) -> str:
        return f"http://{self._host}:{self._port}"

    def record(self, path: str) -> None:
        with self._lock:
            self._hits.add(path)

    def url_for(self, nonce: str) -> str:
        return f"{self.base}/ssrf/{nonce}"

    def saw(self, nonce: str) -> bool:
        with self._lock:
            return any(nonce in h for h in self._hits)

    def __enter__(self) -> LocalCanary:
        self._thread.start()
        return self

    def __exit__(self, *a: object) -> None:
        self.shutdown()
        self.server_close()


@dataclass(frozen=True)
class ProbeSend:
    """1 回の送信の記録（AL-056）。reached は対象から HTTP 応答を受け取れたか。

    reached は応答の状態コードを問わない（404・500 でも対象には届いている）。接続拒否・
    タイムアウト・接続の切断など、応答を受け取れなかった送信は reached=False。「所見なし」と
    区別するために使う。
    AL-122: status は受け取った応答の状態コード（届かなければ None）。修正の再検証で、修正後の
    応答の種類が修正前と比べられるか（全要求が 5xx・入口が 404 になった等でないか）に使う。
    control は対照の要求（CONTROL_CLASS）が届いたときの応答の要約（それ以外は None）。
    AL-122 3 回目の再レビュー（N-A）: response は攻撃のクラスの送信が届いたときの応答の要約
    （送った固定のペイロードを固定の印に置き換えたもの。対照・届かなかった送信は None）。
    判定がエラーの表示に頼るクラスで、確認の応答が対照と同じかを比べるのに使う。本文そのものは
    検査器の外に出さない。
    """

    spec: ProbeSpec
    reached: bool
    status: int | None = None
    control: ControlResponse | None = None
    response: ControlResponse | None = None


@dataclass(frozen=True)
class ActiveRunResult:
    """固定検査器の 1 回の実行結果。確認済み所見と、実際に送ったプローブごとの到達の有無。

    sends に無い spec は送っていない（未対応クラス、おとりの無い ssrf）。到達できなかった送信が
    あれば、その側の「所見なし」は検査できなかったことを意味する（検査不能を合格にしない）。
    """

    findings: tuple[ActiveFinding, ...]
    sends: tuple[ProbeSend, ...]

    @property
    def replayed(self) -> tuple[ProbeSpec, ...]:
        """実際に送った（再生した）プローブ。到達できたかは問わない。"""

        return tuple(s.spec for s in self.sends)

    @property
    def reached_count(self) -> int:
        return sum(1 for s in self.sends if s.reached)


def run_active_probes(
    base_url: str,
    specs: Sequence[ProbeSpec],
    *,
    canary: Canary | None = None,
    may_send: Callable[[ProbeSpec], bool] | None = None,
) -> ActiveRunResult:
    """各 spec に固定ペイロードを送り、確認済み所見と送信ごとの到達の有無を返す（AL-056）。

    ssrf の spec は canary が与えられたときだけ送る（おとりへの被弾で判定）。canary が無ければ
    ssrf は確証できないため送らない（sends にも載せない。確認できないものを指摘にしない）。
    接続できない・応答が無い送信は reached=False として記録し、所見なしとは区別する。

    AL-122: cls が CONTROL_CLASS の spec は、spec.value（対照の値の形に限る）を送り、状態コードと
    応答の要約（ControlResponse）を記録する（所見は出さない）。value の使い方が正しくない spec が
    1 つでもあれば、何も送らずに ValueError。
    AL-122 3 回目の再レビュー（N-A）: 攻撃のクラス（ssrf を含む）の送信が届いたら、応答の要約を
    同じ形で `response` に記録する（送った固定のペイロード・おとりの URL を印に置き換える）。

    AL-069: may_send があれば、各送信の直前（送る spec が決まった後、要求を出す前）に呼ぶ。
    偽なら、その spec も残りも送らずに、それまでの結果を返す（送っていない spec は sends にも
    所見にも載せない）。
    """

    if not all(spec_ok(s) for s in specs):
        raise ValueError("invalid probe value: only control specs carry a benign control value")
    out: list[ActiveFinding] = []
    sends: list[ProbeSend] = []
    # 応答の直後には被弾していない ssrf の送信（spec, 印）。再生の最後に猶予の間だけ見直す（R4-1）
    pending_ssrf: list[tuple[ProbeSpec, str]] = []
    for spec in specs:
        if spec.cls not in ACTIVE_CLASSES and spec.cls != CONTROL_CLASS:
            continue
        if spec.cls == "ssrf" and canary is None:
            continue
        if may_send is not None and not may_send(spec):
            break
        marker = "AEGIS" + uuid.uuid4().hex[:12]
        if spec.cls == CONTROL_CLASS:
            value = spec.value
        elif spec.cls == "ssrf" and canary is not None:
            # おとりの URL を踏ませる（被弾で判定する）。到達できなければ被弾も判定材料にしない
            value = canary.url_for(marker)
        else:
            value = _payload(spec.cls, marker)
        try:
            resp = _fetch(base_url, spec.path, spec.param, value)
        except (urllib.error.URLError, TimeoutError, OSError):
            sends.append(ProbeSend(spec, reached=False))
            continue
        summary = summarize_control(resp.headers, resp.body, value)
        if spec.cls == CONTROL_CLASS:
            # 対照の要求は所見を出さない（応答の要約だけを記録する）
            sends.append(ProbeSend(spec, reached=True, status=resp.status, control=summary))
            continue
        if spec.cls == "ssrf" and canary is not None:
            ev = _SSRF_EVIDENCE if canary.saw(marker) else None
            if ev is None:
                pending_ssrf.append((spec, marker))
        else:
            ev = _hit(spec.cls, marker, resp)
        # 確認の応答も同じ形で要約する（AL-122 3 回目の再レビュー N-A）
        sends.append(ProbeSend(spec, reached=True, status=resp.status, response=summary))
        if ev is not None:
            out.append(ActiveFinding(spec.path, spec.param, spec.cls, ev))
    if pending_ssrf and canary is not None:
        out.extend(_late_ssrf_findings(canary, pending_ssrf))
    return ActiveRunResult(findings=tuple(out), sends=tuple(sends))


def _late_ssrf_findings(
    canary: Canary, pending: list[tuple[ProbeSpec, str]]
) -> list[ActiveFinding]:
    """猶予（SSRF_GRACE_SECONDS）の間、まだ被弾していない ssrf の送信の印を見直す（R4-1）。"""

    deadline = time.monotonic() + SSRF_GRACE_SECONDS
    remaining = list(pending)
    found: list[ActiveFinding] = []
    while remaining:
        still: list[tuple[ProbeSpec, str]] = []
        for spec, marker in remaining:
            if canary.saw(marker):
                found.append(ActiveFinding(spec.path, spec.param, spec.cls, _SSRF_EVIDENCE))
            else:
                still.append((spec, marker))
        remaining = still
        if not remaining or time.monotonic() >= deadline:
            break
        time.sleep(_SSRF_POLL_SECONDS)
    return found


def run_active_tester(
    base_url: str, specs: Sequence[ProbeSpec], *, canary: Canary | None = None
) -> list[ActiveFinding]:
    """各 spec に固定ペイロードを送り、オラクルで確認できたものだけを返す。

    ssrf の spec は canary が与えられたときだけ検査する（おとりへの被弾で判定）。canary が無ければ
    ssrf は確証できないため飛ばす（確認できないものを指摘にしない）。

    到達の有無は返さない（連続検査の所見集め用）。「直ったか」の判定には到達の有無が要るため、
    修正の再検証は run_active_probes を使う（AL-056）。
    """

    return list(run_active_probes(base_url, specs, canary=canary).findings)
