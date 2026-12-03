"""秘密情報マスク共通処理（AL-010 / FR06, NFR06, T06）。

ログ・検査結果・AI 送信・監査 metadata すべてに同じマスクを適用する。方針:
- 既知の秘密パターン（トークン・鍵・接続文字列・Authorization ヘッダー・PEM・高エントロピー塊）を
  プレースホルダ [REDACTED:<種別>] に置換する。
- 構造（dict/list）は再帰的に走査し、鍵名が機微（password, secret, token, authorization 等）なら
  値ごと置換する。
- 文字列としての秘密値が通り抜けないことを最優先し、誤マスク（過剰）は許容する。
- マスク後の文字列に元の秘密値が部分一致で残らないことをテストで保証する（T06）。

AL-118 の再レビュー（R3-N2）: どの規則も入力の長さに対して線形の時間で終わるようにする。
正規表現は「同じ文字の連なりの途中からは照合を始めない」（否定の後読み）・所有的な量指定子・
上限つきの量指定子だけで書き、照合を何度もやり直す処理（PEM・JWT・URL）は
1 回の走査で済む手続きにする。長い入力でも規則は省かない（切り詰めるのは redact_text の
従来の上限だけで、contains_secret は全体を調べる）。

このモジュールは「表示・保存してよい安全な要約」を作るためのもので、秘密の復元には使えない。
"""

from __future__ import annotations

import base64
import binascii
import functools
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence

PLACEHOLDER = "[REDACTED:{}]"
_ASSIGN_PH = PLACEHOLDER.format("secret_assignment")
_PH_PREFIX = "[REDACTED:"

# 鍵名が機微なら値ごと伏せる
_SENSITIVE_KEYS = re.compile(
    r"(?i)(pass(word|phrase)?|secret|token|api[_-]?key|private[_-]?key|credential|"
    r"authorization|auth|session|cookie|bearer|access[_-]?key|client[_-]?secret|"
    r"connection[_-]?string|dsn|signature|otp|pin)"
)

# 値のパターン（種別名つき）。順序は「具体的なものから」。PEM・JWT・URL の資格情報は
# 照合のやり直しで 2 乗の時間にならないよう、下の手続き（_mask_pem・_mask_jwt・_mask_url）で扱う
# （AL-118 R3-N2。伏せる範囲は従来の正規表現が伏せた範囲を含む）。
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("private_key_hex", re.compile(r"\b0x[0-9a-fA-F]{40,}\b")),
    ("authorization_header", re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9+/._=~-]{8,}")),
)
# AL-118（R3-N1）: 8 文字未満の Bearer の値も伏せる（従来の規則は 8 文字以上だけ）
_BEARER_SHORT = re.compile(r"(?i)(?<![\w-])bearer[ \t]++(?!\[REDACTED:)[A-Za-z0-9+/._=~-]++")
# 従来の connection_string 規則。AL-118 の再レビューで、名前に付いた値の規則（_mask_assignments）の
# 後に当てる順に変えた（規則そのものは同じ。`password => '…'` で名前だけが伏せられ、
# 値が残っていた）。
_CONNECTION_STRING = re.compile(r"(?i)\b(?:password|pwd)\s*=\s*[^;\s]+")

# --- PEM（AL-010。R3-N2: 終わりの印の探索を使い回して線形にする） ---------------------------
_PEM_BEGIN = re.compile(r"-----BEGIN [^-]+-----")
_PEM_END = re.compile(r"-----END [^-]+-----")


def _mask_pem(text: str) -> str:
    """``-----BEGIN …----- … -----END …-----`` を伏せる（従来の正規表現と同じ範囲）。"""

    if "-----BEGIN " not in text:
        return text
    out: list[str] = []
    done = pos = 0
    end: re.Match[str] | None = None
    while (begin := _PEM_BEGIN.search(text, pos)) is not None:
        if end is None or end.start() < begin.end():
            end = _PEM_END.search(text, begin.end())
            if end is None:
                break  # これより後の BEGIN にも終わりの印は無い
        out.append(text[done : begin.start()])
        out.append(PLACEHOLDER.format("pem"))
        done = pos = end.end()
    out.append(text[done:])
    return "".join(out)


# --- JWT（R3-N2・R3-N1: 区切りの連なりごとに 1 回だけ調べる。短い部分も伏せる） --------------
_JWT_RUN = re.compile(r"(?<![A-Za-z0-9_.\-])[A-Za-z0-9_.\-]*?eyJ[A-Za-z0-9_.\-]*+")


def _mask_jwt_run(m: re.Match[str]) -> str:
    run = m.group(0)
    segs = run.split(".")
    offs: list[int] = []
    o = 0
    for seg in segs:
        offs.append(o)
        o += len(seg) + 1
    out: list[str] = []
    done = 0
    k = 0
    while k + 2 < len(segs):
        i = segs[k].find("eyJ")
        if i >= 0 and len(segs[k]) - i > 3 and len(segs[k + 1]) >= 2 and len(segs[k + 2]) >= 2:
            start = offs[k] + i
            out.append(run[done:start])
            out.append(PLACEHOLDER.format("jwt"))
            done = offs[k + 2] + len(segs[k + 2])
            k += 3
        else:
            k += 1
    if not out:
        return run
    out.append(run[done:])
    return "".join(out)


def _mask_jwt(text: str) -> str:
    return _JWT_RUN.sub(_mask_jwt_run, text) if "eyJ" in text else text


# --- URL の資格情報（R3-N1・R3-N2） ----------------------------------------------------------
# 空白で区切った塊ごとに 1 回だけ調べる。`scheme://` から塊の中の最後の `@` までを userinfo とみなす
# （ユーザー名が空 `redis://:pw@h`、パスワードに `@`・`/` を含むもの、ユーザー名だけのトークン
# `https://TOKEN@h` も伏せる）。`https://h/x@y` のようにパスの中にしか `@` が無いものは伏せない。
_URL_TOKEN = re.compile(r"(?<!\S)\S*?://\S*+")


def _mask_url_token(m: re.Match[str]) -> str:
    tok = m.group(0)
    at = tok.rfind("@")
    if at < 0:
        return tok
    k = tok.find("://")
    while k >= 0 and k + 3 < at:
        cand = tok[k + 3 : at]
        if ":" in cand or not any(c in cand for c in "/?#"):
            return tok[: k + 3] + PLACEHOLDER.format("credentials") + tok[at:]
        k = tok.find("://", k + 3)
    return tok


def _mask_url(text: str) -> str:
    return _URL_TOKEN.sub(_mask_url_token, text) if "://" in text else text


# AL-118（G4-F1）: 文字列を分けて書いたトークン（"ghp_" + "…"、暗黙の連結も）。
# 前半が既知の接頭辞だけの文字列リテラルに、別の文字列リテラルが続くものを伏せる。
_SPLIT_TOKEN = re.compile(
    r"""(?P<q>["'])(?:gh[pousr]_|github_pat_|glpat-|xox[baprs]-|sk-|AKIA|ASIA|AIza)(?P=q)"""
    r"""[ \t]*\+?[ \t]*(?P<q2>["'])[^"'\n]*(?P=q2)"""
)

# AL-118（G4-F1）: 短い base64（= で埋めたもの）。復号すると印字可能な ASCII になるものだけ伏せる
# （"hunter2!" を base64 にしたような値）。長いものは高エントロピーの規則が伏せる。
_SHORT_B64 = re.compile(r"(?<![A-Za-z0-9+/=_.-])[A-Za-z0-9+/]{6,22}={1,2}(?![A-Za-z0-9+/=_-])")

# --- 秘密らしい名前の判定 ------------------------------------------------------------------
_SECRET_WORDS = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pass",
        "pwd",
        "pw",
        "secret",
        "secrets",
        "token",
        "apikey",
        "credential",
        "credentials",
        "creds",
        "auth",
        "authorization",
        "bearer",
        "cookie",
        "privkey",
        "hmac",
        "sessionid",
        "dsn",
        "otp",
    }
)
# 「<修飾語>_key」「session_id」の形で秘密を表す名前
_KEY_QUALIFIERS = frozenset(
    {
        "api",
        "private",
        "access",
        "secret",
        "signing",
        "encryption",
        "master",
        "hmac",
        "client",
        "session",
        "auth",
        "license",
        "app",
        "crypto",
    }
)
_SECRET_SUBSTRINGS = ("password", "passwd", "passphrase", "secret", "apikey", "privatekey")
_PASS_SUBSTRINGS = ("password", "passwd", "passphrase")
_NAME_PART = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# AL-118（R3-N1）: 名前に混ぜた見分けにくい文字。NFKC（全角など）と書式文字
# （ゼロ幅文字・ソフトハイフン）の除去のあと、ラテン文字と同じ形のキリル文字・ギリシャ文字を
# 置き換えてから判定する。
_CONFUSABLES = str.maketrans(
    "асеорхуікјѕԁԛԝмнтвАСЕОРХУІКЈЅМНТВαορτνκιεΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aceopxyikjsdqwmhtbACEOPXYIKJSMHTBaoptvkieABEZHIKMNOPTYX",
)


def _normalize_name(name: str) -> str:
    if name.isascii():
        return name
    name = unicodedata.normalize("NFKC", name)
    name = "".join(ch for ch in name if unicodedata.category(ch) != "Cf")
    return name.translate(_CONFUSABLES)


@functools.lru_cache(maxsize=8192)
def _is_secret_name(name: str) -> bool:
    """名前（変数名・設定キー・ヘッダー名）が秘密の値を持つものか。"""

    name = _normalize_name(name)
    compact = re.sub(r"[^a-z0-9]", "", name.lower())
    if any(w in compact for w in _SECRET_SUBSTRINGS):
        return True
    parts = [p.lower() for p in _NAME_PART.findall(name)]
    for i, part in enumerate(parts):
        if part in _SECRET_WORDS:
            return True
        prev = parts[i - 1] if i else ""
        if prev in _KEY_QUALIFIERS and (part == "key" or (part == "id" and prev == "session")):
            return True
    return False


@functools.lru_cache(maxsize=1024)
def _is_pass_name(name: str) -> bool:
    """「password is …」の形を扱う名前（password・passwd・passphrase を含む）か。"""

    compact = re.sub(r"[^a-z0-9]", "", _normalize_name(name).lower())
    return any(w in compact for w in _PASS_SUBSTRINGS)


# 引用符なしの値のうち、秘密の値そのものではなくコードの参照・型・空の値・書式の穴であるもの
_UNQUOTED_EXEMPT = re.compile(
    r"(?i:none|null|nil|true|false|undefined|str|bytes|int|bool|float|object|any|"
    r"secretstr|secretbytes|optional\[[\w.]+\])[,;)\]}]*"
    r"|[A-Za-z_][\w.]*(?:\(.*\)|\[.*\]|[(\[])[,;)\]}]*"  # 呼び出し・添字（os.environ[, f(x)）
    r"|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+[,;)\]}]*"  # 属性の参照（settings.API_KEY）
    r"|\$(?:\{\{?)?(?:[A-Za-z_]\w*\}?\}?)?[,;)\]}]*"  # 環境変数・CI の参照（$X, ${X}, ${{）
    r"|%[(\w)]*[sdrf][,;)\]}]*|\{[\w.!:]*\}[,;)\]}]*"  # 書式の穴（%s, {token}）
    r"|[^A-Za-z0-9]*",  # 記号だけ（{ や [ の開始など）
    re.DOTALL,
)
_MAX_EXEMPT_TOKEN = 256  # これより長い引用符なしの値は例外の形でも伏せる
# 引用符つきの値のうち伏せないもの: 空・伏せた後の値・書式の穴・環境変数の参照・省略記号
_QUOTED_EXEMPT = re.compile(
    r"|\[REDACTED:[a-z_]+\]|%[(\w)]*[sdr]|\{[\w.!:]*\}|\$\{[\w.]+\}|\.\.\.|…|\*+"
)


def _unquoted_exempt(tok: str) -> bool:
    if tok.startswith(_PH_PREFIX):
        return True  # 既に伏せた値
    return len(tok) <= _MAX_EXEMPT_TOKEN and _UNQUOTED_EXEMPT.fullmatch(tok) is not None


class _Lines:
    """位置を含む行の範囲（行頭・行末）。直前の行を覚えて、同じ行の問い合わせを繰り返し走査しない。"""

    __slots__ = ("_end", "_start", "_text")

    def __init__(self, text: str) -> None:
        self._text = text
        self._start = 0
        self._end = -1

    def _load(self, pos: int) -> None:
        if self._start <= pos <= self._end:
            return
        t = self._text
        self._start = t.rfind("\n", 0, pos) + 1
        e = t.find("\n", pos)
        self._end = len(t) if e < 0 else e

    def bol(self, pos: int) -> int:
        self._load(pos)
        return self._start

    def eol(self, pos: int) -> int:
        self._load(pos)
        return self._end


class _Finder:
    """str.find の結果を覚え、前に進むだけの繰り返しの探索を線形にする。"""

    __slots__ = ("_cache", "_text")

    def __init__(self, text: str) -> None:
        self._text = text
        self._cache: dict[str, tuple[int, int]] = {}

    def find(self, needle: str, pos: int) -> int:
        hit = self._cache.get(needle)
        if hit is not None and hit[0] <= pos and (hit[1] == -1 or hit[1] >= pos):
            return hit[1]
        r = self._text.find(needle, pos)
        self._cache[needle] = (pos, r)
        return r


def _rstrip_end(text: str, start: int, end: int) -> int:
    while end > start and text[end - 1] in " \t\r":
        end -= 1
    return end


# --- 名前が手前にある値（AL-118 G4-F1・R3-N1） ---------------------------------------------
# 自由な文字列の中の「秘密らしい名前 <区切り> 値」。区切り:
# - ``:=`` ``=>`` ``=`` ``:``（YAML・TOML・Python・env・JSON・ログの key=value・HTTP ヘッダー）
# - ``,``（名前が文字列リテラルのとき: ``define('DB_PASSWORD', '…')``・``getenv("API_KEY", "…")``）
# - 空白 + ``is``/``was``（``password is: …``。password・passphrase の名前だけ）
# - 空白 + 引用符（``PASSWORD '…'``・``--token "…"``）
# - ``-`` で始まる名前（コマンドの引数）+ 空白（``--password …``）
# 名前の照合は「同じ文字の連なりの途中からは始めない」（否定の後読み）・所有的な量指定子で
# 線形にする。
_ZW = "\u00ad\u200b-\u200f\u2060\ufeff"
_NAME_CH = rf"[\w.\-{_ZW}]"
_KEY = re.compile(
    rf"(?<!{_NAME_CH})(?P<key>(?P<dash>(?=-))?{_NAME_CH}++)"
    r"(?P<kq>\\{0,8}[\"'`]?\]?)[ \t]*+"
    r"(?:(?P<ann>:[ \t]*+[^\W\d][\w.]*+(?:\[[^\]\n]{0,128}\])?[ \t]*+)(?==(?!=)))?"
    r"(?P<sep>:=|=>|=(?![=~>])|:(?![:=/])"
    r"|,(?=[ \t]*+\\{0,8}[\"'`])"
    r"|(?<=[ \t])(?P<is>is|was)\b[ \t]*+:?"
    r"|(?<=[ \t])(?=\\{0,8}[\"'`])"
    r"|(?(dash)(?<=[ \t])(?=\S)|(?!)))"
)
_EQ, _COLON, _QUOTED, _TOKEN = "eq", "colon", "quoted", "token"

_STR_OPEN = re.compile(r"(?P<pre>[rRbBuUfF]{0,2})(?P<esc>\\{0,8})(?P<q>\"\"\"|'''|[\"'`])")
_QBODY = {q: re.compile(r"(?:\\.|[^\\\n" + q + r"])*+") for q in "\"'`"}
_CONCAT = re.compile(
    r"[ \t]*+(?:\+|\.|\|\||)[ \t]*+(?P<pre>[rRbBuUfF]{0,2})(?P<esc>\\{0,8})(?P<q>[\"'`])"
)
_UNQ_TOKEN = re.compile(r"[^\s\"'`]++")
# 引用符なしの値は 1 語で止めない（`password: correct horse battery staple`）。行末・引用符まで。
# `=` の形では、続く `name=value` の欄（ログの key=value）の手前で止める。
_EXT_COLON = re.compile(r"(?:[ \t]++[^\s\"'`]++)*+")
_EXT_EQ = re.compile(r"(?:[ \t]++(?![\w.\-]++[ \t]*+=(?!=))[^\s\"'`]++)*+")
# 値が空・YAML のブロック（| >）・括弧の開始・行の継続で行が終わる → 次の行からの字下げした塊が値
_BLOCK_REST = re.compile(r"(?P<ind>[|>][+-]?[0-9]?[+-]?|[\[{(]|\\)?[ \t]*+(?=\r?\n|\Z)")
_LEAD = re.compile(r"[ \t+\-]*+\\{0,8}[\"']?")
_INDENT = re.compile(r"[ \t+\-]*+")
_PH_ONLY = re.compile(r"(?:\[REDACTED:[a-z_]+\][\s,;]*+)+")
_MAX_LEAD = 256


def _quoted_spans(
    text: str, v: int, lines: _Lines, finder: _Finder
) -> tuple[list[tuple[int, int]], int] | None:
    """引用符で始まる値（連結 ``"a" + "b"`` も）の伏せる範囲と、その後の位置。

    引用符で始まらなければ None。
    """

    m = _STR_OPEN.match(text, v)
    if m is None:
        return None
    spans: list[tuple[int, int]] = []
    pos = v
    for _ in range(64):
        q, esc, cs = m.group("q"), m.group("esc"), m.end()
        if len(q) == 3:
            close = finder.find(q, cs)
            ce, end = (close, close + 3) if close >= 0 else (len(text), len(text))
        elif esc:
            closer = esc + q
            eol = lines.eol(cs)
            close = text.find(closer, cs, eol)
            if close >= 0:
                ce, end = close, close + len(closer)
            else:
                ce = end = _rstrip_end(text, cs, eol)
        else:
            ce = _QBODY[q].match(text, cs).end()  # type: ignore[union-attr]
            if ce < len(text) and text[ce] == q:
                end = ce + 1
            else:  # 閉じていない引用符: 行末まで値とみなす
                ce = end = _rstrip_end(text, cs, lines.eol(cs))
        if ce > cs and _QUOTED_EXEMPT.fullmatch(text[cs:ce]) is None:
            spans.append((cs, ce))
        pos = end
        nxt = _CONCAT.match(text, pos)
        if nxt is None or nxt.end() == pos:
            break
        m = nxt
    return spans, pos


def _block_spans(
    text: str, key_start: int, after: int, lines: _Lines
) -> tuple[list[tuple[int, int]], int]:
    """名前の行より深く字下げした後続の行（YAML のブロック・リスト・括弧の中身）を伏せる。"""

    ls = lines.bol(key_start)
    base = _INDENT.match(text, ls).end() - ls  # type: ignore[union-attr]
    spans: list[tuple[int, int]] = []
    pos = lines.eol(after) + 1
    resume = after
    n = len(text)
    while pos < n:
        le = lines.eol(pos)
        j = _INDENT.match(text, pos).end()  # type: ignore[union-attr]
        ce = _rstrip_end(text, pos, le)
        if j >= ce:  # 空行は塊の中に含めて続ける
            pos = le + 1
            continue
        if j - pos <= base:
            resume = pos
            break
        if _PH_ONLY.fullmatch(text, j, ce) is None:  # 伏せ済みの行はそのまま（冪等）
            spans.append((j, ce))
        resume = pos = le + 1
    else:
        resume = n
    return spans, resume


def _value_spans(
    text: str, m: re.Match[str], mode: str, lines: _Lines, finder: _Finder
) -> tuple[list[tuple[int, int]], int]:
    v = m.end()
    n = len(text)
    while v < n and text[v] in " \t":
        v += 1
    quoted = _quoted_spans(text, v, lines, finder)
    if quoted is not None:
        return quoted
    if mode == _QUOTED:
        return [], v
    if mode in (_EQ, _COLON):
        b = _BLOCK_REST.match(text, v)
        if b is not None:
            ind = b.group("ind") or ""
            lead = text[lines.bol(m.start("key")) : m.start("key")]
            leading = len(lead) <= _MAX_LEAD and _LEAD.fullmatch(lead) is not None
            if ind in ("(", "[", "{", "\\"):
                ok = mode == _EQ or leading
            elif ind:  # YAML のブロック記号（| >）: 行の途中の名前でも次の行からが値
                # （例外のメッセージ・traceback の最後の行 ``RuntimeError: cfg password: |``）
                ok = mode == _COLON
            else:  # 空の値: 行頭の名前だけ（文の途中の ``…password:`` で次の段落を伏せない）
                ok = leading
            if ok:
                return _block_spans(text, m.start("key"), b.end(), lines)
            return [], max(b.end(), v)
    tm = _UNQ_TOKEN.match(text, v)
    if tm is None:
        return [], v
    if _unquoted_exempt(tm.group(0)):
        return [], tm.end()
    end = tm.end()
    if mode == _COLON:
        end = _EXT_COLON.match(text, end).end()  # type: ignore[union-attr]
    elif mode == _EQ:
        end = _EXT_EQ.match(text, end).end()  # type: ignore[union-attr]
    return [(v, end)], end


def _assignment_mode(text: str, m: re.Match[str]) -> str | None:
    key = m.group("key")
    sep = m.group("sep")
    if m.group("is") is not None:
        return _COLON if _is_pass_name(key) else None
    if not _is_secret_name(key):
        return None
    if sep.startswith(","):
        return _QUOTED if any(c in m.group("kq") for c in "\"'`") else None
    if sep == "":
        nxt = text[m.end() : m.end() + 1]
        if nxt in ("\\", '"', "'", "`"):
            return _QUOTED
        return _TOKEN if m.group("dash") is not None else None
    if sep == ":":
        return _COLON
    if m.group("ann") is not None and sep == "=":
        # `Cookie: a=1; b=2` のようなヘッダー（`=` の前後に空白なし）は、型の注釈ではなく値の一部
        e = m.end()
        if text[e - 2 : e - 1] not in (" ", "\t") and text[e : e + 1] not in (" ", "\t", ""):
            return _COLON
    return _EQ


def _apply_spans(text: str, spans: list[tuple[int, int]], placeholder: str = _ASSIGN_PH) -> str:
    """範囲（重なってよい）を 1 つのプレースホルダーずつに置き換える。"""

    out: list[str] = []
    done = 0
    for s, e in sorted(spans):
        if e <= s or e <= done:
            continue
        if s < done:  # 前の範囲と重なる: 伏せる範囲を延ばす（何も残さない）
            done = e
            continue
        out.append(text[done:s])
        out.append(placeholder)
        done = e
    out.append(text[done:])
    return "".join(out)


def _mask_assignments(text: str) -> str:
    """「秘密らしい名前 <区切り> 値」の値を伏せる。

    伏せないときは名前の直後から調べ直す（``note: token=…`` のように、値や型の注釈に見える部分の
    中に別の「名前=値」があるときに見落とさないため）。伏せた・例外とした値の後ろからは調べ直さない
    （同じ範囲を何度も走査しない）。
    """

    lines = _Lines(text)
    finder = _Finder(text)
    spans: list[tuple[int, int]] = []
    pos = 0
    while (m := _KEY.search(text, pos)) is not None:
        mode = _assignment_mode(text, m)
        if mode is None:
            pos = m.end("key")
            continue
        found, nxt = _value_spans(text, m, mode, lines, finder)
        spans.extend(found)
        pos = max(nxt, m.end("key") + 1)
    return _apply_spans(text, spans) if spans else text


# --- 名前と値の書き方が決まった形（AL-118 R3-N1） ---------------------------------------------
_HEX_CALL = re.compile(
    r"(?i)(?:fromhex|unhexlify|a2b_hex|hex2bin|hextobytes|from_hex|decode_hex|buffer\.from)"
    r"\([ \t]*+[bBrR]?(?P<q>[\"'])(?P<v>[0-9a-fA-F]{16,}+)(?P=q)"
)
_SQL_IDENTIFIED = re.compile(
    r"(?i)(?<![\w])IDENTIFIED(?:[ \t]++WITH[ \t]++[\w-]++)?[ \t]++BY[ \t]++(?:PASSWORD[ \t]++)?"
    r"(?P<q>[\"'])(?P<v>(?:\\.|(?!(?P=q))[^\\\n])*+)"
)
_PW_COMMAND = re.compile(
    r"(?<![\w.])(?<![\w.\-]-)(?P<cmd>mysql\w*+|mariadb[\w-]*+|sshpass)(?![\w-])[^\n]*+"
)
_SHORT_P = re.compile(r"(?<![\w-])-p(?P<v>\"[^\"\n]*+\"?|'[^'\n]*+'?|[^\s\"'`]++)")
_SHORT_P_SPACED = re.compile(r"(?<![\w-])-p[ \t]*+(?P<v>\"[^\"\n]*+\"?|'[^'\n]*+'?|[^\s\"'`]++)")
_USER_FLAG = re.compile(
    r"(?<![\w-])(?:-[uU]|--(?:proxy-)?user)(?:=|[ \t]*+)\\{0,8}[\"']?"
    r"[^\s:\"'`]*+:(?P<v>[^\s\"'`]++)"
)
# .netrc: machine・default・login で始まる行の中の password、
# または「password <値>」だけの行（複数行の書き方）。
# 「password hashed with …」のような文は対象にしない（検査器の要約を変えない）。
_NETRC_LINE = re.compile(
    r"(?im)^[ \t+\-]*+(?:(?:machine|default|login)(?=[ \t])[^\n]*+"
    r"|(?:password|passwd)[ \t]++\S++[ \t\r]*+(?=\n|\Z))"
)
_NETRC_PW = re.compile(
    r"(?i)(?<![^\s+\-])(?:password|passwd)[ \t]++"
    r"(?P<v>(?!\[REDACTED:)(?![=:])(?!(?:is|was)\b)\S++)"
)
_ENV_LINE = re.compile(
    r"(?im)^[ \t+\-]*+(?:ENV|setenv)[ \t]++(?P<name>[^\s=]++)[ \t]++(?P<v>[^\n]*\S)"
)
_TAG = re.compile(r"<(?P<name>[A-Za-z_][\w:.\-]*+)(?P<attrs>[^<>]*+)>")
_TAG_TEXT = re.compile(r"[^<]*+")
_ATTR = re.compile(
    r"(?P<an>[\w:.\-]++)[ \t\r\n]*+=[ \t\r\n]*+"
    r"(?:\"(?P<dv>[^\"]*+)\"|'(?P<sv>[^']*+)'|(?P<uv>[^\s\"'=<>`]++))"
)
_ATTR_NAMES = frozenset({"name", "id", "key", "property", "for", "data-name", "data-key"})
_ATTR_VALUES = frozenset({"value", "content", "data-value", "defaultvalue"})


def _value_group_spans(pattern: re.Pattern[str], text: str) -> list[tuple[int, int]]:
    spans = []
    for m in pattern.finditer(text):
        v = m.group("v")
        if v and not v.startswith(_PH_PREFIX):
            spans.append((m.start("v"), m.end("v")))
    return spans


def _command_spans(text: str) -> list[tuple[int, int]]:
    """``mysql -p<値>``・``sshpass -p <値>``・``curl -u user:<値>``。"""

    spans: list[tuple[int, int]] = []
    if "mysql" in text or "mariadb" in text or "sshpass" in text:
        for cmd in _PW_COMMAND.finditer(text):
            pat = _SHORT_P_SPACED if cmd.group("cmd") == "sshpass" else _SHORT_P
            for p in pat.finditer(text, cmd.end("cmd"), cmd.end()):
                v = p.group("v")
                inner = v.strip("\"'")
                if not inner or inner.startswith(_PH_PREFIX):
                    continue
                if v[:1] not in "\"'" and _unquoted_exempt(v):
                    continue
                spans.append((p.start("v"), p.end("v")))
    for u in _USER_FLAG.finditer(text):
        if not _unquoted_exempt(u.group("v")):
            spans.append((u.start("v"), u.end("v")))
    return spans


def _netrc_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for line in _NETRC_LINE.finditer(text):
        for p in _NETRC_PW.finditer(text, line.start(), line.end()):
            spans.append((p.start("v"), p.end("v")))
    return spans


def _env_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for m in _ENV_LINE.finditer(text):
        v = m.group("v")
        first = v.split(None, 1)[0]
        if _is_secret_name(m.group("name")) and not _unquoted_exempt(first):
            spans.append((m.start("v"), m.end("v")))
    return spans


def _markup_spans(text: str) -> list[tuple[int, int]]:
    """XML・HTML: ``<password>値</password>`` と ``<input name="password" value="値">``。"""

    spans: list[tuple[int, int]] = []
    for tag in _TAG.finditer(text):
        name, attrs = tag.group("name"), tag.group("attrs")
        local = name.rsplit(":", 1)[-1]
        if not attrs.endswith("/") and _is_secret_name(local):
            body = _TAG_TEXT.match(text, tag.end())
            if body is None:  # [^<]*+ は必ず一致する
                continue
            close = body.end()
            if text.startswith("</" + name, close):
                s = tag.end()
                e = _rstrip_end(text, s, close)
                while s < e and text[s] in " \t\r\n":
                    s += 1
                inner = text[s:e]
                if inner and not inner.startswith(_PH_PREFIX) and not _unquoted_exempt(inner):
                    spans.append((s, e))
        if "=" not in attrs:
            continue
        found = list(_ATTR.finditer(attrs))
        named = any(
            a.group("an").lower() in _ATTR_NAMES
            and _is_secret_name(a.group("dv") or a.group("sv") or a.group("uv") or "")
            for a in found
        )
        if not named:
            continue
        base = tag.start("attrs")
        for a in found:
            if a.group("an").lower() not in _ATTR_VALUES:
                continue
            g = "dv" if a.group("dv") is not None else "sv" if a.group("sv") is not None else "uv"
            if a.group(g) and not a.group(g).startswith(_PH_PREFIX):
                spans.append((base + a.start(g), base + a.end(g)))
    return spans


def _mask_structural(text: str) -> str:
    """決まった書き方の秘密。

    16 進の鍵の読み込み・SQL・コマンドの引数・.netrc・Dockerfile・XML。
    """

    spans: list[tuple[int, int]] = []
    spans += _value_group_spans(_HEX_CALL, text)
    if "dentified" in text or "DENTIFIED" in text:
        spans += _value_group_spans(_SQL_IDENTIFIED, text)
    spans += _command_spans(text)
    spans += _netrc_spans(text)
    spans += _env_spans(text)
    if "<" in text:
        spans += _markup_spans(text)
    return _apply_spans(text, spans) if spans else text


def _mask_short_b64(m: re.Match[str]) -> str:
    token = m.group(0)
    if len(token) % 4:
        return token
    try:
        raw = base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError):
        return token
    if len(raw) >= 4 and all(0x20 <= b < 0x7F for b in raw):
        return PLACEHOLDER.format("short_base64")
    return token


_HI_ENTROPY = re.compile(r"\b[A-Za-z0-9+/=_-]{24,}\b")
# fullmatch で照合する（AL-083: `$` は末尾の改行の直前にも一致するため使わない）。
_HEX_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_ENTROPY_THRESHOLD = 3.5
_MAX_STR = 20000
_TRUNCATED = "…[truncated]"
# 切り詰めの切れ目にしてよい文字（空白・引用符・括弧・区切り記号）。
# トークン・URL・base64 の中には現れない
_CUT_SAFE = frozenset(" \t\n\r\f\v\"'`<>()[]{},;|\\")
# contains_secret が調べる上限。これを超える文字列は「秘密を含む」とみなす（調べずに通さない）
_MAX_SCAN = 1_000_000


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_masked_blob(token: str) -> bool:
    """高エントロピーの塊として伏せるか。ただし git SHA / sha256 ダイジェスト等の
    16 進識別子（長さ 40/64）は機能上必要なので残す。"""

    if _HEX_ID.fullmatch(token):
        return False
    return _shannon(token) >= _ENTROPY_THRESHOLD


def _maybe_redact_blob(m: re.Match[str]) -> str:
    token = m.group(0)
    return PLACEHOLDER.format("high_entropy") if _is_masked_blob(token) else token


def _truncate(value: str) -> str:
    """_MAX_STR 文字で切る（R3-N3）。

    切れ目が語（空白・引用符・括弧・区切り記号の間）の途中なら、その語を丸ごと落とす。

    語の途中で切ると、トークンの先頭だけが既知の形式に合わずに残る（``ghp_ahovCJ…``）。
    """

    if len(value) <= _MAX_STR:
        return value
    end = _MAX_STR
    if value[end] not in _CUT_SAFE:
        while end > 0 and value[end - 1] not in _CUT_SAFE:
            end -= 1
    return value[:end] + _TRUNCATED


def _redact_known(value: str, *, truncate: bool = True) -> str:
    if truncate:
        value = _truncate(value)
    value = _mask_pem(value)
    value = _mask_jwt(value)
    for kind, pat in _PATTERNS:
        if kind == "authorization_header":
            value = _mask_url(value)  # 従来の basic_auth_url と同じ位置（Authorization の前）
        value = pat.sub(PLACEHOLDER.format(kind), value)
    value = _BEARER_SHORT.sub(PLACEHOLDER.format("authorization_header"), value)
    # AL-118: 分けて書いたトークン・短い base64・決まった書き方・秘密らしい名前に付いた値
    value = _SPLIT_TOKEN.sub(PLACEHOLDER.format("split_token"), value)
    value = _SHORT_B64.sub(_mask_short_b64, value)
    value = _mask_structural(value)
    value = _mask_assignments(value)
    return _CONNECTION_STRING.sub(PLACEHOLDER.format("connection_string"), value)


def _redact(value: str, *, truncate: bool) -> str:
    value = _redact_known(value, truncate=truncate)
    # 残った高エントロピーの塊（未知のトークン等）を伏せる。
    # git SHA / sha256 ダイジェスト等の 16 進識別子は _maybe_redact_blob が残す
    # （秘密らしい名前に付いた値は、ここに来る前に _mask_assignments が伏せている）。
    return _HI_ENTROPY.sub(_maybe_redact_blob, value)


def redact_text(value: str) -> str:
    """文字列中の秘密らしき部分をプレースホルダに置換する。"""

    return _redact(value, truncate=True)


def contains_secret(value: str) -> bool:
    """redact_text が何かを伏せる文字列か（長さで切り詰めずに全体を調べる。AL-118）。

    伏せた形では使えない本文（承認する差分など）を、保存してよいか判定するのに使う。
    _MAX_SCAN を超える文字列は調べずに True を返す（検査できないものを「秘密なし」にしない）。
    """

    if len(value) > _MAX_SCAN:
        return True
    return _redact(value, truncate=False) != value


def redact_path(path: str) -> str:
    """相対パスを ``/`` で区切った部分ごとにマスクする（AL-118 G4-F2）。

    区切りと拡張子は残るため、DB の相対パスの制約（先頭が ``/`` でない・``..`` を含まない等）を
    保つ。
    """

    return "/".join(redact_text(part) for part in path.split("/"))


def high_entropy_tokens(value: str) -> tuple[str, ...]:
    """redact_text が ``[REDACTED:high_entropy]`` に置き換える塊（元の文字列）を返す。

    判定は redact_text と同じ（既知パターンの置換後に高エントロピー判定）。伏せ方は変えない。
    呼び出し側が「伏せられる塊がどんな形か」を調べるための読み取り専用の補助（AL-059）。
    """

    known = _redact_known(value)
    return tuple(m.group(0) for m in _HI_ENTROPY.finditer(known) if _is_masked_blob(m.group(0)))


def _sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_KEYS.search(key) or _SENSITIVE_KEYS.search(_normalize_name(key)))


def redact(value: object, _key: str | None = None, _depth: int = 0) -> object:
    """任意の構造を再帰的にマスクする。機微な鍵名は値ごと伏せる。"""

    if _depth > 20:
        return PLACEHOLDER.format("too_deep")
    if _key is not None and _sensitive_key(_key):
        return PLACEHOLDER.format("sensitive_key")
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        # AL-118: 鍵そのものが秘密の値のこともある（例 {"ghp_…": …}）。鍵には既知の形式の規則だけを
        # 当てる（高エントロピーの規則は accept_static_container_boundary のような長い鍵名を
        # 壊すため）
        return {
            (_redact_known(k) if isinstance(k, str) else k): redact(v, str(k), _depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)) and not isinstance(value, str):
        return [redact(v, None, _depth + 1) for v in value]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [redact(v, None, _depth + 1) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return PLACEHOLDER.format("bytes")
    return value
