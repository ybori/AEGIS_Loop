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

AL-118 の再々レビュー（2026-12-03）:
- N1: 差分の承認には保守的な判定 ``diff_contains_secret`` を使う（マスクの規則に加え、差分の行に
  秘密らしい名前と値（リテラル）が同じ行・次の行にあれば拒否）。よく見かける書き方（k8s・ECS の
  ``name``/``value`` の組、Terraform の ``variable``、XML の ``name``/``key`` 属性の要素の本文、
  セッター・ビルダー、``|| '…'`` などの既定値、heredoc ほか）の値を伏せる。
- N2: ``_ATTR``・``_USER_FLAG`` を線形にした。
- N3: 行頭に依存する規則は、ログの整形の接頭辞（``WARNING:root:`` など ``…:`` の並び）
  の後も行頭とみなす。
- N5: 切り詰めた後、手がかり（閉じタグ・``>``・閉じ引用符・行末）が切り落とされていたら、
  切れ目まで伏せる。
- N7: 区切りの Unicode（全角の ``：＝``・NBSP などの空白・行区切り文字）と、名前の結合文字。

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
# 従来の connection_string 規則。AL-118 の再レビューで、名前に付いた値の規則（_assignment_spans）の
# 後に当てる順に変えた（規則そのものは同じ。`password => '…'` で名前だけが伏せられ、
# 値が残っていた）。
_CONNECTION_STRING = re.compile(r"(?i)\b(?:password|pwd)\s*=\s*[^;\s]+")

# --- PEM（AL-010。R3-N2: 終わりの印の探索を使い回して線形にする） ---------------------------
_PEM_BEGIN = re.compile(r"-----BEGIN [^-]+-----")
_PEM_END = re.compile(r"-----END [^-]+-----")


def _mask_pem(text: str, cut: bool = False) -> str:
    """``-----BEGIN …----- … -----END …-----`` を伏せる（従来の正規表現と同じ範囲）。

    cut（切り詰めた文字列）なら、終わりの印の無い最後の BEGIN から切れ目までも伏せる（N5）。
    """

    if "-----BEGIN " not in text:
        return text
    out: list[str] = []
    done = pos = 0
    end: re.Match[str] | None = None
    while (begin := _PEM_BEGIN.search(text, pos)) is not None:
        if end is None or end.start() < begin.end():
            end = _PEM_END.search(text, begin.end())
            if end is None:
                if cut:  # 終わりの印が切り落とされた: 切れ目まで伏せる
                    out.append(text[done : begin.start()])
                    out.append(PLACEHOLDER.format("pem"))
                    done = len(text)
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
        # 再々レビュー: 百分率で符号化した区切り（``u%3Apw@h``）も userinfo とみなす
        if ":" in cand or "%3a" in cand.lower() or not any(c in cand for c in "/?#"):
            return tok[: k + 3] + PLACEHOLDER.format("credentials") + tok[at:]
        k = tok.find("://", k + 3)
    return tok


def _mask_url(text: str) -> str:
    return _URL_TOKEN.sub(_mask_url_token, text) if "://" in text else text


# AL-118（G4-F1）: 文字列を分けて書いたトークン（"ghp_" + "…"、暗黙の連結も）。
# 前半が既知の接頭辞だけの文字列リテラルに、別の文字列リテラルが続くものを伏せる。
_SPLIT_TOKEN = re.compile(
    r"""(?P<q>["'])(?:gh[pousr]_|github_pat_|glpat-|xox[baprs]-|sk-|AKIA|ASIA|AIza)(?P=q)"""
    r"""[ \t]*+\+?[ \t]*+(?P<q2>["'])[^"'\n]*+(?P=q2)"""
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
        "sshpass",  # 再々レビュー N1: SSHPASS=… sshpass -e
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
        "subscription",  # 再々レビュー N1: Ocp-Apim-Subscription-Key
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


# 名前から除く文字の種類: 書式文字（Cf）と結合文字（Mn・Me。再々レビュー N7: ``pas`` の後の U+0301）
_DROP_CATEGORIES = frozenset({"Cf", "Mn", "Me"})


def _normalize_name(name: str) -> str:
    if name.isascii():
        return name
    # 互換分解（全角・合字を ASCII に寄せ、合成済みの文字を基底の文字 + 結合文字に分ける）→
    # 書式文字・結合文字を除く → 合成 → 見分けにくい文字の置き換え
    name = unicodedata.normalize("NFKD", name)
    name = "".join(ch for ch in name if unicodedata.category(ch) not in _DROP_CATEGORIES)
    return unicodedata.normalize("NFKC", name).translate(_CONFUSABLES)


# --- 区切りの Unicode（再々レビュー N7） ----------------------------------------------------
# 名前と値の区切りに使われうる Unicode の文字を、同じ長さの ASCII に置き換えた写しで規則を当て、
# 見つけた範囲を元の文字列に当てる（1 文字を 1 文字に置き換えるので位置は変わらない）。
# 置き換えで伏せる範囲が狭くならないよう、元の文字列で見つけた範囲とあわせて伏せる。
_SEP_FOLD = str.maketrans(
    {
        "：": ":",  # 全角のコロン
        "＝": "=",  # 全角の等号
        "＂": '"',
        "＇": "'",
        "\xa0": " ",  # NBSP
        "\u1680": " ",
        **{chr(c): " " for c in range(0x2000, 0x200B)},  # EN QUAD〜HAIR SPACE
        "\u202f": " ",
        "\u205f": " ",
        "\u3000": " ",  # 全角の空白
        "\u2028": "\n",  # 行区切り
        "\u2029": "\n",  # 段落区切り
        "\x85": "\n",  # NEL
    }
)
_LONE_CR = re.compile(r"\r(?!\n)")


def _fold_separators(text: str) -> str:
    """区切りの Unicode と単独の CR を ASCII に置き換えた写し（長さは同じ）。"""

    folded = text if text.isascii() else text.translate(_SEP_FOLD)
    if "\r" in folded:
        folded = _LONE_CR.sub("\n", folded)
    return folded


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


# 引用符なしの値のうち、秘密の値そのものではなくコードの参照・型・空の値・書式の穴であるもの。
# 再々レビュー N6 で狭めた: 呼び出し・添字の中身はコードの語（識別子・数・文字列・演算子）だけ
# （``Tr0ub4dor(3x)`` は伏せる）、``$`` の参照は大文字だけか小文字だけの名前
# （``$ecretPass9`` は伏せる）、記号だけの値は 2 文字まで（``!@#$%^&*`` は伏せる）。
_CODE_ARGS = r"""(?:[A-Za-z_]\w*+|\d++(?![A-Za-z_])|"[^"\n]*+"|'[^'\n]*+'|[ \t,=*:+\-/.()\[\]])*"""
_UNQUOTED_EXEMPT = re.compile(
    r"(?i:none|null|nil|true|false|undefined|str|bytes|int|bool|float|object|any|"
    r"secretstr|secretbytes|optional\[[\w.]+\])[,;)\]}]*"
    # 呼び出し・添字（os.environ[, f(x)）
    r"|[A-Za-z_][\w.]*+(?:\(" + _CODE_ARGS + r"\)|\[" + _CODE_ARGS + r"\]|[(\[])[,;)\]}]*"
    r"|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+[,;)\]}]*"  # 属性の参照（settings.API_KEY）
    # 環境変数・CI の参照（${X}, ${{, $X, $x）
    r"|\$\{\{?(?:[A-Za-z_]\w*\}?\}?)?[,;)\]}]*"
    r"|\$(?:[A-Z_][A-Z0-9_]*+|[a-z_][a-z0-9_]*+)?[,;)\]}]*"
    r"|%[(\w)]*[sdrf][,;)\]}]*|\{[\w.!:]*\}[,;)\]}]*"  # 書式の穴（%s, {token}）
    r"|[^A-Za-z0-9]{0,2}|\.\.\.|…|\*++",  # 記号だけ（{ や [ の開始など）・省略・伏せ字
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
# 結合文字（再々レビュー N7: 名前の途中に結合文字（U+0301 など）があっても名前が切れないようにする）
_MARKS = "\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f"
_NAME_CH = rf"[\w.\-{_ZW}{_MARKS}]"
_KEY = re.compile(
    rf"(?<!{_NAME_CH})(?P<key>(?P<dash>(?=-))?{_NAME_CH}++)"
    r"(?P<kq>\\{0,8}[\"'`]?\]?)[ \t]*+"
    r"(?:(?P<ann>:[ \t]*+[^\W\d][\w.]*+(?:\[[^\]\n]{0,128}\])?[ \t]*+)(?==(?!=)))?"
    # %3D: URL エンコードしたフォーム（``password%3D…``。再々レビュー N1）
    r"(?P<sep>:=|=>|=(?![=~>])|%3[Dd]|:(?![:=/])"
    r"|,(?=[ \t]*+\\{0,8}[\"'`])"
    r"|(?<=[ \t])(?P<is>is|was)\b[ \t]*+:?"
    r"|(?<=[ \t])(?=\\{0,8}[\"'`])"
    r"|(?(dash)(?<=[ \t])(?=\S)|(?!)))"
)
_EQ, _COLON, _QUOTED, _TOKEN = "eq", "colon", "quoted", "token"

_STR_OPEN = re.compile(r"(?P<pre>[rRbBuUfF]{0,2})(?P<esc>\\{0,8})(?P<q>\"\"\"|'''|[\"'`])")
_QBODY = {q: re.compile(r"(?:\\.|[^\\\n" + q + r"])*+") for q in "\"'`"}
# 呼び出し元は引用符・値の直後の位置でだけ match する。空白の連なりの途中から照合を始めない
# （finditer でも線形。再々レビューの全規則の時間の試験）
_CONCAT = re.compile(
    r"(?<![ \t])[ \t]*+(?:\+|\.|\|\||)[ \t]*+(?P<pre>[rRbBuUfF]{0,2})(?P<esc>\\{0,8})(?P<q>[\"'`])"
)
_UNQ_TOKEN = re.compile(r"[^\s\"'`]++")
# 引用符なしの値は 1 語で止めない（`password: correct horse battery staple`）。行末・引用符まで。
# `=` の形では、続く `name=value` の欄（ログの key=value）の手前で止める。
_EXT_COLON = re.compile(r"(?<![ \t])(?:[ \t]++[^\s\"'`]++)*+")
_EXT_EQ = re.compile(r"(?<![ \t])(?:[ \t]++(?![\w.\-]++[ \t]*+=(?!=))[^\s\"'`]++)*+")
# 値が空・YAML のブロック（| >）・括弧の開始・行の継続で行が終わる → 次の行からの字下げした塊が値。
# 再々レビュー N1: 空白の後のコメント（``password: # rotate``）で行が終わる形も含める。
_BLOCK_REST = re.compile(
    r"(?P<ind>[|>][+-]?[0-9]?[+-]?|[\[{(]|\\)?[ \t]*+(?P<cmt>(?<=[ \t])#[^\n]*+)?(?=\r?\n|\Z)"
)
_LEAD = re.compile(r"[ \t+\-]*+\\{0,8}[\"']?")
# 再々レビュー N3: ログの整形の接頭辞（``WARNING:root:``・uvicorn の ``WARNING:  ``・traceback の
# ``ValueError: ``・``… aegis: ``）の後も行頭とみなす。``…:`` の並び（最大 8 個）の後。
_LOG_LEAD = re.compile(r"(?:[^\n:]{0,256}+:[ \t]*+){1,8}[ \t+\-]*+\\{0,8}[\"']?")
_LINE_PREFIX = r"(?:[^\n:]{0,256}+:[ \t]*+){0,8}?"
_INDENT = re.compile(r"[ \t+\-]*+")
_PH_ONLY = re.compile(r"(?:\[REDACTED:[a-z_]+\][\s,;]*+)+")
_MAX_LEAD = 256
# heredoc（``password = <<EOT`` … ``EOT``。再々レビュー N1）。終わりの行を探すのは本文の先頭から
# _MAX_HEREDOC 文字まで。見つからなければそこまでを伏せる（安全側。伏せた範囲の後から調べ直す）。
_HEREDOC = re.compile(
    r"<<[-~]?[ \t]*+(?P<q>[\"']?)(?P<tag>[A-Za-z_]\w{0,63}+)(?P=q)[ \t]*+(?=\r?\n)"
)
_MAX_HEREDOC = 65536


def _is_leading(lead: str) -> bool:
    """名前の前の文字（同じ行）が行頭とみなせるか（差分の印・字下げ・ログの接頭辞だけ）。"""

    if len(lead) > _MAX_LEAD:
        return False
    return _LEAD.fullmatch(lead) is not None or _LOG_LEAD.fullmatch(lead) is not None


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


def _heredoc_spans(text: str, h: re.Match[str], lines: _Lines) -> tuple[list[tuple[int, int]], int]:
    """heredoc の本文（``<<TAG`` の次の行から ``TAG`` だけの行の前まで）を伏せる。"""

    n = len(text)
    tag = h.group("tag")
    body = lines.eol(h.start()) + 1
    limit = min(n, body + _MAX_HEREDOC)
    pos = body
    while (r := text.find(tag, pos, limit)) >= 0:
        bol, eol = lines.bol(r), lines.eol(r)
        if not text[bol:r].strip(" \t") and not text[r + len(tag) : eol].strip(" \t\r"):
            end = _rstrip_end(text, body, max(body, bol - 1))
            return ([(body, end)] if end > body else []), eol
        pos = r + 1
    return ([(body, limit)] if limit > body else []), limit


def _value_spans(
    text: str, key_start: int, v: int, mode: str, lines: _Lines, finder: _Finder
) -> tuple[list[tuple[int, int]], int]:
    """名前（key_start から始まる）の区切りの後（v）の値の伏せる範囲と、その後の位置。"""

    n = len(text)
    while v < n and text[v] in " \t":
        v += 1
    quoted = _quoted_spans(text, v, lines, finder)
    if quoted is not None:
        return quoted
    if mode == _QUOTED:
        return [], v
    if mode in (_EQ, _COLON):
        h = _HEREDOC.match(text, v)
        if h is not None:
            return _heredoc_spans(text, h, lines)
        b = _BLOCK_REST.match(text, v)
        if b is not None:
            ind = b.group("ind") or ""
            leading = _is_leading(text[lines.bol(key_start) : key_start])
            if ind in ("(", "[", "{", "\\"):
                ok = mode == _EQ or leading
            elif ind:  # YAML のブロック記号（| >）: 行の途中の名前でも次の行からが値
                # （例外のメッセージ・traceback の最後の行 ``RuntimeError: cfg password: |``）
                ok = mode == _COLON
            else:  # 空の値: 行頭の名前だけ（文の途中の ``…password:`` で次の段落を伏せない）
                ok = leading
            cmt = b.group("cmt") is not None
            if ok:
                found, resume = _block_spans(text, key_start, b.end(), lines)
                if found or not cmt:
                    return found, resume
            elif not cmt:
                return [], max(b.end(), v)
            # 値の位置のコメントの後に字下げした行が無い: 従来どおり語として扱う
            # （``PASSWORD= #abc`` の ``#abc`` を伏せる従来の振る舞いを変えない）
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


def _assignment_spans(text: str) -> list[tuple[int, int]]:
    """「秘密らしい名前 <区切り> 値」の値の伏せる範囲。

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
        found, nxt = _value_spans(text, m.start("key"), m.end(), mode, lines, finder)
        spans.extend(found)
        pos = max(nxt, m.end("key") + 1)
    return spans


# --- 名前と値の書き方が決まった形（AL-118 R3-N1・再々レビュー N1） ----------------------------
_HEX_CALL = re.compile(
    r"(?i)(?:fromhex|unhexlify|a2b_hex|hex2bin|hextobytes|from_hex|decode_hex|buffer\.from)"
    r"\([ \t]*+[bBrR]?(?P<q>[\"'])(?P<v>[0-9a-fA-F]{16,}+)(?P=q)"
)
# 切り詰めで閉じ引用符が切り落とされた形（N5。切り詰めた文字列の末尾だけ）
_HEX_CALL_TAIL = re.compile(
    r"(?i)(?:fromhex|unhexlify|a2b_hex|hex2bin|hextobytes|from_hex|decode_hex|buffer\.from)"
    r"\([ \t]*+[bBrR]?[\"'](?P<v>[0-9a-fA-F]{16,}+)\Z"
)
_SPLIT_TOKEN_TAIL = re.compile(
    r"""(?P<q>["'])(?:gh[pousr]_|github_pat_|glpat-|xox[baprs]-|sk-|AKIA|ASIA|AIza)(?P=q)"""
    r"""[ \t]*+\+?[ \t]*+["'](?P<v>[^"'\n]++)\Z"""
)
_SQL_IDENTIFIED = re.compile(
    r"(?i)(?<![\w])IDENTIFIED(?:[ \t]++WITH[ \t]++[\w-]++)?[ \t]++BY[ \t]++(?:PASSWORD[ \t]++)?"
    r"(?P<q>[\"'])(?P<v>(?:\\.|(?!(?P=q))[^\\\n])*+)"
)
# -p で値を渡すコマンド。mysql・mariadb は続けて書く ``-p値`` だけ（``-p`` だけなら入力を求める）。
# sshpass・docker/podman などの login・mongo は ``-p 値`` も（再々レビュー N1）。
_PW_COMMAND = re.compile(
    r"(?<![\w.])(?<![\w.\-]-)(?P<cmd>mysql\w*+|mariadb[\w-]*+|sshpass"
    r"|mongo(?:sh|dump|restore|import|export|stat|top|files)?+"
    r"|(?:docker|podman|buildah|skopeo|nerdctl|oras)[ \t]++login)(?![\w-])[^\n]*+"
)
# ``htpasswd -b[…] ファイル ユーザー 値``・``htpasswd -nb ユーザー 値``（再々レビュー N1）。
# -b のときは最後の位置引数が値（-n ならファイルが無い）。シェルの区切り（``;|&<>``）で止める。
_HTPASSWD = re.compile(r"(?<![\w.\-])htpasswd(?![\w.\-])[^\n;|&<>]*+")
_SH_WORD = re.compile(r"(?:\"[^\"\n]*+\"?|'[^'\n]*+'?|[^\s\"';|&<>]++)++")
_SHORT_P = re.compile(r"(?<![\w-])-p(?P<v>\"[^\"\n]*+\"?|'[^'\n]*+'?|[^\s\"'`]++)")
_SHORT_P_SPACED = re.compile(r"(?<![\w-])-p[ \t]*+(?P<v>\"[^\"\n]*+\"?|'[^'\n]*+'?|[^\s\"'`]++)")
# ``curl -u user:値``・``--user``。再々レビュー N2: ``user`` の部分の照合を手続きにして線形にした
# （以前の正規表現は ``-u=.-u=.…`` のように ``:`` の無い連なりで、``-u`` ごとに残り全体を読んだ）。
_USER_FLAG = re.compile(r"(?<![\w-])(?:-[uU]|--(?:proxy-)?user)(?:=|[ \t]*+)\\{0,8}[\"']?")
_USER_STOP = re.compile(r"[\s:\"'`]")
_TOKEN_STOP = re.compile(r"[\s\"'`]")
# .netrc: machine・default・login で始まる行の中の password、
# または「password <値>」だけの行（複数行の書き方）。
# 「password hashed with …」のような文は対象にしない（検査器の要約を変えない）。
# 再々レビュー N3: 行頭はログの整形の接頭辞（``WARNING:root:`` など）の後も含める。
_NETRC_LINE = re.compile(
    r"(?im)^" + _LINE_PREFIX + r"[ \t+\-]*+(?:(?:machine|default|login)(?=[ \t])[^\n]*+"
    r"|(?:password|passwd)[ \t]++\S++[ \t\r]*+(?=\n|\Z))"
)
_NETRC_PW = re.compile(
    r"(?i)(?<![^\s+\-:])(?:password|passwd)[ \t]++"
    r"(?P<v>(?!\[REDACTED:)(?![=:])(?!(?:is|was)\b)\S++)"
)
# Dockerfile の ENV・csh の setenv・fish の set（``set -x NAME 値``。再々レビュー N1）
_ENV_LINE = re.compile(
    r"(?im)^" + _LINE_PREFIX + r"[ \t+\-]*+(?:ENV|setenv|set(?:[ \t]++-[A-Za-z]++)*+)[ \t]++"
    r"(?P<name>[^\s=]++)[ \t]++(?P<v>[^\n]*\S)"
)
# Java の properties の空白区切り（``db.password 値``。点を含む名前が行頭のときだけ。
# 再々レビュー N1）
_PROP_LINE = re.compile(
    r"(?m)^" + _LINE_PREFIX + r"[ \t+\-]*+(?P<name>[A-Za-z_][\w\-]*+(?:\.[\w\-]++)++)[ \t]++"
    r"(?P<v>(?![=:])(?!(?:is|was|are)\b)[^\s][^\n]*)"
)
_TAG = re.compile(r"<(?P<name>[A-Za-z_][\w:.\-]*+)(?P<attrs>[^<>]*+)>")
_TAG_TEXT = re.compile(r"[^<]*+")
# 切り詰めで ``>`` が切り落とされたタグ（N5。切り詰めた文字列の末尾だけ）
_TAG_TAIL = re.compile(r"<(?P<name>[A-Za-z_][\w:.\-]*+)(?P<attrs>[^<>]*+)\Z")
# 再々レビュー N2: 属性名の連なりの途中からは照合を始めない（以前は ``<x aaaa…=>`` で 2 乗の時間）
_ATTR = re.compile(
    r"(?<![\w:.\-])(?P<an>[\w:.\-]++)[ \t\r\n]*+=[ \t\r\n]*+"
    r"(?:\"(?P<dv>[^\"]*+)\"|'(?P<sv>[^']*+)'|(?P<uv>[^\s\"'=<>`]++))"
)
_VALUE_ATTR_START = re.compile(
    r"(?i)(?<![\w:.\-])(?:value|content|data-value|defaultvalue)[ \t\r\n]*+=[ \t\r\n]*+"
)
_ATTR_NAMES = frozenset({"name", "id", "key", "property", "for", "data-name", "data-key"})
_ATTR_VALUES = frozenset({"value", "content", "data-value", "defaultvalue"})
# 要素の本文を伏せる属性（``<entry key="db.password">値</entry>``・
# ``<property name="…password">``）。``for``・``id``（画面の部品の名前）では本文を伏せない
# （``<label for="password">Password</label>``）
_BODY_ATTR_NAMES = frozenset({"name", "key", "property", "data-name", "data-key"})
_MAX_CDATA = 8
# k8s・ECS・CloudFormation の名前と値の組（``- name: DB_PASSWORD`` の次の行の ``value: …``、
# ``{"name": "DB_PASSWORD", "value": "…"}``。再々レビュー N1）。名前の欄の値が秘密らしい名前なら、
# 同じ行と次の行の値の欄を伏せる。
_PAIR_NAME = re.compile(
    r"(?<![\w.\-])(?P<q>[\"']?)(?i:name|key|parameterkey|property)(?P=q)[ \t]*+[:=][ \t]*+"
    r"(?:\"(?P<dv>[^\"\n]{1,256}+)\"|'(?P<sv>[^'\n]{1,256}+)'|(?P<uv>[\w.\-]{1,256}+))"
)
_PAIR_VALUE = re.compile(
    r"(?<![\w.\-])[\"']?(?i:value|parametervalue)[\"']?[ \t]*+(?P<sep>[:=])(?![:=])"
)
# セッター・ビルダー（``setPassword("…")``・``.password("…")``・``.withPassword("…")``・SQL の
# ``PASSWORD('…')``）の最初の文字列の引数（再々レビュー N1）
_CALL = re.compile(r"(?:(?<=\.)|(?<![\w$.]))(?P<n>[A-Za-z_$][\w$]*+)\([ \t]*+")
_CALL_SETTER = re.compile(r"(?:set|with)(?=[A-Z_])", re.ASCII)
_CALL_GETTER = re.compile(r"(?i:get|is|has)(?=[A-Z_]|\Z)")
_CALL_EXACT = frozenset({"password", "passwd", "secret", "token", "apikey"})
# 既定値（``process.env.X || '…'``・``?? '…'``・``or "…"``・Ruby の ``fetch(…) { "…" }``）。
# 演算子の前（同じ行・前の演算子の後・最大 256 文字）に秘密らしい名前があれば、後の文字列を伏せる
_FALLBACK = re.compile(
    r"(?:\|\||\?\?|\?:|(?<![\w$])or(?![\w$])|\)[ \t]*+\{)[ \t]*+(?=[bBrRuUfF]{0,2}[\"'`])"
)
_NAME_RUN = re.compile(r"[\w.\-]++")
_MAX_FALLBACK_SEG = 256
# Terraform の ``variable "db_password" { default = "…" }``（再々レビュー N1）
_HCL_BLOCK = re.compile(r"(?<![\w-])(?:variable|output)[ \t]++\"(?P<n>[^\"\n]{1,256}+)\"[ \t]*+\{")
_HCL_DEFAULT = re.compile(r"(?<![\w.\-])(?:default|value)[ \t]*+=(?!=)")
# pydantic の検証エラー（欄の名前の行の次の行の ``input_value='…'``。再々レビュー N1）
_PYD_INPUT = re.compile(
    r"(?<![\w])input_value=(?P<v>'(?:\\.|[^'\\\n])*+'?|\"(?:\\.|[^\"\\\n])*+\"?|[^\s,\]]++)"
)
_PYD_FIELD = re.compile(r"[\w.\[\]\-]{1,256}")


class _NextMatch:
    """``pattern.search(text, pos)`` の結果を覚え、前に進むだけの繰り返しの探索を線形にする。"""

    __slots__ = ("_from", "_hit", "_pat", "_text")

    def __init__(self, pat: re.Pattern[str], text: str) -> None:
        self._pat = pat
        self._text = text
        self._from = -1
        self._hit: re.Match[str] | None = None

    def search(self, pos: int) -> re.Match[str] | None:
        if 0 <= self._from <= pos and (self._hit is None or self._hit.start() >= pos):
            return self._hit
        self._from = pos
        self._hit = self._pat.search(self._text, pos)
        return self._hit


def _value_group_spans(pattern: re.Pattern[str], text: str) -> list[tuple[int, int]]:
    spans = []
    for m in pattern.finditer(text):
        v = m.group("v")
        if v and not v.startswith(_PH_PREFIX):
            spans.append((m.start("v"), m.end("v")))
    return spans


def _command_spans(text: str) -> list[tuple[int, int]]:
    """``mysql -p<値>``・``sshpass -p <値>``・``docker login -p <値>``・``curl -u user:<値>``。"""

    spans: list[tuple[int, int]] = []
    if any(c in text for c in ("mysql", "mariadb", "sshpass", "mongo", "login")):
        for cmd in _PW_COMMAND.finditer(text):
            c = cmd.group("cmd")
            pat = _SHORT_P if c.startswith(("mysql", "mariadb")) else _SHORT_P_SPACED
            for p in pat.finditer(text, cmd.end("cmd"), cmd.end()):
                v = p.group("v")
                inner = v.strip("\"'")
                if not inner or inner.startswith(_PH_PREFIX):
                    continue
                if v[:1] not in "\"'" and _unquoted_exempt(v):
                    continue
                spans.append((p.start("v"), p.end("v")))
    if "htpasswd" in text:
        spans.extend(_htpasswd_spans(text))
    stop = _NextMatch(_USER_STOP, text)
    tok_end = _NextMatch(_TOKEN_STOP, text)
    for u in _USER_FLAG.finditer(text):
        s = stop.search(u.end())  # user の部分の終わり（空白・引用符・``:``）
        if s is None or s.group(0) != ":":
            continue
        b = s.end()
        t = tok_end.search(b)  # 値の終わり（``--user:--user:…`` でも値ごとに残りを読み直さない）
        e = len(text) if t is None else t.start()
        if b < e and not _unquoted_exempt(text[b : min(e, b + _MAX_EXEMPT_TOKEN + 1)]):
            spans.append((b, e))
    return spans


def _htpasswd_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for cmd in _HTPASSWD.finditer(text):
        flags = ""
        args: list[re.Match[str]] = []
        skip = False
        for w in _SH_WORD.finditer(text, cmd.start() + len("htpasswd"), cmd.end()):
            word = w.group(0)
            if skip:
                skip = False
            elif word.startswith("-") and len(word) > 1:
                flags += word[1:]
                skip = word in ("-C", "-r")  # 値を取る選択肢（コスト・回数）
            else:
                args.append(w)
        need = 2 if "n" in flags else 3
        if "b" in flags and len(args) >= need:
            v = args[need - 1]
            inner = v.group(0).strip("\"'")
            if inner and not inner.startswith(_PH_PREFIX):
                spans.append((v.start(), v.end()))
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
    for m in _PROP_LINE.finditer(text):
        v = m.group("v")
        e = _rstrip_end(text, m.start("v"), m.end("v"))
        first = v.split(None, 1)[0]
        name_ok = _is_secret_name(m.group("name"))
        if name_ok and not _unquoted_exempt(first) and not first.startswith(_PH_PREFIX):
            spans.append((m.start("v"), e))
    return spans


def _element_body_span(
    text: str, start: int, name: str, finder: _Finder, cut: bool
) -> tuple[int, int, int] | None:
    """要素の本文（start から閉じタグ ``</name`` の前まで。CDATA を含む）の範囲と、本文の後の位置。

    閉じタグが無ければ None。cut（切り詰めた文字列）で、閉じタグが切り落とされていれば
    切れ目までを本文とみなす（N5）。
    """

    pos = start
    for _ in range(_MAX_CDATA):
        pos = _TAG_TEXT.match(text, pos).end()  # type: ignore[union-attr]
        if not text.startswith("<![CDATA[", pos):
            break
        e = finder.find("]]>", pos + 9)
        if e < 0:
            return (start, len(text), len(text)) if cut else None
        pos = e + 3
    closer = "</" + name
    if text.startswith(closer, pos):
        return start, pos, pos
    if cut and (closer + ">").startswith(text[pos:]):
        return start, len(text), len(text)
    return None


def _body_value_span(text: str, s: int, e: int) -> tuple[int, int] | None:
    """本文の前後の空白を除いた範囲（空・伏せ済み・コードの参照なら None）。"""

    e = _rstrip_end(text, s, e)
    while s < e and text[s] in " \t\r\n":
        s += 1
    inner = text[s:e]
    if not inner or inner.startswith(_PH_PREFIX) or _unquoted_exempt(inner):
        return None
    return s, e


def _attrs_named(found: list[re.Match[str]], names: frozenset[str]) -> bool:
    return any(
        a.group("an").lower() in names
        and _is_secret_name(a.group("dv") or a.group("sv") or a.group("uv") or "")
        for a in found
    )


def _markup_spans(text: str, finder: _Finder, cut: bool) -> list[tuple[int, int]]:
    """XML・HTML: ``<password>値</password>``・``<input name="password" value="値">``・
    ``<entry key="db.password">値</entry>``・``<property name="password"><value>値</value>``。"""

    spans: list[tuple[int, int]] = []
    for tag in _TAG.finditer(text):
        name, attrs = tag.group("name"), tag.group("attrs")
        local = name.rsplit(":", 1)[-1]
        found = list(_ATTR.finditer(attrs)) if "=" in attrs else []
        if found and _attrs_named(found, _ATTR_NAMES):
            base = tag.start("attrs")
            for a in found:
                if a.group("an").lower() not in _ATTR_VALUES:
                    continue
                g = (
                    "dv"
                    if a.group("dv") is not None
                    else "sv"
                    if a.group("sv") is not None
                    else "uv"
                )
                if a.group(g) and not a.group(g).startswith(_PH_PREFIX):
                    spans.append((base + a.start(g), base + a.end(g)))
        if attrs.endswith("/"):
            continue
        body_named = bool(found) and _attrs_named(found, _BODY_ATTR_NAMES)
        if not (_is_secret_name(local) or body_named):
            continue
        body = _element_body_span(text, tag.end(), name, finder, cut)
        if body is None:
            # 本文が空白だけで、すぐ ``<value>`` の要素が続く（Spring の ``<property><value>``）
            ws = _TAG_TEXT.match(text, tag.end()).end()  # type: ignore[union-attr]
            if body_named and not text[tag.end() : ws].strip() and text.startswith("<value>", ws):
                body = _element_body_span(text, ws + 7, "value", finder, cut)
            if body is None:
                continue
        span = _body_value_span(text, body[0], body[1])
        if span is not None:
            spans.append(span)
    return spans


def _pair_spans(text: str, lines: _Lines, finder: _Finder) -> list[tuple[int, int]]:
    """名前の欄（``name``・``key``・``ParameterKey``）が秘密らしい名前のとき、同じ行と次の行の
    値の欄（``value``・``ParameterValue``）の値を伏せる。"""

    spans: list[tuple[int, int]] = []
    values = _NextMatch(_PAIR_VALUE, text)
    for m in _PAIR_NAME.finditer(text):
        named = m.group("dv") or m.group("sv") or m.group("uv") or ""
        if not _is_secret_name(named):
            continue
        eol = lines.eol(m.end())
        window = lines.eol(eol + 1) if eol < len(text) else eol
        v = values.search(m.end())
        if v is None or v.start() > window:
            continue
        mode = _COLON if v.group("sep") == ":" else _EQ
        found, _nxt = _value_spans(text, v.start(), v.end(), mode, lines, finder)
        spans.extend(found)
    return spans


def _call_spans(text: str, lines: _Lines, finder: _Finder) -> list[tuple[int, int]]:
    """セッター・ビルダー・SQL の ``PASSWORD('…')`` の最初の文字列の引数を伏せる。"""

    spans: list[tuple[int, int]] = []
    for m in _CALL.finditer(text):
        n = m.group("n")
        if not _is_secret_name(n) or _CALL_GETTER.match(n):
            continue
        dotted = m.start() > 0 and text[m.start() - 1] == "."
        if not (dotted or _CALL_SETTER.match(n) or n.lower() in _CALL_EXACT):
            continue
        quoted = _quoted_spans(text, m.end(), lines, finder)
        if quoted is not None:
            spans.extend(quoted[0])
    return spans


def _fallback_spans(text: str, lines: _Lines, finder: _Finder) -> list[tuple[int, int]]:
    """``password: process.env.X || '…'`` のような既定値の文字列を伏せる。"""

    spans: list[tuple[int, int]] = []
    prev = 0
    for op in _FALLBACK.finditer(text):
        seg_start = max(lines.bol(op.start()), prev, op.start() - _MAX_FALLBACK_SEG)
        prev = op.end()
        if not any(
            _is_secret_name(r.group(0)) for r in _NAME_RUN.finditer(text, seg_start, op.start())
        ):
            continue
        quoted = _quoted_spans(text, op.end(), lines, finder)
        if quoted is not None:
            spans.extend(quoted[0])
    return spans


def _hcl_spans(text: str, lines: _Lines, finder: _Finder) -> list[tuple[int, int]]:
    """Terraform の ``variable "<秘密らしい名前>" { default = … }`` の既定値を伏せる。"""

    spans: list[tuple[int, int]] = []
    defaults = _NextMatch(_HCL_DEFAULT, text)
    for m in _HCL_BLOCK.finditer(text):
        if not _is_secret_name(m.group("n")):
            continue
        start = m.end()
        same = text.find("}", start, lines.eol(start))
        if same >= 0:
            bound = same
        else:
            close = finder.find("\n}", start)
            bound = len(text) if close < 0 else close
        d = defaults.search(start)
        if d is None or d.start() >= bound:
            continue
        found, _nxt = _value_spans(text, d.start(), d.end(), _EQ, lines, finder)
        spans.extend(found)
    return spans


def _pydantic_spans(text: str, lines: _Lines) -> list[tuple[int, int]]:
    """pydantic の検証エラーで、欄の名前（前の行）が秘密らしいときの ``input_value=…`` を伏せる。"""

    spans: list[tuple[int, int]] = []
    if "input_value=" not in text:
        return spans
    for m in _PYD_INPUT.finditer(text):
        bol = lines.bol(m.start())
        if bol == 0:
            continue
        lo = max(0, bol - 1 - _MAX_LEAD)
        prev_bol = text.rfind("\n", lo, bol - 1) + 1
        if prev_bol == 0 and lo > 0:
            continue  # 前の行が長すぎる（欄の名前ではない）
        field = text[prev_bol : bol - 1].strip()
        if _PYD_FIELD.fullmatch(field) is None or not _is_secret_name(field):
            continue
        s, e = m.start("v"), m.end("v")
        v = m.group("v")
        if v[:1] in "'\"":
            s += 1
            if len(v) > 1 and v[-1] == v[0]:
                e -= 1
        if e > s and not text.startswith(_PH_PREFIX, s):
            spans.append((s, e))
    return spans


def _cut_tail_spans(text: str) -> list[tuple[int, int]]:
    """切り詰めた文字列の末尾で、手がかり（``>``・閉じ引用符）が切り落とされた値を伏せる（N5）。"""

    spans: list[tuple[int, int]] = []
    lt = text.rfind("<")
    if lt >= 0 and text.find(">", lt) < 0:
        m = _TAG_TAIL.match(text, lt)
        if m is not None:
            attrs = m.group("attrs")
            local = m.group("name").rsplit(":", 1)[-1]
            found = list(_ATTR.finditer(attrs)) if "=" in attrs else []
            # 閉じていない引用符の値は _ATTR に当たらないので、名前の欄だけを調べる
            if _is_secret_name(local) or _attrs_named(found, _ATTR_NAMES):
                va = _VALUE_ATTR_START.search(attrs)
                if va is not None:
                    spans.append((m.start("attrs") + va.end(), len(text)))
    for pat in (_HEX_CALL_TAIL, _SPLIT_TOKEN_TAIL):
        t = pat.search(text, max(0, len(text) - _MAX_STR))
        if t is not None:
            spans.append((t.start("v"), t.end("v")))
    return spans


def _structural_spans(text: str, cut: bool) -> list[tuple[int, int]]:
    """決まった書き方の秘密の伏せる範囲。

    16 進の鍵の読み込み・SQL・コマンドの引数・.netrc・Dockerfile・properties・XML・
    名前と値の組・セッター・既定値・Terraform・pydantic の検証エラー。
    """

    lines = _Lines(text)
    finder = _Finder(text)
    spans: list[tuple[int, int]] = []
    spans += _value_group_spans(_HEX_CALL, text)
    if "dentified" in text or "DENTIFIED" in text:
        spans += _value_group_spans(_SQL_IDENTIFIED, text)
    spans += _command_spans(text)
    spans += _netrc_spans(text)
    spans += _env_spans(text)
    if "<" in text:
        spans += _markup_spans(text, finder, cut)
    spans += _pair_spans(text, lines, finder)
    spans += _call_spans(text, lines, finder)
    spans += _fallback_spans(text, lines, finder)
    if "variable" in text or "output" in text:
        spans += _hcl_spans(text, lines, finder)
    spans += _pydantic_spans(text, lines)
    if cut:
        spans += _cut_tail_spans(text)
    return spans


def _mask_named(value: str, cut: bool) -> str:
    """決まった書き方（_structural_spans）と、名前に付いた値（_assignment_spans）を伏せる。

    区切りの Unicode を置き換えた写しでも規則を当て（N7）、両方で見つけた範囲を伏せる
    （置き換えで伏せる範囲が狭くならないように、元の文字列の範囲も使う）。
    """

    probe = _fold_separators(value)
    folded = probe != value
    for phase in (lambda t: _structural_spans(t, cut), _assignment_spans):
        spans = phase(value)
        if folded:
            spans += phase(probe)
        if spans:
            value = _apply_spans(value, spans)
            probe = _apply_spans(probe, spans) if folded else value
    return value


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


def _cut(value: str, limit: int) -> str:
    """limit 文字で切る（R3-N3）。印は付けない。

    切れ目が語（空白・引用符・括弧・区切り記号の間）の途中なら、その語を丸ごと落とす。
    語の途中で切ると、トークンの先頭だけが既知の形式に合わずに残る（``ghp_ahovCJ…``）。
    """

    end = limit
    if value[end] not in _CUT_SAFE:
        while end > 0 and value[end - 1] not in _CUT_SAFE:
            end -= 1
    return value[:end]


def truncate_text(value: str, limit: int) -> str:
    """limit 文字を超える文字列を、語の途中で切らずに切り詰め、印（``…[truncated]``）を付ける。

    マスクの前の長さの上限に使う（ログの 1 行など。再々レビュー N2）。印の付いた文字列は
    redact_text・contains_secret が「切り詰めた文字列」として扱い、切れ目で手がかりが切り落とされた
    値も伏せる（N5）。切り詰めはマスクを省く理由にならない（呼び出し側は必ずマスクする）。
    """

    if len(value) <= limit:
        return value
    return _cut(value, limit) + _TRUNCATED


def redact_truncated(value: str, limit: int) -> str:
    """limit 文字を超える文字列を truncate_text で切り詰め、切り詰めた文字列として伏せる（印つき）。

    ログの長い引数に使う（再々レビュー N2）。切れ目で手がかりが切り落とされた値も伏せる
    （N5 と同じ）。結果の後ろに別の文字列を続けても、伏せた範囲は戻らない（伏せた出力は
    redact_text で変わらない）。
    """

    return _redact(truncate_text(value, limit), truncate=True)


def _redact_known(value: str, *, truncate: bool = True) -> str:
    # 切り詰めた文字列（この関数が切る、または truncate_text で印が付いている）は、規則を当てる間は
    # 印を外し、末尾を「切れ目」として扱う（N5: 切れ目で手がかりが落ちた値も伏せる）
    cut = False
    if value.endswith(_TRUNCATED):
        value = value[: -len(_TRUNCATED)]
        cut = True
    if truncate and len(value) > _MAX_STR:
        value = _cut(value, _MAX_STR)
        cut = True
    value = _mask_pem(value, cut)
    value = _mask_jwt(value)
    for kind, pat in _PATTERNS:
        if kind == "authorization_header":
            value = _mask_url(value)  # 従来の basic_auth_url と同じ位置（Authorization の前）
        value = pat.sub(PLACEHOLDER.format(kind), value)
    value = _BEARER_SHORT.sub(PLACEHOLDER.format("authorization_header"), value)
    # AL-118: 分けて書いたトークン・短い base64・決まった書き方・秘密らしい名前に付いた値
    value = _SPLIT_TOKEN.sub(PLACEHOLDER.format("split_token"), value)
    value = _SHORT_B64.sub(_mask_short_b64, value)
    value = _mask_named(value, cut)
    value = _CONNECTION_STRING.sub(PLACEHOLDER.format("connection_string"), value)
    return value + _TRUNCATED if cut else value


def _redact(value: str, *, truncate: bool) -> str:
    value = _redact_known(value, truncate=truncate)
    # 残った高エントロピーの塊（未知のトークン等）を伏せる。
    # git SHA / sha256 ダイジェスト等の 16 進識別子は _maybe_redact_blob が残す
    # （秘密らしい名前に付いた値は、ここに来る前に _assignment_spans が伏せている）。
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


# --- 差分の承認の保守的な判定（再々レビュー N1） ---------------------------------------------
# 書き方を 1 つずつ足すやり方では収束しないため、差分の承認では「秘密らしい名前」と
# 「値（リテラル）」が同じ行（または名前の行が値を開く形のときは次の行）にあれば、値が秘密か
# どうかを問わず拒否する。
# - 名前: 行の中の ``[\w.\-]+`` の連なりで、名前の正規化（NFKD・書式文字と結合文字の除去・NFKC・
#   見分けにくい文字の置き換え）の後に _is_secret_name が真のもの。ただし最後の部分が参照・設定の
#   名前（``secretKeyRef``・``password_file``・``token_url``・``password_min_length`` など）は除く。
# - 値（リテラル）: 引用符の中身、``=``・``:``・``(``・``,`` の後の語・数、XML の要素の本文
#   （CDATA を含む）。
#   値とみなさないもの: 空・書式の穴・伏せ済み・省略記号、秘密らしい名前そのもの（``"password"``・
#   ``"DB_PASSWORD"``）、大文字と ``_`` の環境変数の名前（``"DB_HOST"``）、名前を含む英字だけの文
#   （``"password required"``）、3 桁以下の数、2 文字以下の記号、キーワード（None・true・str
#   など）、属性の参照・呼び出し・添字（``settings.X``・``f(``・``x[``）、``${X}``・``$X``。
#   コードのファイル（拡張子で判定）では、``=``・``:`` の後の識別子も変数の参照とみなす
#   （設定のファイル・拡張子の分からないファイルでは値とみなす: ``.env`` の ``TOKEN=abc``）。
#   ``(``・``,`` の後の識別子はどのファイルでも参照とみなす。
# - 次の行を見るのは、名前の行が値を開く形のとき（行末が ``:`` ``=`` ``{`` ``[`` ``(`` ``>`` ``|``
#   ``\`` ``,``・``<<EOT``、または行の最後の語が秘密らしい名前: ``- name: DB_PASSWORD``・
#   ``variable "db_password" {``）。
#   制御文・関数の定義の行（``if …:``・``def …:``・``function … {``）は除く。
#   ``name:``・``key:`` の行は前の行も見る（``value:`` が先に書かれた組）。
_DIFF_LINE_SPLIT = re.compile(r"\r\n|[\n\r\u2028\u2029\x85]")
_CODE_EXTS = frozenset(
    {
        "py", "pyi", "js", "jsx", "mjs", "cjs", "ts", "tsx", "java", "kt", "kts", "scala", "go",
        "rb", "php", "cs", "c", "h", "cc", "cpp", "cxx", "hpp", "rs", "swift", "m", "mm", "dart",
        "lua", "groovy", "vue", "svelte",
    }
)  # fmt: skip
_REF_PARTS = frozenset(
    {
        "ref", "refs", "name", "names", "file", "files", "path", "paths", "url", "urls", "uri",
        "env", "var", "field", "type", "length", "len", "count", "min", "max", "ttl", "timeout",
        "expiry", "expires", "lifetime", "seconds", "minutes", "hours", "days", "rotation",
        "policy", "store", "provider", "manager", "service", "client", "handler", "validator",
        "serializer", "form", "error", "exception", "view", "schema", "backend", "middleware",
        "factory", "required", "enabled", "disabled", "reset", "changed",
    }
)  # fmt: skip
_D_KEYWORDS = frozenset(
    {
        "none", "null", "nil", "true", "false", "undefined", "self", "this", "cls", "str", "bytes",
        "int", "bool", "float", "object", "any", "secretstr", "secretbytes", "string", "number",
        "boolean", "void", "list", "dict", "tuple", "set", "required", "optional", "new", "await",
        "not", "and", "or", "in", "is", "lambda", "function", "return", "yield", "async", "def",
        "class", "if", "else", "elif", "for", "while", "var", "let", "const", "pass", "nan",
    }
)  # fmt: skip
_D_BLOCK_KW = re.compile(
    r"(?<![ \t])[ \t]*+(?:if|elif|else|for|foreach|while|with|def|class|try|except|finally|async"
    r"|match|case"
    r"|switch|catch|function|func|fn|public|private|protected|static|void|interface|struct|impl)"
    r"(?![\w$])"
)
_D_PAIR_LINE = re.compile(
    r"(?<![ \t])[ \t]*+(?:-[ \t]*+)?[\"']?(?i:name|key|parameterkey)[\"']?[ \t]*+[:=]"
)
_D_QUOTED = re.compile(r"""(?P<q>["'`])(?P<b>(?:\\.|(?!(?P=q))[^\\])*+)(?P=q)?""")
_D_SEPWORD = re.compile(
    r"(?P<sep>:=|=>|(?<![=!<>:])=(?![=~>])|:(?![:/=])|[(,])[ \t]*+"
    r"(?P<w>(?:[^\s\"'`,;(){}\[\]:]++|:(?![\s]|\Z))*+)"
)
_D_XMLTEXT = re.compile(r"<[A-Za-z_][\w:.\-]*+[^<>]*+>(?P<t>[^<]*+)")
_D_CDATA = re.compile(r"<!\[CDATA\[(?P<t>(?:[^\]]++|\](?!\]>))*+)")
_D_NUMBER = re.compile(r"[-+]?\d++(?:\.\d++)?")
_D_IDENT = re.compile(r"[A-Za-z_$][\w$]*+(?:\.[A-Za-z_$][\w$]*+)*+")
_D_NAMEISH = re.compile(r"[A-Za-z_][A-Za-z_.\-]*+")
_D_ENVNAME = re.compile(r"(?<![A-Z0-9_])[A-Z][A-Z0-9]*+(?:_[A-Z0-9]++)++")
_D_PROSE_WORD = r"(?:[A-Za-z]++[.,:;!?]?|%[sdr]|\{\w*+\})"
_D_PROSE = re.compile(r"(?<![A-Za-z])" + _D_PROSE_WORD + r"(?:[ \t]++" + _D_PROSE_WORD + r")++")
_D_PLACEHOLDER = re.compile(r"\$\{[^}]*+\}?|\{\{.*|%[(\w)]*[sdrf]|\{[\w.]*\}|<%.*")
_D_OPENERS = frozenset(":={[(>|\\,")
_D_TRAIL = frozenset("\"'`;,)}]")
_D_QUOTES = frozenset("\"'`")


def _diff_is_reference_name(run: str) -> bool:
    parts = _NAME_PART.findall(_normalize_name(run))
    return bool(parts) and parts[-1].lower() in _REF_PARTS


def _diff_secret_name(run: str) -> bool:
    return _is_secret_name(run) and not _diff_is_reference_name(run)


def _diff_has_name(text: str) -> bool:
    return any(_diff_secret_name(r.group(0)) for r in _NAME_RUN.finditer(text))


def _diff_quoted_is_value(body: str) -> bool:
    s = body.strip()
    if not s or _QUOTED_EXEMPT.fullmatch(s) or _D_PLACEHOLDER.fullmatch(s):
        return False
    bare = s.rstrip(":= ")
    if _D_NAMEISH.fullmatch(bare) and _is_secret_name(bare):
        return False  # 名前そのもの（"password"・"DB_PASSWORD"・'token: '）
    if _D_ENVNAME.fullmatch(s):
        return False  # 環境変数の名前（"DB_HOST"）
    # 名前を含む英字だけの文（"password required"・"Invalid token for %s"）
    return not (_D_PROSE.fullmatch(s) and _diff_has_name(s))


def _diff_word_is_value(w: str, nxt: str, sep: str, code: bool) -> bool:
    w = w.lstrip("*&!~")
    if not w or w.startswith(("#", "//")):
        return False
    if _D_NUMBER.fullmatch(w):
        return sum(ch.isdigit() for ch in w) >= 4
    if w == "$" and nxt in ("{", "("):
        return False  # ${X}・$(…)
    if _D_IDENT.fullmatch(w):
        if nxt in ("(", "[") or "." in w or code or sep in ("(", ","):
            return False  # 呼び出し・添字・属性の参照・変数の参照
        if w.lower() in _D_KEYWORDS or _is_secret_name(w):
            return False
        # $X・$x の参照
        return not (w.startswith("$") and (w[1:].isupper() or w[1:].islower()))
    if _D_PLACEHOLDER.fullmatch(w):
        return False
    return len(w) > 2 or any(ch.isalnum() for ch in w)


def _diff_line_opens(s: str) -> bool:
    """名前のある行が、値を次の行に開く形か（行末のコメントは除いて調べる）。"""

    cut = max(s.rfind(" #"), s.rfind("\t#"), s.rfind(" //"), s.rfind("\t//"))
    if cut >= 0 and not any(c in _D_QUOTES for c in s[cut:]):
        s = s[:cut]
    s = s.rstrip()
    if not s or (_D_BLOCK_KW.match(s) and s[-1] in ":{"):
        return False
    if s[-1] in _D_OPENERS or s.endswith(('"""', "'''")):
        return True
    h = s.rfind("<<")
    if h >= 0 and _HEREDOC.match(s + "\n", h):
        return True
    e = len(s)
    while e > 0 and s[e - 1] in _D_TRAIL:
        e -= 1
    b = e
    while b > 0 and (s[b - 1].isalnum() or s[b - 1] in "_.-"):
        b -= 1
    return b < e and _diff_secret_name(s[b:e])


def _diff_line_facts(line: str, code: bool) -> tuple[bool, bool, bool, bool]:
    """（秘密らしい名前がある, 値がある, 次の行を開く, 1 語だけの値の行）。"""

    if not line.isascii():
        line = _normalize_name(line)
    has_name = _diff_has_name(line)
    has_value = False
    outside: list[str] = []
    done = 0
    for q in _D_QUOTED.finditer(line):
        outside.append(line[done : q.start()])
        outside.append('""')
        done = q.end()
        if not has_value and _diff_quoted_is_value(q.group("b")):
            has_value = True
    outside.append(line[done:])
    bare = "".join(outside)
    if not has_value:
        for m in _D_SEPWORD.finditer(bare):
            nxt = bare[m.end() : m.end() + 1]
            if _diff_word_is_value(m.group("w"), nxt, m.group("sep"), code):
                has_value = True
                break
    if not has_value and "<" in line:
        for x in (*_D_XMLTEXT.finditer(bare), *_D_CDATA.finditer(line)):
            t = x.group("t").strip()
            if not t or _D_PLACEHOLDER.fullmatch(t) or _QUOTED_EXEMPT.fullmatch(t):
                continue
            if _D_NAMEISH.fullmatch(t) and _is_secret_name(t):
                continue
            if _D_PROSE.fullmatch(t) and _diff_has_name(t):
                continue
            has_value = True
            break
    opens = has_name and _diff_line_opens(line)
    # 1 語だけの行（YAML のブロック・XML の複数行の本文の値）
    t = line.strip().lstrip("-?:").strip()
    # 末尾が ":" の語はキー（"valueFrom:"）で、値ではない
    single = bool(t) and not t.endswith(":") and not any(c.isspace() for c in t)
    if single:
        if t[0] in _D_QUOTES:
            single = _diff_quoted_is_value(t.strip("\"'`"))
        else:
            single = not t.startswith("<") and _diff_word_is_value(t, "", "=", code)
    return has_name, has_value, opens, single


def _diff_lines_suspect(diff_text: str) -> bool:
    """差分のどこかの行に、秘密らしい名前と値（リテラル）が組で現れるか（保守的な判定）。"""

    code = False
    facts: list[tuple[bool, bool, bool, bool]] = []
    pairs: list[bool] = []
    for raw in _DIFF_LINE_SPLIT.split(diff_text):
        line = raw
        if raw.startswith(("+++ ", "diff --git ")):
            path = raw.rsplit(" ", 1)[-1]
            leaf = path.rsplit("/", 1)[-1]
            code = "." in leaf and leaf.rsplit(".", 1)[-1].lower() in _CODE_EXTS
        if raw.startswith("@@"):
            close = raw.find("@@", 2)
            line = raw[close + 2 :] if close >= 0 else ""
        elif raw[:1] in ("+", "-", " ", "\\"):
            line = raw[1:]
        facts.append(_diff_line_facts(line, code))
        pairs.append(_D_PAIR_LINE.match(line) is not None)
    for i, (name, value, opens, _single) in enumerate(facts):
        if not name:
            continue
        if value:
            return True
        if opens and i + 1 < len(facts) and (facts[i + 1][1] or facts[i + 1][3]):
            return True
        if pairs[i] and i > 0 and facts[i - 1][1]:
            return True
    return False


def diff_contains_secret(diff_text: str) -> bool:
    """承認する差分を保存してよいかの判定（AL-118 G4-F3・再々レビュー N1）。保守的な側に倒す。

    次のどれかなら True（承認しない）:
    - contains_secret（マスクの規則が何かを伏せる。1,000,000 文字を超えれば調べずに True）
    - 差分の変更行・前後の行に、秘密らしい名前と値（リテラル）が同じ行、または名前の行が値を開く形の
      ときは次の行にある（_diff_lines_suspect。値が秘密かどうかは問わない）

    誤った拒否（秘密でない値の行）は安全側として許容する。拒否の理由は固定の文字列で返す。
    """

    if contains_secret(diff_text):
        return True
    return _diff_lines_suspect(diff_text)


def redact_path(path: str) -> str:
    """相対パスを ``/`` で区切った部分ごとにマスクする（AL-118 G4-F2）。

    区切りと拡張子は残るため、DB の相対パスの制約（先頭が ``/`` でない・``..`` を含まない等）を
    保つ。再々レビュー N8: 区切りをまたぐ名前と値（``cfg/password=/値.txt``）のため、部分ごとに
    伏せた結果の全体に、名前に付いた値と決まった書き方の規則（_mask_named）をもう一度当てる。
    全体に redact_text は当てない（高エントロピーの規則が ``blobs/<40 桁の 16 進>`` のような
    普通のパスを区切りごと伏せるため。既存の試験 ``test_redact_path_keeps_plain_paths``）。
    伏せた範囲はプレースホルダーになり、``/`` で始まる・``..`` を含む形は新たに生まれない。
    """

    masked = "/".join(redact_text(part) for part in path.split("/"))
    return _mask_named(masked, False)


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
