"""秘密情報マスク共通処理（AL-010 / FR06, NFR06, T06）。

ログ・検査結果・AI 送信・監査 metadata すべてに同じマスクを適用する。方針:
- 既知の秘密パターン（トークン・鍵・接続文字列・Authorization ヘッダー・PEM・高エントロピー塊）を
  プレースホルダ [REDACTED:<種別>] に置換する。
- 構造（dict/list）は再帰的に走査し、鍵名が機微（password, secret, token, authorization 等）なら
  値ごと置換する。
- 文字列としての秘密値が通り抜けないことを最優先し、誤マスク（過剰）は許容する。
- マスク後の文字列に元の秘密値が部分一致で残らないことをテストで保証する（T06）。

このモジュールは「表示・保存してよい安全な要約」を作るためのもので、秘密の復元には使えない。
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from collections.abc import Mapping, Sequence

PLACEHOLDER = "[REDACTED:{}]"

# 鍵名が機微なら値ごと伏せる
_SENSITIVE_KEYS = re.compile(
    r"(?i)(pass(word|phrase)?|secret|token|api[_-]?key|private[_-]?key|credential|"
    r"authorization|auth|session|cookie|bearer|access[_-]?key|client[_-]?secret|"
    r"connection[_-]?string|dsn|signature|otp|pin)"
)

# 値のパターン（種別名つき）。順序は「具体的なものから」。
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pem", re.compile(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", re.DOTALL)),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("private_key_hex", re.compile(r"\b0x[0-9a-fA-F]{40,}\b")),
    ("basic_auth_url", re.compile(r"\b([a-zA-Z][\w+.-]*://)[^\s/:@]+:[^\s/:@]+@")),
    ("authorization_header", re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9+/._=~-]{8,}")),
    ("connection_string", re.compile(r"(?i)\b(?:password|pwd)\s*=\s*[^;\s]+")),
)

# AL-118（G4-F1）: 文字列を分けて書いたトークン（"ghp_" + "…"、暗黙の連結も）。
# 前半が既知の接頭辞だけの文字列リテラルに、別の文字列リテラルが続くものを伏せる。
_SPLIT_TOKEN = re.compile(
    r"""(?P<q>["'])(?:gh[pousr]_|github_pat_|glpat-|xox[baprs]-|sk-|AKIA|ASIA|AIza)(?P=q)"""
    r"""[ \t]*\+?[ \t]*(?P<q2>["'])[^"'\n]*(?P=q2)"""
)

# AL-118（G4-F1）: 短い base64（= で埋めたもの）。復号すると印字可能な ASCII になるものだけ伏せる
# （"hunter2!" を base64 にしたような値）。長いものは高エントロピーの規則が伏せる。
_SHORT_B64 = re.compile(r"(?<![A-Za-z0-9+/=_.-])[A-Za-z0-9+/]{6,22}={1,2}(?![A-Za-z0-9+/=_-])")

# AL-118（G4-F1）: 自由な文字列の中の「秘密らしい名前 [:=] 値」。YAML・TOML・Python・env・JSON・
# ログの key=value・HTTP ヘッダー風の書き方を扱う。名前の判定は _is_secret_name。
# 値が引用符つきなら中身を、引用符なしなら空白・引用符までを伏せる。名前に付いた値は 40/64 桁の
# 16 進でも伏せる（識別子の例外は「秘密らしい名前に付いていない」ものだけに効く）。
_ASSIGNMENT = re.compile(
    r"(?<![A-Za-z0-9_])(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)(?P<kq>[\"']?\]?)[ \t]*"
    r"(?::[ \t]*[A-Za-z_][\w.]*(?:\[[^\]\n]*\])?[ \t]*(?==(?!=)))?"
    r"(?P<sep>:=|=>|=(?![=~>])|:(?![:=/]))[ \t]*"
    r"(?:(?P<pre>[rRbBuUfF]{0,2})(?P<qc>[\"'`])(?P<qv>(?:\\.|(?!(?P=qc))[^\\\n]){0,1024})(?P=qc)"
    r"|(?P<uv>(?!\[REDACTED:)[^\s\"'`]{1,256}))"
)
# 引用符なしの値は 256 文字までで照合し（長い入力で照合が 2 乗の時間にならないように）、伏せるときは
# 空白・引用符の手前まで広げる。
_UNQUOTED_REST = re.compile(r"[^\s\"'`]*")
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
_NAME_PART = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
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
# 引用符つきの値のうち伏せないもの: 空・伏せた後の値・書式の穴・環境変数の参照・省略記号
_QUOTED_EXEMPT = re.compile(
    r"|\[REDACTED:[a-z_]+\]|%[(\w)]*[sdr]|\{[\w.!:]*\}|\$\{[\w.]+\}|\.\.\.|…|\*+"
)


def _is_secret_name(name: str) -> bool:
    """名前（変数名・設定キー・ヘッダー名）が秘密の値を持つものか。"""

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


def _assignment_value_span(m: re.Match[str]) -> tuple[int, int] | None:
    """伏せる値の範囲。名前が秘密らしくない・値がコードの参照などなら None。"""

    if not _is_secret_name(m.group("key")):
        return None
    if m.group("qc") is not None:
        if _QUOTED_EXEMPT.fullmatch(m.group("qv")):
            return None
        return m.start("qv"), m.end("qv")
    if _UNQUOTED_EXEMPT.fullmatch(m.group("uv")):
        return None
    rest = _UNQUOTED_REST.match(m.string, m.end("uv"))
    return m.start("uv"), (rest.end() if rest is not None else m.end("uv"))


def _mask_assignments(text: str) -> str:
    """「秘密らしい名前 [:=] 値」の値を伏せる。

    伏せないときは名前の直後から調べ直す（``note: token=…`` のように、値や型の注釈に見える部分の
    中に別の「名前=値」があるときに見落とさないため）。
    """

    out: list[str] = []
    done = 0
    pos = 0
    while (m := _ASSIGNMENT.search(text, pos)) is not None:
        span = _assignment_value_span(m)
        if span is None:
            pos = m.end("key")
            continue
        out.append(text[done : span[0]])
        out.append(PLACEHOLDER.format("secret_assignment"))
        done = pos = span[1]
    out.append(text[done:])
    return "".join(out)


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


def _redact_known(value: str, *, truncate: bool = True) -> str:
    if truncate and len(value) > _MAX_STR:
        value = value[:_MAX_STR] + "…[truncated]"
    for kind, pat in _PATTERNS:
        if kind == "basic_auth_url":
            value = pat.sub(lambda m: f"{m.group(1)}[REDACTED:credentials]@", value)
        else:
            value = pat.sub(PLACEHOLDER.format(kind), value)
    # AL-118: 分けて書いたトークン・短い base64・秘密らしい名前に付いた値
    value = _SPLIT_TOKEN.sub(PLACEHOLDER.format("split_token"), value)
    value = _SHORT_B64.sub(_mask_short_b64, value)
    value = _mask_assignments(value)
    return value


def _redact(value: str, *, truncate: bool) -> str:
    value = _redact_known(value, truncate=truncate)
    # 残った高エントロピーの塊（未知のトークン等）を伏せる。
    # git SHA / sha256 ダイジェスト等の 16 進識別子は _maybe_redact_blob が残す
    # （秘密らしい名前に付いた値は、ここに来る前に _ASSIGNMENT が伏せている）。
    return _HI_ENTROPY.sub(_maybe_redact_blob, value)


def redact_text(value: str) -> str:
    """文字列中の秘密らしき部分をプレースホルダに置換する。"""

    return _redact(value, truncate=True)


def contains_secret(value: str) -> bool:
    """redact_text が何かを伏せる文字列か（長さで切り詰めずに全体を調べる。AL-118）。

    伏せた形では使えない本文（承認する差分など）を、保存してよいか判定するのに使う。
    """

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


def redact(value: object, _key: str | None = None, _depth: int = 0) -> object:
    """任意の構造を再帰的にマスクする。機微な鍵名は値ごと伏せる。"""

    if _depth > 20:
        return PLACEHOLDER.format("too_deep")
    if _key is not None and _SENSITIVE_KEYS.search(_key):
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
