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

_HI_ENTROPY = re.compile(r"\b[A-Za-z0-9+/=_-]{24,}\b")
_HEX_ID = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")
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


def _maybe_redact_blob(m: re.Match[str]) -> str:
    """高エントロピーの塊をマスクする。ただし git SHA / sha256 ダイジェスト等の
    16 進識別子（長さ 40/64）は機能上必要なので残す。"""

    token = m.group(0)
    if _HEX_ID.match(token):
        return token
    if _shannon(token) >= _ENTROPY_THRESHOLD:
        return PLACEHOLDER.format("high_entropy")
    return token


def redact_text(value: str) -> str:
    """文字列中の秘密らしき部分をプレースホルダに置換する。"""

    if len(value) > _MAX_STR:
        value = value[:_MAX_STR] + "…[truncated]"
    for kind, pat in _PATTERNS:
        if kind == "basic_auth_url":
            value = pat.sub(lambda m: f"{m.group(1)}[REDACTED:credentials]@", value)
        else:
            value = pat.sub(PLACEHOLDER.format(kind), value)
    # 残った高エントロピーの塊（未知のトークン等）を伏せる。
    # git SHA / sha256 ダイジェスト等の 16 進識別子は _maybe_redact_blob が残す。
    value = _HI_ENTROPY.sub(_maybe_redact_blob, value)
    return value


def redact(value: object, _key: str | None = None, _depth: int = 0) -> object:
    """任意の構造を再帰的にマスクする。機微な鍵名は値ごと伏せる。"""

    if _depth > 20:
        return PLACEHOLDER.format("too_deep")
    if _key is not None and _SENSITIVE_KEYS.search(_key):
        return PLACEHOLDER.format("sensitive_key")
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {k: redact(v, str(k), _depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)) and not isinstance(value, str):
        return [redact(v, None, _depth + 1) for v in value]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [redact(v, None, _depth + 1) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return PLACEHOLDER.format("bytes")
    return value
