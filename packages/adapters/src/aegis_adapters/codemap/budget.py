"""読む量（行数の予算）の中で切り出しを選ぶ（ホスト側、AL-062 / ADR-021 §K.10）。

検証済みのコードの地図（``model.CodeMap``）とスライス（``slicer.build_slices``）だけを使う純粋な計算で、
対象コードを読まない・実行しない。予算は「スパンの和集合の行数」（既に読む行は数えない）で、
対象ごとに上限を超えない（超える切り出しは飛ばして次を見る）。

二つの並べ方がある。

- ``legacy_order``（AL-048/049 と同じ）: 危険な呼び出しを持つスライスだけを優先度順
  （``slice_sort_key``）。
- ``coverage_order``（AL-062）: 同じ予算でなるべく多くの「別の場所」を読ませる順。
  1. 危険な呼び出しごとに最も優先度の高いスライスを 1 つ（同じ危険な呼び出しへの別の経路は後回し）。
     同じ種類の危険な呼び出しが大量にあるとき（受け手不明の ``execute`` など）に予算を
     使い切らないよう、危険な呼び出しの種類ごとに順番に 1 つずつ採る（種類の中は優先度順）。
  2. 危険な呼び出しに届かない入口の関数（入口だけ。認可・業務論理の確認用）。
  3. 名前（関数の修飾名・ファイルのパス）に一般的なセキュリティ語を含む関数
     （``relevance_slices``）。
     署名検証・リダイレクト判定・認可など、危険な呼び出しを持たない論理の欠陥のため。
  4. 1 で後回しにした別の経路。

セキュリティ語の一覧は、特定の対象・ファイル名に合わせたものではない一般的な語（認証・認可・
暗号・署名・入力の検証と無害化・リダイレクトと URL・セッション・ファイル・逆シリアル化・
コマンド・SQL・テンプレート）。
語は ``model`` が検証した識別子とパスにだけ当てる（本文は見ない）。
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .model import CodeMap, Function
from .slicer import Slice, SliceConfig, SliceSet, Span, slice_sort_key

# 名前のトークン（snake_case・CamelCase を分ける）の先頭がこれらの語なら一致とする。
SECURITY_TERMS: tuple[str, ...] = (
    # 認証・認可
    "auth", "login", "logout", "passw", "credential", "permission", "privilege", "role", "acl",
    "access", "admin", "owner", "oauth", "saml", "oidc", "openid", "ldap", "sso",
    # 検証・無害化・許可/拒否
    "verify", "valid", "check", "sanitiz", "escape", "quote", "clean", "normaliz", "safe",
    "allow", "deny", "block", "forbid", "whitelist", "blacklist", "trust",
    # 暗号・署名・秘密
    "sign", "hmac", "hash", "crypt", "cipher", "key", "secret", "token", "jwt", "jws", "jwe",
    "jose", "nonce", "salt", "random", "otp",
    # セッション・ヘッダー・オリジン
    "session", "cookie", "csrf", "cors", "origin", "header",
    # リダイレクト・URL・ネットワーク
    "redirect", "url", "uri", "location", "host", "ip", "proxy", "fetch", "ssrf",
    # ファイル・アーカイブ
    "path", "upload", "download", "extract", "archive",
    # 逆シリアル化・構文解析
    "pickle", "yaml", "xml", "deserial", "unmarshal",
    # コード・コマンドの実行、SQL、テンプレート・HTML
    "exec", "eval", "command", "shell", "subprocess", "spawn",
    "sql", "query", "raw", "template", "render", "html", "markup",
)  # fmt: skip
_TOKEN = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")

KIND_RELEVANT = "relevant"
NAME_WEIGHT = 2  # 関数名の語は、パスの語（ファイル全体の手がかり）の 2 倍に数える


def identifier_tokens(text: str) -> list[str]:
    """識別子・パスを小文字のトークンに分ける（``check_authToken`` → check, auth, token）。"""

    return [t.lower() for t in _TOKEN.findall(text)]


def security_terms(text: str) -> frozenset[str]:
    """名前に含まれるセキュリティ語（重複なし）。"""

    return frozenset(
        term for tok in identifier_tokens(text) for term in SECURITY_TERMS if tok.startswith(term)
    )


def security_score(fn: Function) -> int:
    """関数の名前（修飾名）とファイルのパスに含まれるセキュリティ語の数（名前は重み 2）。"""

    return NAME_WEIGHT * len(security_terms(fn.qual)) + len(security_terms(fn.path))


def _sha(obj: object) -> str:
    return hashlib.sha256(json.dumps(obj, separators=(",", ":")).encode()).hexdigest()


def relevance_slices(cm: CodeMap, cfg: SliceConfig | None = None) -> list[Slice]:
    """名前にセキュリティ語を含む関数を 1 関数 1 スライスにする（語の多い順、同点は小さい順）。

    危険な呼び出しも入口も無い（``sink``・``entry`` は None）。1 スライスの上限（行数・文字数）を
    超える関数は対象にしない（ファイル単位の読み方に任せる）。
    """

    c = cfg or SliceConfig()
    scored: list[tuple[int, int, str, int, Function]] = []
    for fn in cm.functions:
        lines = fn.end - fn.start + 1
        if lines > c.max_lines or fn.chars > c.max_chars:
            continue
        score = security_score(fn)
        if score > 0:
            scored.append((-score, lines, fn.path, fn.start, fn))
    scored.sort(key=lambda x: x[:4])
    out: list[Slice] = []
    for neg_score, lines, _path, _start, fn in scored:
        span = Span(fn.path, fn.qual, fn.start, fn.end, fn.fid)
        out.append(
            Slice(
                id=_sha({"kind": KIND_RELEVANT, "spans": [[fn.path, fn.qual, fn.start, fn.end]]}),
                path_key=_sha({"kind": KIND_RELEVANT, "chain": [[fn.path, fn.qual]]}),
                kind=KIND_RELEVANT,
                entry=None,
                sink=None,
                spans=(span,),
                lines=lines,
                chars_est=fn.chars,
                depth=0,
                priority=min(-neg_score, 9),  # 入口だけ（10）より低い
                via_name=False,
                over_budget=False,
            )
        )
    return out


def legacy_order(ss: SliceSet) -> list[Slice]:
    """AL-048/049 の並べ方: 危険な呼び出しを持つスライスだけを優先度順に。"""

    return [s for s in sorted(ss.slices, key=slice_sort_key) if s.sink is not None]


def coverage_order(ss: SliceSet, relevant: Sequence[Slice] = ()) -> list[Slice]:
    """同じ予算でなるべく多くの別の場所を読ませる並べ方（モジュールの説明の 1〜4）。"""

    ordered = sorted(ss.slices, key=slice_sort_key)
    first: list[Slice] = []
    later: list[Slice] = []
    seen_sinks: set[tuple[str, int, str, str]] = set()
    for s in ordered:
        if s.sink is None:
            continue
        if s.sink.key in seen_sinks:
            later.append(s)
        else:
            seen_sinks.add(s.sink.key)
            first.append(s)
    # 種類ごとに順番に（種類の中で何番目か → 元の優先度順）
    rank: dict[str, int] = {}
    keyed: list[tuple[int, int, Slice]] = []
    for pos, s in enumerate(first):
        kind = s.sink.kind if s.sink is not None else ""
        n = rank.get(kind, 0)
        rank[kind] = n + 1
        keyed.append((n, pos, s))
    keyed.sort(key=lambda x: (x[0], x[1]))
    entry_only = [s for s in ordered if s.sink is None]
    return [*(s for _n, _p, s in keyed), *entry_only, *relevant, *later]


@dataclass
class Reader:
    """対象ごとの読む量の帳簿（スパンの和集合の行数）。"""

    budget: int
    used: int = 0

    def __post_init__(self) -> None:
        self.read: dict[str, set[int]] = {}

    def cost(self, spans: Iterable[tuple[str, int, int]]) -> int:
        new: dict[str, set[int]] = {}
        for path, a, b in spans:
            have = self.read.get(path, set())
            new.setdefault(path, set()).update(ln for ln in range(a, b + 1) if ln not in have)
        return sum(len(v) for v in new.values())

    def take(self, spans: Sequence[tuple[str, int, int]], cap: int | None = None) -> bool:
        """予算（または cap）に収まるなら読んだことにして True。"""

        add = self.cost(spans)
        if self.used + add > (self.budget if cap is None else cap):
            return False
        for path, a, b in spans:
            self.read.setdefault(path, set()).update(range(a, b + 1))
        self.used += add
        return True


def select_within_budget(order: Iterable[Slice], reader: Reader) -> list[Slice]:
    """並べた順に、予算に収まるものを採る（収まらないものは飛ばして次を見る）。"""

    out: list[Slice] = []
    for s in order:
        if reader.take([(sp.path, sp.start, sp.end) for sp in s.spans]):
            out.append(s)
    return out
