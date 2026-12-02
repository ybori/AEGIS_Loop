"""入口ごとに「処理する行の範囲」を、ソースの構文木から機械的に決める（AL-093 / ADR-032 の追記）。

AL-091 では、入口に登録した関数（例: 全経路を振り分ける 1 つの関数）の単位で仮説と結び付けたため、
同じ関数の中の安全な行の仮説が、隣の脆弱な入口での成立で confirmed になった。規則 v2 では、仮説は
その行が入口の範囲に入るときだけ結び付く。範囲は次をすべて満たすときだけ決まる（どれかを満たさなければ
決めない。**関数の単位へ戻さない**）:

1. 入口に処理する関数を登録しており、その関数が地図（ADR-031）に 1 つだけあり、地図を作ったのと同じ
   ソース（行数が一致）の構文木に、同じ範囲の定義が 1 つだけある。
2. 関数の中で、入口のパスと等しい文字列の定数がちょうど 1 か所にあり、それが関数の直下の
   ``if`` / ``elif`` の連鎖の条件の中にある。
3. その連鎖で、その分岐より前の条件はすべて「入口のパスでは偽」、その分岐の条件は「真」と決まる。
   決められる条件は、1 つの変数と文字列の定数の ``==`` ・ ``!=`` ・ ``in`` ・ ``not in``（定数の
   tuple / list / set）と、それだけからなる ``and`` / ``or`` だけ。呼び出しを含む条件は決めない。
4. 比べている変数は関数の仮引数で、関数の中のどこでも書き換えない（代入・``del``・``global`` /
   ``nonlocal``・``import`` の名前・``except ... as``・``match`` の捕捉）。
5. 連鎖より前の文に、関数を抜け得る文（``return``・``raise``・``assert``・``yield``・
   ``await``）が無い。
6. （AL-100）関数にも、それを囲む関数・クラスにもデコレーターが無く（地図の ``decorated`` も偽）、
   モジュールの中で関数の名前（``handle = wrap(handle)``・``K.handle = …`` の形）を代入し直さない。
   デコレーター・包み直しは、実行時に引数のパスを書き換えて別の分岐を動かせる（AL-094 F5）。
   どのデコレーターが書き換えないかは決めず、``staticmethod`` 等も含めて保守的に範囲を決めない。

範囲は、その分岐の本体の最初の文の行から最後の文の終わりの行まで（条件の行は含めない。条件は
他の入口のときにも評価されるため）。

前提（既知の制限。ADR-032 の追記に書く）: 比べている変数は要求のパス（文字列）を受ける。
入口の要求は、決まった分岐の外では、連鎖の前の文・連鎖の後の文・呼び出し元・呼び出し先も実行する。
その中の脆弱性で判定が成立した場合も、分岐の中の仮説に結び付く（行への帰属は近似）。他の入口の分岐から、
振り分け関数を別の値で呼び直す経路は扱わない。

本モジュールは ``ast.parse`` で構文木を作って読むだけで、コードを実行・評価しない
（``eval``・``exec``・``compile``・``literal_eval``・プロセス起動・ネットワークを使わない。
試験で確かめる）。製品の API・CLI・画面からは使わない（ADR-032 §8）。製品で使う場合は、地図と同じく
対象を解析するコンテナの中で行う。
"""

from __future__ import annotations

import ast
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

from .codemap.analyzer import split_lines
from .codemap.graph import CodeGraph

RANGE_FORMAT: Final = "aegis-entry-ranges-v1"

# 範囲を決めなかった理由（固定の語）
RANGE_REASONS: Final = frozenset(
    {
        "no_function",  # 入口に処理する関数を登録していない
        "source_missing",  # 地図を作ったソースが無い・行数が違う・構文解析できない
        "function_not_found",  # 地図の関数に対応する定義が構文木に 1 つだけ無い
        "no_branch",  # 関数の中に入口のパスの定数が無い
        "ambiguous_branch",  # 入口のパスの定数が 2 か所以上
        "not_top_level",  # 定数が関数の直下の if/elif の連鎖の条件の中に無い
        "undecidable_test",  # 前の条件が偽・その分岐の条件が真と決められない
        "dispatch_not_param",  # 比べている変数が関数の仮引数でない
        "dispatch_rebound",  # 比べている変数が関数の中で書き換わる
        "early_exit",  # 連鎖より前に関数を抜け得る文がある
        "decorated_dispatch",  # 関数・囲む関数・クラスにデコレーターがある（AL-100、F5）
        "function_rebound",  # モジュールの中で関数の名前を代入し直す（包み直し。AL-100、F5）
    }
)

_EXITS: Final = (ast.Return, ast.Raise, ast.Assert, ast.Yield, ast.YieldFrom, ast.Await)
_FUNCS: Final = (ast.FunctionDef, ast.AsyncFunctionDef)


class _Entry(Protocol):
    """``active_confirm.RegisteredEntry`` の必要な部分（循環 import を避ける）。"""

    @property
    def id(self) -> str: ...

    @property
    def path(self) -> str: ...

    @property
    def function(self) -> tuple[str, str] | None: ...


@dataclass(frozen=True)
class EntryRange:
    """入口が処理する行の範囲。reason が None のときだけ決まっている。"""

    entry: str
    file: str | None
    start: int | None
    end: int | None
    reason: str | None

    @property
    def determined(self) -> bool:
        return self.reason is None

    def holds(self, file: str, line: int) -> bool:
        return (
            self.reason is None
            and self.file == file
            and self.start is not None
            and self.end is not None
            and self.start <= line <= self.end
        )


def range_record(r: EntryRange) -> dict[str, object]:
    return {"entry": r.entry, "file": r.file, "start": r.start, "end": r.end, "reason": r.reason}


# --- 構文木の部品 -------------------------------------------------------------------------


def _walk(node: ast.AST) -> Iterator[ast.AST]:
    yield from ast.walk(node)


def _span(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[int, int]:
    """地図（analyzer）と同じ規則の関数の範囲（デコレーターの行から）。"""

    start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
    return start, node.end_lineno or node.lineno


def _params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    a = fn.args
    return {p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs)}


def _str_values(node: ast.expr) -> tuple[str, ...] | None:
    """文字列の定数、または文字列の定数だけの tuple / list / set の値（それ以外は None）。"""

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return (node.value,)
    if isinstance(node, ast.Tuple | ast.List | ast.Set):
        out: list[str] = []
        for elt in node.elts:
            if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
                return None
            out.append(elt.value)
        return tuple(out)
    return None


def _decide(test: ast.expr, path: str, names: set[str]) -> bool | None:
    """条件が、変数に入口のパスが入っているときに真か偽か。決められなければ None。

    値は定数どうしの比較だけで決める（評価しない）。使った変数の名前を names に足す。
    """

    if isinstance(test, ast.BoolOp):
        parts = [_decide(v, path, names) for v in test.values]
        if any(p is None for p in parts):
            return None
        return all(parts) if isinstance(test.op, ast.And) else any(parts)
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return None
    op, left, right = test.ops[0], test.left, test.comparators[0]
    if isinstance(op, ast.Eq | ast.NotEq):
        if isinstance(left, ast.Name):
            var, other = left, right
        elif isinstance(right, ast.Name):
            var, other = right, left
        else:
            return None
        if not (isinstance(other, ast.Constant) and isinstance(other.value, str)):
            return None
        names.add(var.id)
        equal = path == other.value
        return equal if isinstance(op, ast.Eq) else not equal
    if isinstance(op, ast.In | ast.NotIn) and isinstance(left, ast.Name):
        if isinstance(right, ast.Constant):
            return None  # 文字列の部分一致（"/a" in "/ab"）は扱わない
        values = _str_values(right)
        if values is None:
            return None
        names.add(left.id)
        inside = path in values
        return inside if isinstance(op, ast.In) else not inside
    return None


def _rebinds(fn: ast.AST, var: str) -> bool:
    """関数の中（入れ子の定義を含む、保守的に）で var の名前を書き換えるか。"""

    own = _own_args(fn)
    for node in _walk(fn):
        if (
            isinstance(node, ast.Name)
            and node.id == var
            and isinstance(node.ctx, ast.Store | ast.Del)
        ):
            return True
        if isinstance(node, ast.Global | ast.Nonlocal) and var in node.names:
            return True
        if isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) == var:
            return True
        if isinstance(node, ast.ExceptHandler) and node.name == var:
            return True
        if isinstance(node, ast.MatchAs | ast.MatchStar) and node.name == var:
            return True
        if isinstance(node, ast.MatchMapping) and node.rest == var:
            return True
        if isinstance(node, ast.arg) and node.arg == var and node not in own:
            return True  # 入れ子の関数・ラムダの同名の仮引数（影の名前。保守的に書き換えと扱う）
    return False


def _own_args(fn: ast.AST) -> set[ast.arg]:
    if not isinstance(fn, _FUNCS):
        return set()
    a = fn.args
    own = [*a.posonlyargs, *a.args, *a.kwonlyargs]
    if a.vararg is not None:
        own.append(a.vararg)
    if a.kwarg is not None:
        own.append(a.kwarg)
    return set(own)


def _has_exit(stmts: Sequence[ast.stmt]) -> bool:
    for stmt in stmts:
        for node in _walk(stmt):
            if isinstance(node, _EXITS):
                return True
    return False


def _chain(top: ast.If) -> list[ast.If]:
    """``if`` と、それに続く ``elif``（orelse が 1 つの ``if`` だけのもの）の並び。"""

    out = [top]
    cur = top
    while len(cur.orelse) == 1 and isinstance(cur.orelse[0], ast.If):
        cur = cur.orelse[0]
        out.append(cur)
    return out


def _contains(node: ast.AST, target: ast.AST) -> bool:
    return any(n is target for n in _walk(node))


_SCOPES: Final = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _decorated_scope(tree: ast.Module, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """fn 自身、または fn を囲む関数・クラスのどれかにデコレーターがあるか（AL-100、F5）。"""

    stack: list[tuple[ast.AST, bool]] = [(tree, False)]
    while stack:
        node, outer = stack.pop()
        here = outer or (isinstance(node, _SCOPES) and bool(node.decorator_list))
        if node is fn:
            return here
        stack.extend((child, here) for child in ast.iter_child_nodes(node))
    return True  # 見つからない（起こらない）: 決めない側


def _name_rebound(tree: ast.Module, name: str) -> bool:
    """モジュールのどこかで、関数の名前へ代入・削除するか（``f = wrap(f)``・``K.f = …``）。

    デコレーターの構文を使わない包み直しも、実行時に引数を書き換えられる（AL-100、F5）。
    同じ名前の別の変数への代入も保守的に含める。
    """

    for node in _walk(tree):
        if isinstance(node, ast.Name | ast.Attribute) and isinstance(node.ctx, ast.Store | ast.Del):
            target = node.id if isinstance(node, ast.Name) else node.attr
            if target == name:
                return True
        if isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) == name:
            return True
        if isinstance(node, ast.Global | ast.Nonlocal) and name in node.names:
            return True
    return False


# --- 1 つの入口の範囲 -----------------------------------------------------------------------


def _undetermined(entry: str, file: str | None, reason: str) -> EntryRange:
    return EntryRange(entry, file, None, None, reason)


def _branch_range(
    eid: str, file: str, fn: ast.FunctionDef | ast.AsyncFunctionDef, path: str
) -> EntryRange:
    mentions = [
        n
        for n in _walk(fn)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value == path
    ]
    if not mentions:
        return _undetermined(eid, file, "no_branch")
    if len(mentions) > 1:
        return _undetermined(eid, file, "ambiguous_branch")
    mention = mentions[0]

    found: tuple[int, list[ast.If], int] | None = None
    for i, stmt in enumerate(fn.body):
        if not isinstance(stmt, ast.If):
            continue
        chain = _chain(stmt)
        for k, node in enumerate(chain):
            if _contains(node.test, mention):
                found = (i, chain, k)
    if found is None:
        return _undetermined(eid, file, "not_top_level")
    i, chain, k = found

    names: set[str] = set()
    for node in chain[:k]:
        if _decide(node.test, path, names) is not False:
            return _undetermined(eid, file, "undecidable_test")
    if _decide(chain[k].test, path, names) is not True or len(names) != 1:
        return _undetermined(eid, file, "undecidable_test")
    (var,) = names
    if var not in _params(fn):
        return _undetermined(eid, file, "dispatch_not_param")
    if _rebinds(fn, var):
        return _undetermined(eid, file, "dispatch_rebound")
    if _has_exit(fn.body[:i]):
        return _undetermined(eid, file, "early_exit")
    body = chain[k].body
    end = max(s.end_lineno or s.lineno for s in body)
    return EntryRange(eid, file, body[0].lineno, end, None)


def derive_entry_ranges(
    entries: Sequence[_Entry], graph: CodeGraph, sources: Mapping[str, str]
) -> dict[str, EntryRange]:
    """登録済みの入口ごとに、処理する行の範囲を決める（決められなければ理由つきで決めない）。

    sources は地図のパス（``CodeGraph`` の実パス）→ 地図を作ったときのソースの本文。行数が地図と
    違うソースは使わない。構文木を読むだけで、何も実行しない。
    """

    trees: dict[str, ast.Module | None] = {}

    def tree_of(file: str) -> ast.Module | None:
        if file not in trees:
            text = sources.get(file)
            lines = graph.lines.get(file)
            # 行は地図（analyzer）と同じ Python の改行（\n・\r\n・\r）で数える（AL-100、I8）。
            # str.splitlines は \x0c・\x1c〜\x1e・\x85・U+2028/2029 でも分けるので使わない
            if text is None or lines is None or len(split_lines(text)) != lines:
                trees[file] = None
            else:
                try:
                    trees[file] = ast.parse(text, filename=file)
                except (SyntaxError, ValueError):
                    trees[file] = None
        return trees[file]

    out: dict[str, EntryRange] = {}
    for e in sorted(entries, key=lambda e: e.id):
        if e.function is None:
            out[e.id] = _undetermined(e.id, None, "no_function")
            continue
        file, qual = e.function
        mapped = [f for f in graph.functions if (f.path, f.qual) == (file, qual)]
        tree = tree_of(file)
        if tree is None:
            out[e.id] = _undetermined(e.id, file, "source_missing")
            continue
        name = qual.rsplit(".", 1)[-1]
        defs = (
            [
                n
                for n in _walk(tree)
                if isinstance(n, _FUNCS)
                and n.name == name
                and _span(n) == (mapped[0].start, mapped[0].end)
            ]
            if len(mapped) == 1
            else []
        )
        if len(defs) != 1:
            out[e.id] = _undetermined(e.id, file, "function_not_found")
            continue
        if mapped[0].decorated or _decorated_scope(tree, defs[0]):
            out[e.id] = _undetermined(e.id, file, "decorated_dispatch")
            continue
        if _name_rebound(tree, name):
            out[e.id] = _undetermined(e.id, file, "function_rebound")
            continue
        out[e.id] = _branch_range(e.id, file, defs[0], e.path)
    return out
