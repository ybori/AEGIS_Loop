"""AL-083: `match` / `search` と `$` を組み合わせた入力検査が増えないことを固定する。

Python の `re` では `$`（MULTILINE なしでも）が末尾の改行の直前に一致するため、`^…$` を
`match` / `search` で使う検査は `"value\\n"` を受け付ける。製品とスクリプト（apps/・
packages/・scripts/。試験は除く）のソースを `ast` で読み（実行しない）、次を見つけたら失敗する:

- `re.match(p, …)` / `re.search(p, …)`（`from re import match` 等も）で、`p` が `$` を含む
  文字列リテラル、同じモジュールの文字列定数、または `$` を含む `re.compile(…)` の名前のもの
- `X.match(…)` / `X.search(…)` で、`X` が `$` を含む `re.compile(…)` のもの。`X` は
  同じモジュールの名前・`self.X` / `cls.X` 等の属性名・`from m import X` /
  `import m as a; a.X` の他モジュールの名前・その場の `re.compile(…)` を解決する

AL-100（AL-094 I3）で広げた形: タプル・リストへの代入（`A, B = re.compile(…), …`）を要素ごとに
読む。文字列定数と `re.compile` の名前は、他のモジュールで定義したもの（`from .consts import SHA`・
`consts.SHA`・`import a.b; a.b.SHA`・再 export の連鎖）にも、全モジュールで増えなくなるまで広げる。

`$` は文字クラスの外にあり、`\\` でエスケープされていないものだけを数える（`\\$`・`[$]` は
対象外）。`\\Z` と `fullmatch` は対象外。例外は理由付きの許可リスト（`ALLOWED`）に限り、
使われなくなった項目も失敗にする。解決できない受け手（容器から取り出した正規表現・引数で
渡された正規表現・`*rest` を含む代入・実行時に組み立てるパターン）は見ない（既知の制限。
証跡に記録）。
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]
SCAN_DIRS = ("apps", "packages", "scripts")
_SKIP_PARTS = frozenset({"tests", "node_modules", ".venv", "__pycache__"})
_METHODS = frozenset({"match", "search"})

# (ファイル, 正規表現の名前, メソッド) → 許す理由
ALLOWED: dict[tuple[str, str, str], str] = {
    ("packages/core/src/aegis_core/patching.py", "_LOOSE_DIFF_GIT", "match"): (
        "受け付けの判定ではない。正規形でない `diff --git` 行を拒否する前に、拒否の理由を "
        "rename_not_allowed と malformed_header のどちらにするかを分けるだけで、どちらの分岐も "
        "PatchRejected を送出する。行は差分を行ごとに分けた後の値。AL-079 で見直した行の解析器で、"
        "独立レビュー中のため変更しない（AL-083 の指示）"
    ),
}


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    name: str  # 正規表現の名前（その場の式は "<inline>"）
    method: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.path, self.name, self.method)


def has_end_anchor(pattern: str) -> bool:
    """文字クラスの外にある、エスケープされていない `$` を含むか。"""

    i, n, in_class = 0, len(pattern), False
    while i < n:
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":  # 先頭の `]` は文字
                j += 1
            i = j
            continue
        elif c == "$":
            return True
        i += 1
    return False


def _literal(
    node: ast.expr | None,
    strings: dict[str, str],
    resolve: Callable[[ast.expr], str | None] | None = None,
) -> str | None:
    """正規表現の文字列（f 文字列の差し込みは "X" に置き換える）。読めなければ None。

    resolve は、同じモジュールの文字列定数に無い名前と、属性で参照した定数（``consts.SHA``）を
    他のモジュールの文字列定数へ解決する（AL-100、I3）。
    """

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        return node.value.decode("latin-1")
    if isinstance(node, ast.JoinedStr):
        return "".join(
            v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else "X"
            for v in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _literal(node.left, strings, resolve)
        right = _literal(node.right, strings, resolve)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.Name) and node.id in strings:
        return strings[node.id]
    if isinstance(node, ast.Name | ast.Attribute) and resolve is not None:
        return resolve(node)
    return None


def _dotted(node: ast.expr) -> list[str] | None:
    """``a.b.c`` → ["a", "b", "c"]。名前と属性だけの式でなければ None。"""

    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return parts[::-1]


def _pairs(target: ast.expr, value: ast.expr) -> Iterator[tuple[ast.expr, ast.expr]]:
    """代入の (受け手, 値) の組。タプル・リストへの代入は要素ごとに分ける（AL-100、I3）。

    ``*rest`` を含む形・長さの違う形・値がタプル/リストの式でない形は分けない（見ない）。
    """

    if isinstance(target, ast.Tuple | ast.List):
        if (
            isinstance(value, ast.Tuple | ast.List)
            and len(value.elts) == len(target.elts)
            and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts))
        ):
            for t, v in zip(target.elts, value.elts, strict=True):
                yield from _pairs(t, v)
        return
    yield target, value


def _module_name(rel: Path) -> str:
    parts = list(rel.with_suffix("").parts)
    if "src" in parts:
        parts = parts[parts.index("src") + 1 :]
    elif parts and parts[0] == "scripts":
        parts = parts[1:]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


class _Module:
    def __init__(self, rel: Path, tree: ast.Module) -> None:
        self.rel = rel.as_posix()
        self.name = _module_name(rel)
        self.is_package = rel.name == "__init__.py"
        self.tree = tree
        self.re_aliases: set[str] = set()  # `import re` の名前
        self.re_funcs: dict[str, str] = {}  # `from re import match as m` → {"m": "match"}
        self.imported: dict[str, tuple[str, str]] = {}  # 名前 → (モジュール, 名前)
        self.module_aliases: dict[str, str] = {}  # 名前 → モジュール
        self.plain_imports: set[str] = set()  # `import a.b` で束縛される最上位の名前 "a"
        self.strings: dict[str, str] = {}
        self.anchored: set[str] = set()  # `$` を含む re.compile の名前（属性名を含む）
        self.pairs: list[tuple[ast.expr, ast.expr]] = []  # 代入の (受け手, 値)
        self.index: dict[str, _Module] = {}  # 走査の対象の全モジュール（scan が設定する）
        self._collect()

    def _absolute(self, node: ast.ImportFrom) -> str:
        if not node.level:
            return node.module or ""
        base = self.name.split(".")
        if not self.is_package:
            base = base[:-1]
        base = base[: len(base) - (node.level - 1)] if node.level > 1 else base
        return ".".join([*base, *([node.module] if node.module else [])])

    def is_re_compile(self, node: ast.expr) -> bool:
        if not isinstance(node, ast.Call):
            return False
        f = node.func
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
            return f.attr == "compile" and f.value.id in self.re_aliases
        return isinstance(f, ast.Name) and self.re_funcs.get(f.id) == "compile"

    def compiled_anchor(self, node: ast.expr) -> bool:
        assert isinstance(node, ast.Call)
        pat = self.literal(node.args[0]) if node.args else None
        return pat is not None and has_end_anchor(pat)

    def literal(self, node: ast.expr | None) -> str | None:
        return _literal(node, self.strings, self.resolve_string)

    def qualified(self, node: ast.expr) -> tuple[str, str] | None:
        """他のモジュールの名前の参照 → (定義したモジュール, 名前)。それ以外は None。"""

        parts = _dotted(node)
        if parts is None:
            return None
        head, rest = parts[0], parts[1:]
        if not rest:
            return self.imported.get(head)
        if head in self.module_aliases:
            full = [*self.module_aliases[head].split("."), *rest]
        elif head in self.plain_imports:
            full = parts
        else:
            return None
        return ".".join(full[:-1]), full[-1]

    def resolve_string(self, node: ast.expr) -> str | None:
        """他のモジュールの文字列定数（``from m import X`` の X・``m.X``・``a.b.X``）。"""

        q = self.qualified(node)
        if q is None or q[0] not in self.index:
            return None
        return self.index[q[0]].strings.get(q[1])

    def anchored_ref(self, node: ast.expr) -> str | None:
        """`$` を含む re.compile を指す参照なら、その名前（同じモジュール・他のモジュール）。"""

        if isinstance(node, ast.Name) and node.id in self.anchored:
            return node.id
        q = self.qualified(node)
        if q is not None and q[0] in self.index and q[1] in self.index[q[0]].anchored:
            return node.id if isinstance(node, ast.Name) else q[1]  # 名前はこのモジュールでの名前
        return None

    def _collect(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "re":
                        self.re_aliases.add(a.asname or "re")
                    elif a.asname:
                        self.module_aliases[a.asname] = a.name
                    else:
                        self.plain_imports.add(a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                mod = self._absolute(node)
                for a in node.names:
                    local = a.asname or a.name
                    if mod == "re":
                        self.re_funcs[local] = a.name
                    else:
                        self.imported[local] = (mod, a.name)
                        self.module_aliases[local] = f"{mod}.{a.name}"
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    self.pairs.extend(_pairs(t, node.value))
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                self.pairs.extend(_pairs(node.target, node.value))

    def propagate(self) -> bool:
        """文字列定数と `$` を含む re.compile の名前を 1 回ぶん広げる。増えたら True。

        他のモジュールの定数に依るので、scan が全モジュールで増えなくなるまで繰り返す。
        """

        changed = False
        for local, (mod, name) in self.imported.items():
            src = self.index.get(mod)
            if src is not None and local not in self.strings and name in src.strings:
                self.strings[local] = src.strings[name]
                changed = True
        for target, value in self.pairs:
            if isinstance(target, ast.Name) and target.id not in self.strings:
                if isinstance(value, ast.Constant) and isinstance(value.value, str | bytes):
                    lit = _literal(value, {})
                elif isinstance(value, ast.Name | ast.Attribute | ast.BinOp | ast.JoinedStr):
                    lit = self.literal(value)
                else:
                    lit = None
                if lit is not None:
                    self.strings[target.id] = lit
                    changed = True
            if isinstance(target, ast.Name):
                name = target.id
            elif isinstance(target, ast.Attribute):
                name = target.attr
            else:
                continue
            if name in self.anchored:
                continue
            compiled = self.is_re_compile(value) and self.compiled_anchor(value)
            if compiled or self.anchored_ref(value) is not None:
                self.anchored.add(name)
                changed = True
        return changed


def _sources(root: Path) -> list[Path]:
    out: list[Path] = []
    for d in SCAN_DIRS:
        base = root / d
        if base.is_dir():
            out += [
                p
                for p in sorted(base.rglob("*.py"))
                if not _SKIP_PARTS.intersection(p.relative_to(root).parts)
            ]
    return out


_MAX_ROUNDS = 100  # 定数の伝搬の繰り返しの上限（収まらなければ検査不能として失敗する）


def scan(root: Path) -> list[Finding]:
    modules = [
        _Module(p.relative_to(root), ast.parse(p.read_text(encoding="utf-8"), str(p)))
        for p in _sources(root)
    ]
    by_name = {m.name: m for m in modules}
    for m in modules:
        m.index = by_name
    for _ in range(_MAX_ROUNDS):
        changed = [m.propagate() for m in modules]
        if not any(changed):
            break
    else:
        raise AssertionError("constant propagation did not settle")  # 検査不能を合格にしない

    findings: list[Finding] = []
    for m in modules:
        for node in ast.walk(m.tree):
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            # re.match(p, …) / re.search(p, …) / from re import match
            method = None
            if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
                if f.value.id in m.re_aliases and f.attr in _METHODS:
                    method = f.attr
            elif isinstance(f, ast.Name) and m.re_funcs.get(f.id) in _METHODS:
                method = m.re_funcs[f.id]
            if method is not None:
                arg = node.args[0] if node.args else None
                lit = m.literal(arg)
                ref = None if arg is None else m.anchored_ref(arg)
                if lit is not None and has_end_anchor(lit):
                    if isinstance(arg, ast.Name):
                        name = arg.id
                    elif isinstance(arg, ast.Attribute):
                        name = arg.attr
                    else:
                        name = "<inline>"
                    findings.append(Finding(m.rel, node.lineno, name, method))
                elif ref is not None:
                    findings.append(Finding(m.rel, node.lineno, ref, method))
                elif arg is not None and m.is_re_compile(arg) and m.compiled_anchor(arg):
                    findings.append(Finding(m.rel, node.lineno, "<inline>", method))
                continue
            # X.match(…) / X.search(…)
            if not isinstance(f, ast.Attribute) or f.attr not in _METHODS:
                continue
            recv = f.value
            hit: str | None = None
            if m.is_re_compile(recv) and m.compiled_anchor(recv):
                hit = "<inline>"
            elif isinstance(recv, ast.Name):
                if recv.id in m.re_aliases:
                    continue
                hit = m.anchored_ref(recv)
            elif isinstance(recv, ast.Attribute):
                hit = m.anchored_ref(recv)
                base = recv.value
                aliased = isinstance(base, ast.Name) and base.id in m.module_aliases
                if hit is None and not aliased and recv.attr in m.anchored:
                    hit = recv.attr  # self.X / cls.X / Class.X
            if hit is not None:
                findings.append(Finding(m.rel, node.lineno, hit, f.attr))
    return findings


# -- 検査器そのものの試験（固定の合成ソース） ------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "want"),
    [
        (r"^[0-9a-f]{40}$", True),
        (r"^a$|^b$", True),
        (r"(?:;(?P<m>.*))?$", True),
        (r"[0-9a-f]{40}", False),
        (r"abc\Z", False),
        (r"price \$5", False),
        (r"[$]", False),
        (r"[^$]+", False),
        (r"[]$]", False),
        (r"[\]$]x", False),
        (r"\\$", True),  # エスケープされた `\` の後の `$` は錨
    ],
)
def test_has_end_anchor(pattern: str, want: bool) -> None:
    assert has_end_anchor(pattern) is want


_SYNTH_BAD = {
    "packages/p/src/pkg/a.py": (
        "import re\n"
        "from typing import Final\n"
        'A = re.compile(r"^[0-9a-f]{40}$")\n'
        'B: Final = re.compile(rf"^x{{1,{3}}}$")\n'
        'S = r"^y$"\n'
        "class K:\n"
        '    C = re.compile(r"^c$")\n'
        "    def f(self, v):\n"
        "        return self.C.match(v)\n"
        "def g(v):\n"
        "    A.match(v)\n"
        "    B.search(v)\n"
        '    re.match(r"^z$", v)\n'
        "    re.search(S, v)\n"
        "    re.match(A, v)\n"
        '    re.compile("^w$").match(v)\n'
    ),
    "packages/p/src/pkg/b.py": (
        "from re import match as m\n"
        "from .a import A\n"
        "from pkg import a as amod\n"
        "def h(v):\n"
        "    A.match(v)\n"
        "    amod.B.match(v)\n"
        '    m("^q$", v)\n'
    ),
    "scripts/s.py": 'import re as regex\nX = regex.compile(b"^k$")\nX.match(b"k")\n',
}

_SYNTH_OK = {
    "packages/p/src/pkg/c.py": (
        "import re\n"
        'A = re.compile(r"^[0-9a-f]{40}$")\n'
        'D = re.compile(r"[0-9a-f]{40}")\n'
        'E = re.compile(r"abc\\Z")\n'
        'L = re.compile(r"^x (.*)$", re.MULTILINE)\n'
        "def g(v, other, bo):\n"
        "    A.fullmatch(v)\n"
        "    D.match(v)\n"
        "    E.match(v)\n"
        "    L.findall(v)\n"
        '    re.fullmatch(r"^z$", v)\n'
        "    other.match(v)\n"
        "    bo.match(v, v)\n"
        '    re.match(r"\\$5", v)\n'
    ),
    "packages/p/src/pkg/tests/t.py": 'import re\nre.match(r"^z$", "z")\n',
}


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def test_scanner_detects_synthetic_validators(tmp_path: Path) -> None:
    _write(tmp_path, _SYNTH_BAD)
    got = {(f.path, f.line, f.name, f.method) for f in scan(tmp_path)}
    a, b, s = "packages/p/src/pkg/a.py", "packages/p/src/pkg/b.py", "scripts/s.py"
    assert got == {
        (a, 9, "C", "match"),
        (a, 11, "A", "match"),
        (a, 12, "B", "search"),
        (a, 13, "<inline>", "match"),
        (a, 14, "S", "search"),
        (a, 15, "A", "match"),
        (a, 16, "<inline>", "match"),
        (b, 5, "A", "match"),
        (b, 6, "B", "match"),
        (b, 7, "<inline>", "match"),
        (s, 3, "X", "match"),
    }


def test_scanner_ignores_fullmatch_unanchored_and_tests(tmp_path: Path) -> None:
    _write(tmp_path, _SYNTH_OK)
    assert scan(tmp_path) == []


# AL-100（AL-094 I3）: タプルへの代入と、他のモジュールで定義した文字列・正規表現
_SYNTH_BAD_AL100 = {
    "packages/q/src/qpkg/__init__.py": "",
    "packages/q/src/qpkg/consts.py": (
        'SHA = r"^[0-9a-f]{40}$"\n'
        'P1, P2 = r"^p$", "plain"\n'
        'IMPLICIT = ("^a" "b$")\n'
        'JOINED = "^j" + SHA\n'
    ),
    "packages/q/src/qpkg/reexport.py": "from .consts import SHA as S2\n",
    "packages/q/src/qpkg/use.py": (
        "import re\n"
        "import qpkg.consts\n"
        "import qpkg.consts as cm\n"
        "from . import consts\n"
        "from .consts import SHA, P1, IMPLICIT\n"
        "from .reexport import S2\n"
        'A, B = re.compile(r"^a$"), re.compile("x")\n'
        "C = re.compile(SHA)\n"
        "D = re.compile(consts.SHA)\n"
        "(E, (F, G)) = (re.compile(P1), (re.compile(cm.SHA), 1))\n"
        "[H, I] = [re.compile(consts.JOINED), re.compile(S2)]\n"
        "def v(x):\n"
        "    A.match(x)\n"
        "    B.match(x)\n"
        "    C.match(x)\n"
        "    D.search(x)\n"
        "    E.match(x)\n"
        "    F.match(x)\n"
        "    H.match(x)\n"
        "    I.match(x)\n"
        "    re.match(SHA, x)\n"
        "    re.search(consts.SHA, x)\n"
        "    re.match(qpkg.consts.SHA, x)\n"
        "    re.match(cm.P1, x)\n"
        "    re.match(consts.P2, x)\n"
        "    re.compile(consts.SHA).match(x)\n"
        "    re.match(IMPLICIT, x)\n"
        "    re.match(S2, x)\n"
        "    re.match(consts.IMPLICIT, x)\n"
    ),
    "packages/q/src/qpkg/use2.py": (
        "import re\n"
        "from .use import C\n"
        "from qpkg import use\n"
        "def w(x):\n"
        "    re.match(C, x)\n"
        "    re.search(use.D, x)\n"
        "    use.E.match(x)\n"
        "    use.G.match(x)\n"
    ),
}


def test_scanner_detects_tuple_and_cross_module_patterns(tmp_path: Path) -> None:
    _write(tmp_path, _SYNTH_BAD_AL100)
    got = {(f.path, f.line, f.name, f.method) for f in scan(tmp_path)}
    u, w = "packages/q/src/qpkg/use.py", "packages/q/src/qpkg/use2.py"
    assert got == {
        (u, 13, "A", "match"),
        (u, 15, "C", "match"),
        (u, 16, "D", "search"),
        (u, 17, "E", "match"),
        (u, 18, "F", "match"),
        (u, 19, "H", "match"),
        (u, 20, "I", "match"),
        (u, 21, "SHA", "match"),
        (u, 22, "SHA", "search"),
        (u, 23, "SHA", "match"),
        (u, 24, "P1", "match"),
        (u, 26, "<inline>", "match"),
        (u, 27, "IMPLICIT", "match"),
        (u, 28, "S2", "match"),
        (u, 29, "IMPLICIT", "match"),
        (w, 5, "C", "match"),
        (w, 6, "D", "search"),
        (w, 7, "E", "match"),
    }


_SYNTH_OK_AL100 = {
    "packages/q/src/qpkg/__init__.py": "",
    "packages/q/src/qpkg/consts.py": 'PLAIN = r"[0-9a-f]{40}"\nA, *REST = r"^a$", "b"\n',
    "packages/q/src/qpkg/use.py": (
        "import re\n"
        "from . import consts\n"
        "from .consts import PLAIN\n"
        'X, Y = re.compile(PLAIN), re.compile(r"^y\\Z")\n'
        "def v(x, other):\n"
        "    X.match(x)\n"
        "    Y.match(x)\n"
        "    re.match(consts.PLAIN, x)\n"
        "    re.match(consts.MISSING, x)\n"
        "    re.match(other.SHA, x)\n"
        "    re.fullmatch(consts.A, x)\n"
    ),
}


def test_scanner_extension_has_no_false_positive_on_safe_forms(tmp_path: Path) -> None:
    _write(tmp_path, _SYNTH_OK_AL100)
    assert scan(tmp_path) == []


# -- リポジトリ全体 -------------------------------------------------------------------------


def test_scan_covers_the_source_tree() -> None:
    files = {p.relative_to(ROOT).as_posix() for p in _sources(ROOT)}
    # 対象が空・一部だけになっていない（検査不能を合格にしない）
    assert len(files) >= 100
    for must in (
        "apps/api/src/aegis_api/gitsafe.py",
        "packages/core/src/aegis_core/publishing.py",
        "packages/adapters/src/aegis_adapters/model_remote.py",
        "scripts/ai_audit_bench.py",
    ):
        assert must in files
    assert not any("/tests/" in f or f.startswith("tests/") for f in files)


def test_no_match_or_search_with_dollar_anchored_pattern() -> None:
    findings = scan(ROOT)
    unexpected = [f for f in findings if f.key not in ALLOWED]
    assert unexpected == [], (
        "`$` は末尾の改行の直前にも一致する。fullmatch（または `\\Z`）を使うこと: "
        + ", ".join(f"{f.path}:{f.line} {f.name}.{f.method}" for f in unexpected)
    )
    stale = set(ALLOWED) - {f.key for f in findings}
    assert stale == set(), f"使われていない許可リストの項目: {sorted(stale)}"


def test_allowlist_entries_state_a_reason() -> None:
    for key, reason in ALLOWED.items():
        assert len(reason.strip()) >= 20, key
