"""AL-083: `match` / `search` と `$` を組み合わせた入力検査が増えないことを固定する。

Python の `re` では `$`（MULTILINE なしでも）が末尾の改行の直前に一致するため、`^…$` を
`match` / `search` で使う検査は `"value\\n"` を受け付ける。製品とスクリプト（apps/・
packages/・scripts/。試験は除く）のソースを `ast` で読み（実行しない）、次を見つけたら失敗する:

- `re.match(p, …)` / `re.search(p, …)`（`from re import match` 等も）で、`p` が `$` を含む
  文字列リテラル、同じモジュールの文字列定数、または `$` を含む `re.compile(…)` の名前のもの
- `X.match(…)` / `X.search(…)` で、`X` が `$` を含む `re.compile(…)` のもの。`X` は
  同じモジュールの名前・`self.X` / `cls.X` 等の属性名・`from m import X` /
  `import m as a; a.X` の他モジュールの名前・その場の `re.compile(…)` を解決する

`$` は文字クラスの外にあり、`\\` でエスケープされていないものだけを数える（`\\$`・`[$]` は
対象外）。`\\Z` と `fullmatch` は対象外。例外は理由付きの許可リスト（`ALLOWED`）に限り、
使われなくなった項目も失敗にする。解決できない受け手（容器から取り出した正規表現・引数で
渡された正規表現）は見ない（既知の制限。証跡に記録）。
"""

from __future__ import annotations

import ast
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


def _literal(node: ast.expr | None, strings: dict[str, str]) -> str | None:
    """正規表現の文字列（f 文字列の差し込みは "X" に置き換える）。読めなければ None。"""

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
        left, right = _literal(node.left, strings), _literal(node.right, strings)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.Name):
        return strings.get(node.id)
    return None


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
        self.strings: dict[str, str] = {}
        self.anchored: set[str] = set()  # `$` を含む re.compile の名前（属性名を含む）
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
        pat = _literal(node.args[0], self.strings) if node.args else None
        return pat is not None and has_end_anchor(pat)

    def _collect(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "re":
                        self.re_aliases.add(a.asname or "re")
                    elif a.asname:
                        self.module_aliases[a.asname] = a.name
            elif isinstance(node, ast.ImportFrom):
                mod = self._absolute(node)
                for a in node.names:
                    local = a.asname or a.name
                    if mod == "re":
                        self.re_funcs[local] = a.name
                    else:
                        self.imported[local] = (mod, a.name)
                        self.module_aliases[local] = f"{mod}.{a.name}"
        assigns: list[tuple[list[ast.expr], ast.expr]] = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign):
                assigns.append((node.targets, node.value))
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                assigns.append(([node.target], node.value))
        for targets, value in assigns:  # 文字列定数（re.compile の引数に名前で渡す形のため先に）
            if isinstance(value, ast.Constant) and isinstance(value.value, (str, bytes)):
                for t in targets:
                    if isinstance(t, ast.Name):
                        lit = _literal(value, {})
                        if lit is not None:
                            self.strings[t.id] = lit
        for targets, value in assigns:
            if self.is_re_compile(value) and self.compiled_anchor(value):
                for t in targets:
                    if isinstance(t, ast.Name):
                        self.anchored.add(t.id)
                    elif isinstance(t, ast.Attribute):
                        self.anchored.add(t.attr)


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


def scan(root: Path) -> list[Finding]:
    modules = [
        _Module(p.relative_to(root), ast.parse(p.read_text(encoding="utf-8"), str(p)))
        for p in _sources(root)
    ]
    by_name = {m.name: m for m in modules}

    def anchored_elsewhere(qualified: str) -> bool:
        mod, _, name = qualified.rpartition(".")
        return mod in by_name and name in by_name[mod].anchored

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
                lit = _literal(arg, m.strings)
                if lit is not None and has_end_anchor(lit):
                    name = arg.id if isinstance(arg, ast.Name) else "<inline>"
                    findings.append(Finding(m.rel, node.lineno, name, method))
                elif isinstance(arg, ast.Name) and arg.id in m.anchored:
                    findings.append(Finding(m.rel, node.lineno, arg.id, method))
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
                if recv.id in m.imported:
                    mod, name = m.imported[recv.id]
                    if anchored_elsewhere(f"{mod}.{name}"):
                        hit = recv.id
                elif recv.id in m.anchored:
                    hit = recv.id
            elif isinstance(recv, ast.Attribute):
                base = recv.value
                if isinstance(base, ast.Name) and base.id in m.module_aliases:
                    if anchored_elsewhere(f"{m.module_aliases[base.id]}.{recv.attr}"):
                        hit = recv.attr
                elif recv.attr in m.anchored:  # self.X / cls.X / Class.X
                    hit = recv.attr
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
