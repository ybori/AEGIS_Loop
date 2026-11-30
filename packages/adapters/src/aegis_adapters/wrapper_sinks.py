"""ラッパー関数の推定とシンク規則の生成（ADR-018 / 関数をまたぐ追跡の近似）。

Semgrep CE の解析は関数・ファイルの内側に閉じるため、`def run_cmd(cmd): return os.popen(cmd)`
のような「引数をそのまま危険な呼び出しへ渡す関数（ラッパー）」を別ファイルから呼ぶ箇所
（例: DVGA ``helpers.run_cmd(f"curl {url}")``）を見つけられない。本モジュールは 2 段で補う。

1. **解析（隔離コンテナ内で実行）**: ``python3 -I -B wrapper_sinks.py /input`` として、
   スナップショットの ``*.py`` を ``ast`` で構文解析だけする（対象コードを import・実行しない）。
   引数が加工なし（連結・f-string・format・str() のみ）で既知のシンクへ届く関数をラッパーとみなし、
   ラッパーを呼ぶ関数も同じ規則で固定点まで（深さ上限あり）たどる。結果（ラッパーと呼び出し箇所の
   名前・位置）を JSON で標準出力へ書く。標準ライブラリのみを使い、Python 3.12 でも動く。
2. **規則生成（ホスト側）**: 1 の JSON はコンテナ出力＝信頼しない入力として扱う。
   識別子・パス・クラス名を厳格な正規表現と上限で検証し、合格したものだけで Semgrep 規則を
   組み立て、JSON（YAML の部分集合）で書き出す。対象由来の文字列が規則の構造に入る余地を作らない。
   規則 id はクラスごとに固定（``aegis.python.wrapped-sink.<class>``）で、関数名は id に入れない。

保守的な近似: 引数を他の関数呼び出し（``shlex.quote`` など）に通した値、属性・添字、
関数内で再代入される引数は「加工あり」として追跡しない。メソッドは同じクラス内の ``self.m()``
呼び出しだけを対象にする。決定的（ファイル・関数を名前順に処理）で、件数・サイズ・深さに上限がある。
"""

from __future__ import annotations

import ast
import json
import keyword
import os
import re
import sys
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

FORMAT_VERSION = 1

# --- 上限（決定的・有界） --------------------------------------------------------------
MAX_FILES = 20_000
MAX_FILE_BYTES = 1_000_000  # Semgrep の --max-target-bytes 既定と同じ
MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_DEPTH = 3  # ラッパーの入れ子の深さ（直接シンクを呼ぶ関数 = 1）
MAX_WRAPPERS = 2_000
MAX_CALL_SITES = 5_000
MAX_RULES = 1_000
MAX_ARG_INDEX = 15
MAX_FORM_PARTS = 6

# --- シンクのクラス ---------------------------------------------------------------------
# クラス → (生成規則の重大度, 説明用の一文)。規則 id は aegis.python.wrapped-sink.<class>。
SINK_CLASSES: dict[str, tuple[str, str]] = {
    "command": ("ERROR", "value passed to a function that runs it in a shell"),
    "code-eval": ("ERROR", "value passed to a function that evaluates it as code"),
}
RULE_ID_PREFIX = "aegis.python.wrapped-sink."


@dataclass(frozen=True)
class BaseSink:
    cls: str
    keywords: tuple[str, ...]  # 第 1 引数をキーワードで渡すときの名前
    needs_shell_true: bool = False


# 既知の危険な呼び出し（完全修飾名）。第 1 引数が危険な値の位置。
BASE_SINKS: dict[str, BaseSink] = {
    "os.system": BaseSink("command", ("command",)),
    "os.popen": BaseSink("command", ("cmd",)),
    "subprocess.getoutput": BaseSink("command", ("cmd",)),
    "subprocess.getstatusoutput": BaseSink("command", ("cmd",)),
    "subprocess.call": BaseSink("command", ("args",), needs_shell_true=True),
    "subprocess.run": BaseSink("command", ("args",), needs_shell_true=True),
    "subprocess.Popen": BaseSink("command", ("args",), needs_shell_true=True),
    "subprocess.check_call": BaseSink("command", ("args",), needs_shell_true=True),
    "subprocess.check_output": BaseSink("command", ("args",), needs_shell_true=True),
    "eval": BaseSink("code-eval", ("source",)),
    "exec": BaseSink("code-eval", ("source",)),
}

# 値を加工せずに通すとみなす呼び出し（これ以外の呼び出しは加工ありとして追跡を切る）
_PASS_THROUGH_CALLS = frozenset({"str"})


# =====================================================================================
# 1. 解析（コンテナ内。標準ライブラリのみ）
# =====================================================================================


def module_name(rel_path: str) -> str | None:
    """スナップショット相対パス → ドット区切りのモジュール名。

    識別子でないディレクトリ（例 ``Lab-1/``）より上は import できないので切り捨て、
    それより下の部分だけを名前にする（スクリプトとして直接起動されるアプリを想定）。
    ファイル名自体が識別子でなければ None。
    """

    if not rel_path.endswith(".py"):
        return None
    parts = rel_path[: -len(".py")].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts or not _is_identifier(parts[-1]):
        return None
    keep: list[str] = []
    for part in reversed(parts):
        if not _is_identifier(part):
            break
        keep.append(part)
    return ".".join(reversed(keep))


def _is_identifier(name: str) -> bool:
    return name.isidentifier() and name.isascii() and not keyword.iskeyword(name)


@dataclass(frozen=True)
class Param:
    index: int
    name: str


@dataclass
class FunctionInfo:
    path: str
    qualname: str  # "f" または "Cls.m"
    node: ast.FunctionDef | ast.AsyncFunctionDef
    params: tuple[Param, ...]
    class_name: str | None


@dataclass
class ModuleInfo:
    path: str
    name: str
    package: str
    tree: ast.Module
    bindings: dict[str, tuple[str, ...]] = field(default_factory=dict)
    functions: dict[str, FunctionInfo] = field(default_factory=dict)


class ModuleIndex:
    """解析対象のモジュール（パスが鍵）と、ドット名・その後方部分からの索引。"""

    def __init__(self, modules: Sequence[ModuleInfo]) -> None:
        self.by_path: dict[str, ModuleInfo] = {m.path: m for m in modules}
        self._by_name: dict[str, list[ModuleInfo]] = {}
        for m in sorted(modules, key=lambda m: m.path):
            if not m.name:
                continue  # import できない名前のスクリプト（同じファイル内の呼び出しだけ解析）
            parts = m.name.split(".")
            for i in range(len(parts)):
                self._by_name.setdefault(".".join(parts[i:]), []).append(m)

    def find(self, name: str, importer: ModuleInfo) -> ModuleInfo | None:
        """名前を解決する。完全一致を優先し、なければ後方一致。曖昧なら近いもの 1 つだけ採る。"""

        cands = self._by_name.get(name, [])
        exact = [m for m in cands if m.name == name]
        pool = exact or cands
        if len(pool) == 1:
            return pool[0]
        if not pool:
            return None
        here = importer.path.rpartition("/")[0]
        same_dir = [m for m in pool if m.path.rpartition("/")[0] == here]
        if len(same_dir) == 1:
            return same_dir[0]
        top = importer.path.split("/")[0]
        same_top = [m for m in pool if m.path.split("/")[0] == top]
        if len(same_top) == 1:
            return same_top[0]
        return None


def _params_of(node: ast.FunctionDef | ast.AsyncFunctionDef, is_method: bool) -> tuple[Param, ...]:
    args = [*node.args.posonlyargs, *node.args.args]
    decorators = {d.id for d in node.decorator_list if isinstance(d, ast.Name)}
    if is_method and "staticmethod" not in decorators and args:
        args = args[1:]  # self / cls
    return tuple(Param(i, a.arg) for i, a in enumerate(args))


def _collect_bindings(mod: ModuleInfo, modules: ModuleIndex) -> None:
    """import・関数定義から「名前 → 何を指すか」を作る（モジュール全体で 1 つの近似）。

    ("module", "a.b") / ("symbol", "a.b", "name") / ("local", "qualname")
    """

    for node in sorted(_walk(mod.tree), key=lambda n: (getattr(n, "lineno", 0), type(n).__name__)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    mod.bindings[alias.asname] = ("module", alias.name)
                else:
                    top = alias.name.split(".")[0]
                    mod.bindings[top] = ("module", top)
        elif isinstance(node, ast.ImportFrom):
            base = _resolve_from(mod, node.module, node.level)
            if base is None:
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                sub = f"{base}.{alias.name}"
                if modules.find(sub, mod) is not None:
                    mod.bindings[local] = ("module", sub)
                else:
                    mod.bindings[local] = ("symbol", base, alias.name)
    for qual in mod.functions:
        if "." not in qual:
            mod.bindings[qual] = ("local", qual)


def _resolve_from(mod: ModuleInfo, name: str | None, level: int) -> str | None:
    if level == 0:
        return name
    parts = mod.package.split(".") if mod.package else []
    up = level - 1
    if up > len(parts):
        return None
    base_parts = parts[: len(parts) - up] if up else parts
    if name:
        base_parts = [*base_parts, *name.split(".")]
    return ".".join(base_parts) if base_parts else None


def _walk(node: ast.AST) -> Iterator[ast.AST]:
    yield from ast.walk(node)


def _body_nodes(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[ast.AST]:
    """関数本体のノード（入れ子の関数・クラス・lambda の中は除く）。"""

    stack: list[ast.AST] = list(reversed(fn.body))
    while stack:
        node = stack.pop()
        yield node
        for child in reversed(list(ast.iter_child_nodes(node))):
            if isinstance(
                child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda
            ):
                continue
            stack.append(child)


def _dotted(expr: ast.expr) -> list[str] | None:
    parts: list[str] = []
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if isinstance(expr, ast.Name):
        parts.append(expr.id)
        return list(reversed(parts))
    return None


@dataclass(frozen=True)
class Target:
    """呼び出し先: 既知シンク（qualified 名）か、解析対象内の関数（ファイルパス, qualname）。"""

    kind: str  # "base" | "func"
    name: str
    module: str = ""


def _resolve_call(
    call: ast.Call,
    mod: ModuleInfo,
    modules: ModuleIndex,
    class_name: str | None,
) -> Target | None:
    parts = _dotted(call.func)
    if not parts:
        return None
    head, rest = parts[0], parts[1:]
    if head == "self" and class_name is not None and len(rest) == 1:
        qual = f"{class_name}.{rest[0]}"
        if qual in mod.functions:
            return Target("func", qual, mod.path)
        return None
    binding = mod.bindings.get(head)
    if binding is None:
        if not rest and head in BASE_SINKS:
            return Target("base", head)  # builtins (eval/exec)
        return None
    if binding[0] == "local":
        return Target("func", binding[1], mod.path) if not rest else None
    if binding[0] == "symbol":
        _, base, sym = binding
        dotted = ".".join([base, sym, *rest])
    else:
        dotted = ".".join([binding[1], *rest])
    if dotted in BASE_SINKS:
        return Target("base", dotted)
    # 最長のモジュール接頭辞 + 関数名（モジュール直下の関数のみ）
    names = dotted.split(".")
    if len(names) >= 2:
        target_mod = modules.find(".".join(names[:-1]), mod)
        if target_mod is not None and names[-1] in target_mod.functions:
            return Target("func", names[-1], target_mod.path)
    return None


def _is_shell_true(call: ast.Call) -> bool:
    return any(
        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in call.keywords
    )


def _arg_for(call: ast.Call, index: int, names: Sequence[str]) -> ast.expr | None:
    positional = call.args
    if any(isinstance(a, ast.Starred) for a in positional[: index + 1]):
        return None
    if index < len(positional):
        return positional[index]
    for kw in call.keywords:
        if kw.arg is not None and kw.arg in names:
            return kw.value
    return None


def _derives(expr: ast.expr | None, tainted: frozenset[str]) -> bool:
    """expr が tainted の名前を加工なし（連結・整形のみ）で含むか。"""

    if expr is None:
        return False
    if isinstance(expr, ast.Name):
        return expr.id in tainted
    if isinstance(expr, ast.JoinedStr):
        return any(
            isinstance(v, ast.FormattedValue) and _derives(v.value, tainted) for v in expr.values
        )
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add | ast.Mod):
        return _derives(expr.left, tainted) or _derives(expr.right, tainted)
    if isinstance(expr, ast.Tuple | ast.List):
        return any(_derives(e, tainted) for e in expr.elts)
    if isinstance(expr, ast.Call):
        func = expr.func
        if isinstance(func, ast.Name) and func.id in _PASS_THROUGH_CALLS and len(expr.args) == 1:
            return _derives(expr.args[0], tainted)
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Constant)
            and isinstance(func.value.value, str)
            and func.attr in ("format", "join")
        ):
            return any(_derives(a, tainted) for a in expr.args) or any(
                _derives(k.value, tainted) for k in expr.keywords
            )
    return False


def _assigned_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, int]:
    counts: dict[str, int] = {}
    for node in _body_nodes(fn):
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, ast.AugAssign | ast.AnnAssign):
            targets = [node.target]
        elif isinstance(node, ast.For | ast.AsyncFor | ast.With | ast.AsyncWith):
            targets = (
                [node.target]
                if isinstance(node, ast.For | ast.AsyncFor)
                else [i.optional_vars for i in node.items if i.optional_vars is not None]
            )
        elif isinstance(node, ast.NamedExpr):
            targets = [node.target]
        for t in targets:
            for n in ast.walk(t):
                if isinstance(n, ast.Name):
                    counts[n.id] = counts.get(n.id, 0) + 1
    return counts


def _local_taint(fn: FunctionInfo) -> dict[str, frozenset[int]]:
    """関数内で「引数 i を加工なしで含む」名前 → 由来する引数 index の集合。

    再代入される引数は除外。1 回だけ代入されるローカル変数は代入式から伝播する（流れ非依存）。
    """

    counts = _assigned_names(fn.node)
    origin: dict[str, set[int]] = {
        p.name: {p.index} for p in fn.params if counts.get(p.name, 0) == 0
    }
    assigns = [
        n
        for n in _body_nodes(fn.node)
        if isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name)
        and counts.get(n.targets[0].id, 0) == 1
        and n.targets[0].id not in {p.name for p in fn.params}
    ]
    changed = True
    rounds = 0
    while changed and rounds < 10:
        changed = False
        rounds += 1
        for a in assigns:
            target = a.targets[0]
            assert isinstance(target, ast.Name)  # noqa: S101 - 上の絞り込みで保証
            for name, idx in list(origin.items()):
                if _derives(a.value, frozenset({name})):
                    cur = origin.setdefault(target.id, set())
                    if not idx <= cur:
                        cur |= idx
                        changed = True
    return {k: frozenset(v) for k, v in origin.items()}


@dataclass(frozen=True)
class WrapperParam:
    cls: str
    index: int
    name: str
    depth: int


def _sink_params(
    fn: FunctionInfo,
    mod: ModuleInfo,
    modules: ModuleIndex,
    wrappers: Mapping[tuple[str, str], frozenset[WrapperParam]],
) -> set[tuple[str, int, int]]:
    """fn の引数のうちシンク（既知 or 既知ラッパー）へ加工なしで届くもの: (class, index, depth)。"""

    origin = _local_taint(fn)
    if not origin:
        return set()
    found: set[tuple[str, int, int]] = set()
    for node in _body_nodes(fn.node):
        if not isinstance(node, ast.Call):
            continue
        target = _resolve_call(node, mod, modules, fn.class_name)
        if target is None:
            continue
        checks: list[tuple[str, ast.expr | None, int]] = []
        if target.kind == "base":
            sink = BASE_SINKS[target.name]
            if sink.needs_shell_true and not _is_shell_true(node):
                continue
            checks.append((sink.cls, _arg_for(node, 0, sink.keywords), 1))
        else:
            for wp in wrappers.get((target.module, target.name), frozenset()):
                checks.append((wp.cls, _arg_for(node, wp.index, (wp.name,)), wp.depth + 1))
        for cls, arg, depth in checks:
            if arg is None or depth > MAX_DEPTH:
                continue
            for name, idx in origin.items():
                if _derives(arg, frozenset({name})):
                    for i in idx:
                        found.add((cls, i, depth))
    return found


def _iter_py_files(root: Path) -> Iterator[tuple[str, Path]]:
    """root 配下の通常ファイル *.py を相対パスの名前順で返す（シンボリックリンクはたどらない）。"""

    entries: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        base = Path(dirpath)
        for fname in sorted(filenames):
            if not fname.endswith(".py"):
                continue
            p = base / fname
            if p.is_symlink() or not p.is_file():
                continue
            entries.append((p.relative_to(root).as_posix(), p))
    entries.sort()
    yield from entries


@dataclass
class AnalysisResult:
    files_parsed: int = 0
    files_skipped: int = 0
    truncated: list[str] = field(default_factory=list)
    wrappers: list[dict[str, Any]] = field(default_factory=list)
    call_sites: list[dict[str, Any]] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "format": FORMAT_VERSION,
            "files_parsed": self.files_parsed,
            "files_skipped": self.files_skipped,
            "truncated": sorted(set(self.truncated)),
            "wrappers": self.wrappers,
            "call_sites": self.call_sites,
        }


def _load_modules(root: Path, res: AnalysisResult) -> ModuleIndex:
    modules: list[ModuleInfo] = []
    total = 0
    for count, (rel, path) in enumerate(_iter_py_files(root)):
        if count >= MAX_FILES:
            res.truncated.append("file_limit")
            break
        if not rel.endswith(".py"):
            continue
        name = module_name(rel) or ""
        try:
            size = path.stat().st_size
        except OSError:
            res.files_skipped += 1
            continue
        if size > MAX_FILE_BYTES:
            res.files_skipped += 1
            continue
        total += size
        if total > MAX_TOTAL_BYTES:
            res.truncated.append("byte_limit")
            break
        try:
            source = path.read_bytes()
            tree = ast.parse(source, filename=rel)
        except (SyntaxError, ValueError, RecursionError, OSError, UnicodeDecodeError):
            res.files_skipped += 1
            continue
        res.files_parsed += 1
        if name:
            package = name if rel.endswith("__init__.py") else name.rpartition(".")[0]
        else:
            package = module_name(rel.rpartition("/")[0] + "/__init__.py") or ""
        mod = ModuleInfo(path=rel, name=name, package=package, tree=tree)
        for node in tree.body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                mod.functions[node.name] = FunctionInfo(
                    rel, node.name, node, _params_of(node, False), None
                )
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                        qual = f"{node.name}.{item.name}"
                        mod.functions[qual] = FunctionInfo(
                            rel, qual, item, _params_of(item, True), node.name
                        )
        modules.append(mod)
    return ModuleIndex(modules)


def _call_form(call: ast.Call) -> str | None:
    parts = _dotted(call.func)
    if not parts or len(parts) > MAX_FORM_PARTS:
        return None
    return ".".join(parts)


def _enclosing_class(tree: ast.Module) -> dict[int, str]:
    """Call ノード id → 直近のクラス名（モジュール直下のクラスのメソッド内のみ）。"""

    out: dict[int, str] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                    for sub in ast.walk(item):
                        if isinstance(sub, ast.Call):
                            out[id(sub)] = node.name
    return out


def analyze(root: Path) -> AnalysisResult:
    """スナップショット root を解析し、ラッパーと呼び出し箇所を返す（構文解析のみ）。"""

    res = AnalysisResult()
    modules = _load_modules(root, res)
    for mod in modules.by_path.values():
        _collect_bindings(mod, modules)

    wrappers: dict[tuple[str, str], frozenset[WrapperParam]] = {}
    funcs = sorted(
        ((m.path, q, f) for m in modules.by_path.values() for q, f in m.functions.items()),
        key=lambda t: (t[0], t[1]),
    )
    for _ in range(MAX_DEPTH):
        updated: dict[tuple[str, str], frozenset[WrapperParam]] = dict(wrappers)
        for mname, qual, fn in funcs:
            found = _sink_params(fn, modules.by_path[mname], modules, wrappers)
            if not found:
                continue
            params = {p.index: p.name for p in fn.params}
            best: dict[tuple[str, int], int] = {}
            for cls, idx, depth in found:
                key = (cls, idx)
                best[key] = min(depth, best.get(key, depth))
            entry = frozenset(
                WrapperParam(cls, idx, params[idx], depth) for (cls, idx), depth in best.items()
            )
            merged = _merge(updated.get((mname, qual), frozenset()), entry)
            updated[(mname, qual)] = merged
        if updated == wrappers:
            break
        wrappers = updated
        if len(wrappers) > MAX_WRAPPERS:
            res.truncated.append("wrapper_limit")
            break

    for (mname, qual), wps in sorted(wrappers.items()):
        for wp in sorted(wps, key=lambda w: (w.cls, w.index)):
            res.wrappers.append(
                {
                    "path": mname,
                    "qualname": qual,
                    "class": wp.cls,
                    "arg_index": wp.index,
                    "arg_name": wp.name,
                    "depth": wp.depth,
                }
            )

    seen: set[tuple[str, str, str, str | None, int, str]] = set()
    for mname in sorted(modules.by_path):
        mod = modules.by_path[mname]
        classes = _enclosing_class(mod.tree)
        calls = [n for n in ast.walk(mod.tree) if isinstance(n, ast.Call)]
        for call in sorted(calls, key=lambda c: (c.lineno, c.col_offset)):
            scope = classes.get(id(call))
            target = _resolve_call(call, mod, modules, scope)
            if target is None or target.kind != "func":
                continue
            site_wps = wrappers.get((target.module, target.name))
            if not site_wps:
                continue
            form = _call_form(call)
            if form is None:
                continue
            class_scope = scope if form.startswith("self.") else None
            for wp in sorted(site_wps, key=lambda w: (w.cls, w.index)):
                site_key = (mod.path, wp.cls, form, class_scope, wp.index, wp.name)
                if site_key in seen:
                    continue
                seen.add(site_key)
                if len(res.call_sites) >= MAX_CALL_SITES:
                    res.truncated.append("call_site_limit")
                    break
                res.call_sites.append(
                    {
                        "path": mod.path,
                        "class": wp.cls,
                        "form": form,
                        "class_scope": class_scope,
                        "arg_index": wp.index,
                        "arg_name": wp.name,
                    }
                )
    return res


def _merge(a: frozenset[WrapperParam], b: frozenset[WrapperParam]) -> frozenset[WrapperParam]:
    best: dict[tuple[str, int], WrapperParam] = {}
    for wp in sorted(a | b, key=lambda w: (w.cls, w.index, w.depth, w.name)):
        best.setdefault((wp.cls, wp.index), wp)
    return frozenset(best.values())


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: wrapper_sinks.py SNAPSHOT_DIR", file=sys.stderr)
        return 2
    root = Path(args[0])
    if not root.is_dir():
        print("snapshot directory not found", file=sys.stderr)
        return 2
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 3000))
    json.dump(analyze(root).to_json(), sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


# =====================================================================================
# 2. 規則生成（ホスト側。解析結果は信頼しない入力として厳格に検証する）
# =====================================================================================

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")
_PATH = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,99}(?:/[A-Za-z0-9_][A-Za-z0-9_.\-]{0,99}){0,31}$"
)


class InvalidAnalysis(ValueError):
    """解析結果（コンテナ出力）が形式に合わない。"""


def _valid_ident(value: object) -> str:
    if not isinstance(value, str) or not _IDENT.fullmatch(value) or keyword.iskeyword(value):
        raise InvalidAnalysis("invalid identifier")
    return value


def _valid_path(value: object) -> str:
    if (
        not isinstance(value, str)
        or not _PATH.fullmatch(value)
        or not value.endswith(".py")
        or any(part in (".", "..") for part in value.split("/"))
    ):
        raise InvalidAnalysis("invalid path")
    return value


def _valid_form(value: object) -> tuple[str, ...]:
    if not isinstance(value, str):
        raise InvalidAnalysis("invalid call form")
    parts = tuple(value.split("."))
    if not 1 <= len(parts) <= MAX_FORM_PARTS:
        raise InvalidAnalysis("invalid call form")
    for p in parts:
        _valid_ident(p)
    return parts


def _valid_index(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_ARG_INDEX:
        raise InvalidAnalysis("invalid argument index")
    return value


@dataclass(frozen=True, order=True)
class CallSite:
    path: str
    cls: str
    form: tuple[str, ...]
    class_scope: str | None
    arg_index: int
    arg_name: str


@dataclass(frozen=True)
class ParsedAnalysis:
    call_sites: tuple[CallSite, ...]
    wrappers: int
    files_parsed: int
    files_skipped: int
    truncated: tuple[str, ...]


_TRUNCATION_REASONS = frozenset({"file_limit", "byte_limit", "wrapper_limit", "call_site_limit"})


def parse_analysis(text: str) -> ParsedAnalysis:
    """コンテナの標準出力（JSON）を検証して取り込む。1 項目でも不正なら全体を拒否する。"""

    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise InvalidAnalysis("unparseable analysis output") from exc
    if not isinstance(data, dict) or data.get("format") != FORMAT_VERSION:
        raise InvalidAnalysis("unexpected analysis format")
    raw_sites = data.get("call_sites")
    raw_wrappers = data.get("wrappers")
    truncated = data.get("truncated")
    if not isinstance(raw_sites, list) or not isinstance(raw_wrappers, list):
        raise InvalidAnalysis("missing lists")
    if len(raw_sites) > MAX_CALL_SITES or len(raw_wrappers) > MAX_WRAPPERS + 100:
        raise InvalidAnalysis("too many entries")
    if not isinstance(truncated, list) or not all(t in _TRUNCATION_REASONS for t in truncated):
        raise InvalidAnalysis("invalid truncation flags")
    counts = []
    for key in ("files_parsed", "files_skipped"):
        v = data.get(key)
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise InvalidAnalysis("invalid counters")
        counts.append(v)
    sites: set[CallSite] = set()
    for e in raw_sites:
        if not isinstance(e, dict):
            raise InvalidAnalysis("invalid call site")
        cls = e.get("class")
        if cls not in SINK_CLASSES:
            raise InvalidAnalysis("unknown sink class")
        form = _valid_form(e.get("form"))
        scope_raw = e.get("class_scope")
        scope = None if scope_raw is None else _valid_ident(scope_raw)
        if (form[0] == "self") != (scope is not None) or (scope is not None and len(form) != 2):
            raise InvalidAnalysis("invalid method call form")
        sites.add(
            CallSite(
                path=_valid_path(e.get("path")),
                cls=str(cls),
                form=form,
                class_scope=scope,
                arg_index=_valid_index(e.get("arg_index")),
                arg_name=_valid_ident(e.get("arg_name")),
            )
        )
    return ParsedAnalysis(
        call_sites=tuple(sorted(sites)),
        wrappers=len(raw_wrappers),
        files_parsed=counts[0],
        files_skipped=counts[1],
        truncated=tuple(sorted(set(truncated))),
    )


def _call_patterns(site: CallSite) -> list[dict[str, Any]]:
    """1 呼び出し箇所 → Semgrep の patterns ブロック（位置引数 / キーワード引数の 2 通り）。

    文字列リテラルだけを渡す呼び出しは除外（入力が届かない）。部品はすべて検証済み識別子。
    """

    callee = ".".join(site.form)
    lead = "".join(f"$A{i}, " for i in range(site.arg_index))
    positional = {
        "patterns": [
            {"pattern": f"{callee}({lead}$X, ...)"},
            {"pattern-not": f'{callee}({lead}"...", ...)'},
        ]
    }
    keyword_form = {
        "patterns": [
            {"pattern": f"{callee}(..., {site.arg_name}=$X, ...)"},
            {"pattern-not": f'{callee}(..., {site.arg_name}="...", ...)'},
        ]
    }
    blocks: list[dict[str, Any]] = [positional, keyword_form]
    if site.class_scope is not None:
        for b in blocks:
            b["patterns"].insert(
                0,
                {
                    "pattern-inside": "class $AEGIS_CLS(...):\n  ...",
                },
            )
            b["patterns"].append(
                {
                    "metavariable-regex": {
                        "metavariable": "$AEGIS_CLS",
                        "regex": f"^{site.class_scope}$",
                    }
                }
            )
    return blocks


def build_rules(analysis: ParsedAnalysis) -> dict[str, Any]:
    """検証済みの呼び出し箇所から Semgrep 規則（dict）を作る。ファイル × クラスごとに 1 規則。"""

    grouped: dict[tuple[str, str], list[CallSite]] = {}
    for site in analysis.call_sites:
        grouped.setdefault((site.cls, site.path), []).append(site)
    rules: list[dict[str, Any]] = []
    for (cls, path), sites in sorted(grouped.items()):
        if len(rules) >= MAX_RULES:
            break
        severity, summary = SINK_CLASSES[cls]
        alternatives: list[dict[str, Any]] = []
        for site in sites:
            for block in _call_patterns(site):
                if block not in alternatives:
                    alternatives.append(block)
        rules.append(
            {
                "id": RULE_ID_PREFIX + cls,
                "languages": ["python"],
                "severity": severity,
                "message": f"{summary} (interprocedural approximation).",
                "metadata": {"category": "input", "confidence": "LOW"},
                "paths": {"include": ["/" + path]},
                "pattern-either": alternatives,
            }
        )
    return {"rules": rules}


def rules_text(analysis: ParsedAnalysis) -> str:
    """生成規則の文字列（JSON は YAML 1.2 の部分集合。Semgrep はそのまま読める）。"""

    return json.dumps(build_rules(analysis), sort_keys=True, indent=1, ensure_ascii=True) + "\n"


def rule_count(analysis: ParsedAnalysis) -> int:
    return len(build_rules(analysis)["rules"])


if __name__ == "__main__":
    raise SystemExit(main())
