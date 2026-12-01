"""コードの地図（コンテナ出力）の厳格な検証と取り込み（ホスト側、AL-048 / ADR-021 §K）。

``analyzer.py`` の出力は対象コードを解析したコンテナの標準出力であり、**信頼しない入力**として扱う。
- 全体の大きさ・件数に上限。JSON の形・型・値域を全て確かめ、1 項目でも不正なら全体を拒否する。
- パスは ``[A-Za-z0-9_.-]`` の相対パス（``.``/``..`` 不可、``.py`` のみ）、識別子は ASCII の識別子
  （予約語不可）のドット名、種類・検出規則は固定集合。
- 行番号は 1 以上でそのファイルの行数以下、関数内の位置はその関数の範囲内、関数・呼び出しの参照は
  範囲内の id だけ。
- コードの本文は含まれない（含まれていれば不明なキーとして拒否する）。
"""

from __future__ import annotations

import json
import keyword
import re
from dataclasses import dataclass
from typing import Any

from . import analyzer as A

MAX_OUTPUT_BYTES = 256 * 1024 * 1024
MAX_MODULES = A.MAX_FILES
MAX_FUNCTIONS = A.MAX_FUNCTIONS
MAX_CALLS = A.MAX_CALLS
MAX_SINKS = A.MAX_SINKS
MAX_ENTRIES = A.MAX_ENTRIES
MAX_CLASSES_TOTAL = 400_000
MAX_CHARS = 1_000_000_000

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")
_PATH = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,99}(?:/[A-Za-z0-9_][A-Za-z0-9_.\-]{0,99}){0,31}$"
)


class InvalidCodeMap(ValueError):
    """コードの地図（コンテナ出力）が形式に合わない。"""


@dataclass(frozen=True)
class ClassInfo:
    name: str
    start: int
    end: int
    bases: tuple[str, ...]


@dataclass(frozen=True)
class ModuleInfo:
    path: str
    module: str
    lines: int
    chars: int
    imports: tuple[tuple[str, str, str], ...]  # (別名, 指す先のドット名, "module"|"symbol")
    classes: tuple[ClassInfo, ...]


@dataclass(frozen=True)
class Function:
    fid: int
    path: str
    qual: str
    start: int
    end: int
    chars: int
    cls: str | None
    parent: int | None
    unresolved: int


@dataclass(frozen=True)
class Entry:
    fid: int
    kind: str
    how: str


@dataclass(frozen=True)
class Sink:
    path: str
    fid: int | None  # None = モジュール直下・クラス直下の文
    line: int
    kind: str
    callee: str
    start: int  # 囲む関数（fid があれば）または文の範囲
    end: int

    @property
    def tier(self) -> int:
        return A.SINK_TIERS[self.kind]

    @property
    def key(self) -> tuple[str, int, str, str]:
        return (self.path, self.line, self.kind, self.callee)


@dataclass(frozen=True)
class Call:
    caller: int
    line: int
    callee: int
    how: str  # "exact" | "name"


@dataclass(frozen=True)
class CodeMap:
    catalog: str
    files_parsed: int
    files_skipped: int
    skipped_reasons: tuple[tuple[str, int], ...]
    names_skipped: int
    truncated: tuple[str, ...]
    modules: tuple[ModuleInfo, ...]
    functions: tuple[Function, ...]
    entries: tuple[Entry, ...]
    sinks: tuple[Sink, ...]
    calls: tuple[Call, ...]
    module_unresolved: int
    external_calls: int

    def module(self, path: str) -> ModuleInfo:
        for m in self.modules:
            if m.path == path:
                return m
        raise KeyError(path)

    @property
    def unresolved_calls(self) -> int:
        return self.module_unresolved + sum(f.unresolved for f in self.functions)


# --- 検証の部品 -------------------------------------------------------------------------


def _obj(value: object, keys: set[str], optional: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InvalidCodeMap("expected an object")
    allowed = keys | (optional or set())
    if not keys <= value.keys() or not value.keys() <= allowed:
        raise InvalidCodeMap("unexpected or missing keys")
    return value


def _list(value: object, limit: int) -> list[Any]:
    if not isinstance(value, list):
        raise InvalidCodeMap("expected a list")
    if len(value) > limit:
        raise InvalidCodeMap("too many entries")
    return value


def _int(value: object, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise InvalidCodeMap("integer out of range")
    return value


def _ident(value: object) -> str:
    if not isinstance(value, str) or not _IDENT.fullmatch(value) or keyword.iskeyword(value):
        raise InvalidCodeMap("invalid identifier")
    return value


def _dotted(value: object, *, allow_empty: bool = False) -> str:
    if allow_empty and value == "":
        return ""
    if not isinstance(value, str):
        raise InvalidCodeMap("invalid dotted name")
    parts = value.split(".")
    if not 1 <= len(parts) <= A.MAX_DOTTED_PARTS:
        raise InvalidCodeMap("invalid dotted name")
    for p in parts:
        _ident(p)
    return value


def valid_path(value: object) -> str:
    """スナップショット相対の .py パスとして検証する（絶対パス・``..``・空要素を拒否）。"""

    if (
        not isinstance(value, str)
        or not _PATH.fullmatch(value)
        or not value.endswith(".py")
        or any(part in ("", ".", "..") for part in value.split("/"))
    ):
        raise InvalidCodeMap("invalid path")
    return value


def _enum(value: object, allowed: frozenset[str]) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise InvalidCodeMap("unknown value")
    return value


# --- 取り込み ---------------------------------------------------------------------------


def parse_codemap(text: str) -> CodeMap:
    """コンテナの標準出力（JSON）を検証して取り込む。1 項目でも不正なら全体を拒否する。"""

    if len(text) > MAX_OUTPUT_BYTES:
        raise InvalidCodeMap("analysis output too large")
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise InvalidCodeMap("unparseable analysis output") from exc
    top = _obj(
        data,
        {
            "format",
            "catalog",
            "files_parsed",
            "files_skipped",
            "skipped_reasons",
            "names_skipped",
            "truncated",
            "modules",
            "functions",
            "entries",
            "sinks",
            "calls",
            "module_unresolved",
            "external_calls",
        },
    )
    if top["format"] != A.FORMAT_VERSION or top["catalog"] != A.CATALOG_VERSION:
        raise InvalidCodeMap("unexpected analysis format")
    big = 10**12
    files_parsed = _int(top["files_parsed"], 0, A.MAX_FILES)
    files_skipped = _int(top["files_skipped"], 0, big)
    reasons_raw = top["skipped_reasons"]
    if not isinstance(reasons_raw, dict):
        raise InvalidCodeMap("invalid skipped reasons")
    reasons = tuple(
        sorted((_enum(k, A.SKIP_REASONS), _int(v, 0, big)) for k, v in reasons_raw.items())
    )
    truncated_raw = _list(top["truncated"], len(A.TRUNCATION_REASONS))
    truncated = tuple(sorted({_enum(t, A.TRUNCATION_REASONS) for t in truncated_raw}))

    modules: list[ModuleInfo] = []
    lines_of: dict[str, int] = {}
    total_classes = 0
    for raw in _list(top["modules"], MAX_MODULES):
        m = _obj(raw, {"path", "module", "lines", "chars", "imports", "classes"})
        path = valid_path(m["path"])
        if path in lines_of:
            raise InvalidCodeMap("duplicate module")
        lines = _int(m["lines"], 0, A.MAX_LINES)
        imports = []
        for imp in _list(m["imports"], A.MAX_IMPORTS_PER_MODULE + 1):
            if not isinstance(imp, list) or len(imp) != 3:
                raise InvalidCodeMap("invalid import")
            imports.append(
                (_ident(imp[0]), _dotted(imp[1]), _enum(imp[2], frozenset({"module", "symbol"})))
            )
        classes = []
        raw_classes = _list(m["classes"], MAX_CLASSES_TOTAL)
        total_classes += len(raw_classes)
        if total_classes > MAX_CLASSES_TOTAL:
            raise InvalidCodeMap("too many classes")
        for c in raw_classes:
            co = _obj(c, {"name", "s", "e", "bases"})
            s = _int(co["s"], 1, max(lines, 1))
            e = _int(co["e"], s, max(lines, 1))
            bases = tuple(_dotted(b) for b in _list(co["bases"], 64))
            classes.append(ClassInfo(_dotted(co["name"]), s, e, bases))
        lines_of[path] = lines
        modules.append(
            ModuleInfo(
                path=path,
                module=_dotted(m["module"], allow_empty=True),
                lines=lines,
                chars=_int(m["chars"], 0, MAX_CHARS),
                imports=tuple(imports),
                classes=tuple(classes),
            )
        )

    functions: list[Function] = []
    for i, raw in enumerate(_list(top["functions"], MAX_FUNCTIONS)):
        f = _obj(raw, {"path", "q", "s", "e", "c", "cls", "parent", "unresolved"})
        path = valid_path(f["path"])
        if path not in lines_of:
            raise InvalidCodeMap("function in unknown module")
        lines = lines_of[path]
        s = _int(f["s"], 1, max(lines, 1))
        e = _int(f["e"], s, max(lines, 1))
        parent = None if f["parent"] is None else _int(f["parent"], 0, i - 1)
        if parent is not None:
            p = functions[parent]
            if p.path != path or not (p.start <= s and e <= p.end):
                raise InvalidCodeMap("nested function outside its parent")
        functions.append(
            Function(
                fid=i,
                path=path,
                qual=_dotted(f["q"]),
                start=s,
                end=e,
                chars=_int(f["c"], 0, MAX_CHARS),
                cls=None if f["cls"] is None else _dotted(f["cls"]),
                parent=parent,
                unresolved=_int(f["unresolved"], 0, MAX_CALLS),
            )
        )
    nf = len(functions)

    entries: list[Entry] = []
    seen_entries: set[tuple[int, str]] = set()
    for raw in _list(top["entries"], MAX_ENTRIES):
        en = _obj(raw, {"f", "kind", "how"})
        fid = _int(en["f"], 0, nf - 1) if nf else _fail("entry without functions")
        kind = _enum(en["kind"], A.ENTRY_KINDS)
        if (fid, kind) in seen_entries:
            raise InvalidCodeMap("duplicate entry")
        seen_entries.add((fid, kind))
        entries.append(Entry(fid, kind, _enum(en["how"], A.ENTRY_HOWS)))

    sinks: list[Sink] = []
    for raw in _list(top["sinks"], MAX_SINKS):
        sk = _obj(raw, {"path", "f", "line", "kind", "callee"}, {"s", "e"})
        path = valid_path(sk["path"])
        if path not in lines_of:
            raise InvalidCodeMap("sink in unknown module")
        lines = max(lines_of[path], 1)
        line = _int(sk["line"], 1, lines)
        if sk["f"] is None:
            if "s" not in sk or "e" not in sk:
                raise InvalidCodeMap("module-level sink without a span")
            s = _int(sk["s"], 1, lines)
            e2 = _int(sk["e"], s, lines)
            fid_or_none: int | None = None
        else:
            if "s" in sk or "e" in sk:
                raise InvalidCodeMap("unexpected span on function sink")
            fid_or_none = _int(sk["f"], 0, nf - 1) if nf else _fail("sink without functions")
            fn = functions[fid_or_none]
            if fn.path != path:
                raise InvalidCodeMap("sink outside its function")
            s, e2 = fn.start, fn.end
        if not s <= line <= e2:
            raise InvalidCodeMap("sink line outside its span")
        sinks.append(
            Sink(
                path=path,
                fid=fid_or_none,
                line=line,
                kind=_enum(sk["kind"], A.SINK_KINDS),
                callee=_dotted(sk["callee"]),
                start=s,
                end=e2,
            )
        )

    calls: list[Call] = []
    for raw in _list(top["calls"], MAX_CALLS):
        c = _obj(raw, {"f", "line", "t", "how"})
        if not nf:
            _fail("call without functions")
        caller = _int(c["f"], 0, nf - 1)
        callee = _int(c["t"], 0, nf - 1)
        line = _int(c["line"], 1, A.MAX_LINES)
        fn = functions[caller]
        if not fn.start <= line <= fn.end:
            raise InvalidCodeMap("call line outside its caller")
        calls.append(Call(caller, line, callee, _enum(c["how"], A.CALL_HOWS)))

    return CodeMap(
        catalog=A.CATALOG_VERSION,
        files_parsed=files_parsed,
        files_skipped=files_skipped,
        skipped_reasons=reasons,
        names_skipped=_int(top["names_skipped"], 0, big),
        truncated=truncated,
        modules=tuple(modules),
        functions=tuple(functions),
        entries=tuple(entries),
        sinks=tuple(sinks),
        calls=tuple(calls),
        module_unresolved=_int(top["module_unresolved"], 0, big),
        external_calls=_int(top["external_calls"], 0, big),
    )


def _fail(message: str) -> int:
    raise InvalidCodeMap(message)
