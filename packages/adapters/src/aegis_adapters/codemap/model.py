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
# グラフの項目（AL-088 / ADR-031）
MAX_SOURCES = A.MAX_SOURCES
MAX_FLOWS = A.MAX_FLOWS
MAX_GAPS = A.MAX_GAPS
MAX_PARAMS = A.MAX_PARAMS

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
    # グラフ（AL-088）: 仮引数の名前・振る舞いを変え得るデコレーター・要約の印・
    # 戻り値へ流れる仮引数の位置
    params: tuple[str, ...] = ()
    decorated: bool = False
    marks: tuple[str, ...] = ()
    ret: tuple[int, ...] = ()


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
class Source:
    """入口の関数の源（要求パラメータの取り出し・入口の仮引数）。id は sources の並びの番号。"""

    sid: int
    fid: int
    line: int
    kind: str
    key: str | None  # 取り出しのキー（識別子として検証できる場合だけ）
    param: int | None  # kind == "param" の仮引数の位置


@dataclass(frozen=True)
class Flow:
    """近似的なデータの流れ: 関数 fid の行 line で、origin（仮引数の位置 / 源の id）の値が
    to（"call": 呼び出し先の関数 id の仮引数 arg、"sink": 危険な呼び出し（sinks の番号）の
    実引数 arg（キーワード等で位置が無ければ None）、"gap": 欠け（gaps の番号））へ流れる。"""

    fid: int
    line: int
    to: str
    target: int
    arg: int | None
    origin: str  # "param" | "source"
    index: int


@dataclass(frozen=True)
class Gap:
    """解決できなかった呼び出し（検査範囲の欠け）。"""

    gid: int
    fid: int
    line: int
    reason: str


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
    sources: tuple[Source, ...] = ()
    flows: tuple[Flow, ...] = ()
    gaps: tuple[Gap, ...] = ()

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
            "sources_catalog",
            "markers_catalog",
            "sources",
            "flows",
            "gaps",
        },
    )
    if top["format"] != A.FORMAT_VERSION or top["catalog"] != A.CATALOG_VERSION:
        raise InvalidCodeMap("unexpected analysis format")
    if top["sources_catalog"] != A.SOURCES_CATALOG or top["markers_catalog"] != A.MARKERS_CATALOG:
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
        f = _obj(
            raw,
            {"path", "q", "s", "e", "c", "cls", "parent", "unresolved", "params", "dec", "marks"}
            | {"ret"},
        )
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
                **_function_graph(f),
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

    sources = _parse_sources(top["sources"], functions)
    gaps = _parse_gaps(top["gaps"], functions)
    flows = _parse_flows(top["flows"], functions, sinks, calls, sources, gaps)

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
        sources=sources,
        flows=flows,
        gaps=gaps,
    )


# --- グラフの項目（AL-088 / ADR-031）: 既存の項目と同じ流儀で全件検証する -------------------


def _bool(value: object) -> bool:
    if not isinstance(value, bool):
        raise InvalidCodeMap("expected a boolean")
    return value


def _function_graph(f: dict[str, Any]) -> dict[str, Any]:
    params = tuple(_ident(p) for p in _list(f["params"], MAX_PARAMS))
    marks_raw = _list(f["marks"], len(A.FUNCTION_MARKS))
    marks = tuple(_enum(m, A.FUNCTION_MARKS) for m in marks_raw)
    if list(marks) != sorted(set(marks)):
        raise InvalidCodeMap("invalid function marks")
    ret = tuple(_int(i, 0, len(params) - 1) for i in _list(f["ret"], MAX_PARAMS))
    if list(ret) != sorted(set(ret)):
        raise InvalidCodeMap("invalid return flows")
    return {"params": params, "decorated": _bool(f["dec"]), "marks": marks, "ret": ret}


def _in_function(functions: list[Function], fid_raw: object, line_raw: object) -> tuple[int, int]:
    if not functions:
        _fail("graph item without functions")
    fid = _int(fid_raw, 0, len(functions) - 1)
    fn = functions[fid]
    line = _int(line_raw, fn.start, fn.end)
    return fid, line


def _parse_sources(raw: object, functions: list[Function]) -> tuple[Source, ...]:
    out: list[Source] = []
    for i, item in enumerate(_list(raw, MAX_SOURCES)):
        so = _obj(item, {"f", "line", "kind", "key", "i"})
        fid, line = _in_function(functions, so["f"], so["line"])
        kind = _enum(so["kind"], A.SOURCE_KINDS)
        key = None if so["key"] is None else _ident(so["key"])
        if kind == "param":
            if so["i"] is None:
                raise InvalidCodeMap("parameter source without a position")
            param: int | None = _int(so["i"], 0, len(functions[fid].params) - 1)
        else:
            if so["i"] is not None:
                raise InvalidCodeMap("unexpected position on a source")
            param = None
        if out and (out[-1].fid > fid):
            raise InvalidCodeMap("sources out of order")
        out.append(Source(i, fid, line, kind, key, param))
    return tuple(out)


def _parse_gaps(raw: object, functions: list[Function]) -> tuple[Gap, ...]:
    out: list[Gap] = []
    seen: set[tuple[int, int, str]] = set()
    for i, item in enumerate(_list(raw, MAX_GAPS)):
        go = _obj(item, {"f", "line", "reason"})
        fid, line = _in_function(functions, go["f"], go["line"])
        reason = _enum(go["reason"], A.GAP_REASONS)
        if (fid, line, reason) in seen:
            raise InvalidCodeMap("duplicate gap")
        seen.add((fid, line, reason))
        out.append(Gap(i, fid, line, reason))
    return tuple(out)


def _parse_flows(
    raw: object,
    functions: list[Function],
    sinks: list[Sink],
    calls: list[Call],
    sources: tuple[Source, ...],
    gaps: tuple[Gap, ...],
) -> tuple[Flow, ...]:
    call_keys = {(c.caller, c.line, c.callee) for c in calls}
    out: list[Flow] = []
    seen: set[tuple[object, ...]] = set()
    for item in _list(raw, MAX_FLOWS):
        fo = _obj(item, {"f", "line", "to", "t", "a", "from", "o"})
        fid, line = _in_function(functions, fo["f"], fo["line"])
        to = _enum(fo["to"], A.FLOW_TARGETS)
        origin = _enum(fo["from"], A.FLOW_ORIGINS)
        arg: int | None
        if to == "call":
            target = _int(fo["t"], 0, len(functions) - 1)
            if (fid, line, target) not in call_keys:
                raise InvalidCodeMap("flow without a call edge")
            arg = _int(fo["a"], 0, len(functions[target].params) - 1)
        elif to == "sink":
            target = _int(fo["t"], 0, len(sinks) - 1) if sinks else _fail("flow without sinks")
            sink = sinks[target]
            if sink.fid != fid or sink.line != line:
                raise InvalidCodeMap("flow to a sink outside its function")
            arg = None if fo["a"] is None else _int(fo["a"], 0, MAX_PARAMS - 1)
        else:
            target = _int(fo["t"], 0, len(gaps) - 1) if gaps else _fail("flow without gaps")
            gap = gaps[target]
            if gap.fid != fid or gap.line != line:
                raise InvalidCodeMap("flow to a gap outside its function")
            if fo["a"] is not None:
                raise InvalidCodeMap("unexpected position on a gap flow")
            arg = None
        if origin == "param":
            index = _int(fo["o"], 0, len(functions[fid].params) - 1)
        else:
            index = _int(fo["o"], 0, len(sources) - 1) if sources else _fail("no sources")
            if sources[index].fid != fid:
                raise InvalidCodeMap("flow from a source outside its function")
        key = (fid, line, to, target, arg, origin, index)
        if key in seen:
            raise InvalidCodeMap("duplicate flow")
        seen.add(key)
        out.append(Flow(fid, line, to, target, arg, origin, index))
    return tuple(out)


def _fail(message: str) -> int:
    raise InvalidCodeMap(message)
