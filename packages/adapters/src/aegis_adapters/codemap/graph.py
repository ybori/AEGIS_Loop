"""コードのグラフへの決まった問い合わせ（ホスト側、AL-088 / ADR-031 §3・§4）。

検証済みのコードの地図（``model.CodeMap``。本文を含まない）から、実行ごとにメモリ上で索引を組み立て、
次の固定の関数だけを提供する。**問い合わせ言語は無い**（SQL・シェル・``eval``・動的 import・
``getattr`` を使わない。静的試験で確かめる）。グラフは永続化しない（ADR-031 U2）。

関数と引数（上限）:
- ``function_at(path, line)``: 送った仮名のパス、行は 1〜そのファイルの行数（1 件）
- ``callers_of(fid, depth)`` / ``callees_of(fid, depth)``: 地図の関数 id、depth 1〜3（50 件）
- ``flows_to``: ``source``（源の id）または ``fid`` + ``param``（0〜63）、``sink_kind``
  （固定の種類か ``all``）、``max_depth`` 1〜6（20 経路、1 経路 12 段）
- ``summary_of(fid)``（1 件）
- ``entries_reaching(fid, max_depth)``: max_depth 1〜6（50 件）

- 引数は型・値域・存在を検証し、不正なら結果を返さずに理由（固定の語）だけを返す。真偽値・
  文字列の数値・未知のキー・欠落のキーを拒否する。関数名は固定の対応表で引くだけで、名前を評価しない。
- 結果は決定的な順序で、件数と大きさ（8 KiB）に上限がある。超えれば件数で切り、
  ``truncated`` を立てる。
- 探索が欠け（解決できなかった呼び出し・振る舞いを変え得るデコレーター・深さや件数の上限・
  地図の打ち切り）に触れた場合は ``complete: false``。**「経路なし」（``none``）は欠けに触れなかった
  場合だけ**で、触れて経路が見つからない場合は ``unknown``（検査不能を合格にしない）。
- 結果に含めるのは、仮名のパス・行・関数の修飾名（既存のマスク ``redact_text`` を通す）・固定の語・
  番号だけ。コードの本文を返す関数は無い。

開発時の評価（AL-090 の構成 C）の仲介型の分配器 ``QuerySession`` も置く: 査読者が書いた固定形式の
問い合わせのファイル（``{"queries": [{"fn": ..., "args": {...}}]}``）を検証し、上の関数だけで
答える。往復は 2 回まで、分担の単位あたり 20 問まで。問い合わせと答えの全文・ダイジェストを
記録に残す。
製品の API・画面には結線しない（ADR-021 §N・ADR-031 U3）。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from aegis_core.redaction import redact_text

from . import analyzer as A
from .model import Call, CodeMap, Flow, Function, Gap, Sink

QUERY_FUNCTIONS: Final = (
    "function_at",
    "callers_of",
    "callees_of",
    "flows_to",
    "summary_of",
    "entries_reaching",
)
LIMITS: Final[Mapping[str, int]] = {
    "function_at": 1,
    "callers_of": 50,
    "callees_of": 50,
    "flows_to": 20,
    "summary_of": 1,
    "entries_reaching": 50,
}
MAX_RESULT_BYTES: Final = 8 * 1024
MAX_PATH_STEPS: Final = 12
MAX_CALL_DEPTH: Final = 3
MAX_FLOW_DEPTH: Final = 6
MAX_SEARCH_STATES: Final = 10_000
REACHES_SINK_DEPTH: Final = 4  # ADR-031 §1 の既定 k
SUMMARY_LIST_CAP: Final = 50
SINK_KIND_ALL: Final = "all"
VIA_DECORATOR: Final = "via-decorator"  # 欠けの理由（問い合わせの結果だけに出る語）
ERROR_REASONS: Final = frozenset(
    {
        "unknown_function",
        "bad_args",
        "unknown_argument",
        "missing_argument",
        "bad_type",
        "out_of_range",
        "unknown_id",
        "unknown_path",
        "unknown_sink_kind",
        "result_too_large",
        "query_limit",
    }
)

# 仲介の分配器（ADR-031 §4、AL-090 の構成 C）
MAX_ROUNDS: Final = 2
MAX_QUERIES_PER_UNIT: Final = 20
MAX_REQUEST_BYTES: Final = 16 * 1024
ANSWER_FORMAT: Final = "aegis-codegraph-answer-v1"
REQUEST_ERRORS: Final = frozenset(
    {"bad_request", "request_too_large", "query_limit", "round_limit"}
)

_ALIAS_RE = re.compile(r"F([0-9]{3,6})\.py")


class _ArgError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# --- 引数の検証の部品 ---------------------------------------------------------------------


def _keys(
    args: object, required: frozenset[str], optional: frozenset[str] = frozenset()
) -> dict[str, Any]:
    if not isinstance(args, dict):
        raise _ArgError("bad_args")
    keys = set(args)
    if keys - required - optional:
        raise _ArgError("unknown_argument")
    if required - keys:
        raise _ArgError("missing_argument")
    return args


def _int(value: object, lo: int, hi: int, reason: str = "out_of_range") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _ArgError("bad_type")
    if not lo <= value <= hi:
        raise _ArgError(reason)
    return value


def _size(obj: object) -> int:
    return len(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


@dataclass
class _Search:
    """探索で触れた欠け（理由 → 件数。同じ欠けは 1 回だけ数える）と上限。"""

    gaps: dict[str, int] = field(default_factory=dict)
    seen_gaps: set[tuple[object, ...]] = field(default_factory=set)
    depth_cut: bool = False
    capped: bool = False

    def touch(self, key: tuple[object, ...], reason: str) -> None:
        if key not in self.seen_gaps:
            self.seen_gaps.add(key)
            self.gaps[reason] = self.gaps.get(reason, 0) + 1

    @property
    def touched(self) -> bool:
        return bool(self.gaps) or self.depth_cut or self.capped


class CodeGraph:
    """検証済みのコードの地図から組み立てる、メモリ上の索引と決まった問い合わせ。"""

    def __init__(self, cm: CodeMap, aliases: Mapping[str, str] | None = None) -> None:
        self.cm = cm
        self.functions: tuple[Function, ...] = cm.functions
        self.lines = {m.path: m.lines for m in cm.modules}
        self._alias, self._real = _build_aliases(sorted(self.lines), aliases or {})
        self.out_edges: dict[int, list[Call]] = {}
        self.in_edges: dict[int, list[Call]] = {}
        for c in sorted(cm.calls, key=lambda c: (c.caller, c.line, c.callee)):
            self.out_edges.setdefault(c.caller, []).append(c)
            self.in_edges.setdefault(c.callee, []).append(c)
        for lst in self.in_edges.values():
            lst.sort(key=lambda c: (c.caller, c.line))
        # (呼び出し元, 行, 呼び出し先) → 辺（同じ組が複数あれば、上の順で最初のもの）。
        # flows_to が流れ 1 本ごとに辺の一覧を線形に探すと、同じ呼び出しを n 回並べた関数で
        # 約 n²/2 回の比較になる（AL-094 F6）。辞書を引くだけにして線形にする（AL-100）
        self.edge_at: dict[tuple[int, int, int], Call] = {}
        for c in sorted(cm.calls, key=lambda c: (c.caller, c.line, c.callee)):
            self.edge_at.setdefault((c.caller, c.line, c.callee), c)
        self.sinks_by_fid: dict[int, list[tuple[int, Sink]]] = {}
        for i, s in enumerate(cm.sinks):
            if s.fid is not None:
                self.sinks_by_fid.setdefault(s.fid, []).append((i, s))
        self.gaps_by_fid: dict[int, list[Gap]] = {}
        for g in cm.gaps:
            self.gaps_by_fid.setdefault(g.fid, []).append(g)
        self.flows_from: dict[tuple[int, str, int], list[Flow]] = {}
        for fl in sorted(
            cm.flows,
            key=lambda f: (f.fid, f.line, f.to, f.target, -1 if f.arg is None else f.arg),
        ):
            self.flows_from.setdefault((fl.fid, fl.origin, fl.index), []).append(fl)
        self.entry_kinds: dict[int, list[str]] = {}
        for e in cm.entries:
            self.entry_kinds.setdefault(e.fid, []).append(e.kind)
        for kinds in self.entry_kinds.values():
            kinds.sort()
        # 地図そのものが不完全（打ち切り・除外したファイル）なら、どの探索も「完全」としない
        self.map_incomplete = bool(cm.truncated) or cm.files_skipped > 0
        # 解決できなかった呼び出しがどこかにあれば、呼び出し元の探索は「完全」とは言えない
        self.unresolved_anywhere = cm.unresolved_calls > 0 or bool(cm.gaps)
        self._handlers: dict[str, Callable[[object], dict[str, Any]]] = {
            "function_at": self._function_at,
            "callers_of": self._callers_of,
            "callees_of": self._callees_of,
            "flows_to": self._flows_to,
            "summary_of": self._summary_of,
            "entries_reaching": self._entries_reaching,
        }

    # --- 公開の入口 -------------------------------------------------------------------------
    def query(self, fn: object, args: object) -> dict[str, Any]:
        """固定の関数名と引数（信頼しない入力）で問い合わせる。不正なら理由だけを返す。"""

        if not isinstance(fn, str) or fn not in self._handlers:
            return {"fn": None, "ok": False, "reason": "unknown_function"}
        try:
            return self._handlers[fn](args)
        except _ArgError as exc:
            return {"fn": fn, "ok": False, "reason": exc.reason}

    def function_at(self, path: object, line: object) -> dict[str, Any]:
        return self.query("function_at", {"path": path, "line": line})

    def callers_of(self, fid: object, depth: object) -> dict[str, Any]:
        return self.query("callers_of", {"fid": fid, "depth": depth})

    def callees_of(self, fid: object, depth: object) -> dict[str, Any]:
        return self.query("callees_of", {"fid": fid, "depth": depth})

    def summary_of(self, fid: object) -> dict[str, Any]:
        return self.query("summary_of", {"fid": fid})

    def entries_reaching(self, fid: object, max_depth: object) -> dict[str, Any]:
        return self.query("entries_reaching", {"fid": fid, "max_depth": max_depth})

    def flows_to(self, args: object) -> dict[str, Any]:
        return self.query("flows_to", args)

    def alias_of(self, path: str) -> str:
        """実パス → 仮名（手元用）。"""

        return self._alias[path]

    def alias_table(self) -> dict[str, str]:
        """手元の対応表（仮名 → 実パス）。送信本文には入れない。"""

        return dict(self._real)

    # --- 部品 -------------------------------------------------------------------------------
    def _fid(self, value: object) -> int:
        return _int(value, 0, len(self.functions) - 1, "unknown_id")

    def _ref(self, fid: int) -> dict[str, Any]:
        f = self.functions[fid]
        return {"fid": fid, "q": redact_text(f.qual), "path": self._alias[f.path]}

    def _finish(
        self,
        fn: str,
        result: dict[str, Any],
        *,
        complete: bool,
        truncated: bool,
        lists: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        env: dict[str, Any] = {
            "fn": fn,
            "ok": True,
            "complete": complete and not truncated and not self.map_incomplete,
            "truncated": truncated,
            "result": result,
        }
        while _size(env) > MAX_RESULT_BYTES:
            nonempty = [k for k in lists if result[k]]
            if not nonempty:
                return {"fn": fn, "ok": False, "reason": "result_too_large"}
            longest = max(nonempty, key=lambda k: len(result[k]))
            result[longest].pop()
            env["truncated"] = True
            env["complete"] = False
        return env

    # --- function_at ------------------------------------------------------------------------
    def _function_at(self, args: object) -> dict[str, Any]:
        a = _keys(args, frozenset({"path", "line"}))
        alias = a["path"]
        if not isinstance(alias, str):
            raise _ArgError("bad_type")
        if not _ALIAS_RE.fullmatch(alias) or alias not in self._real:
            raise _ArgError("unknown_path")
        path = self._real[alias]
        line = _int(a["line"], 1, self.lines[path])
        hits = [f for f in self.functions if f.path == path and f.start <= line <= f.end]
        if hits:
            inner = max(hits, key=lambda f: (f.start, -f.end, f.fid))
            result: dict[str, Any] = {**self._ref(inner.fid), "scope": "function"}
            result.update({"s": inner.start, "e": inner.end})
        else:
            result = {"fid": None, "q": None, "path": alias, "scope": "module"}
        return self._finish("function_at", result, complete=True, truncated=False)

    # --- callers_of / callees_of -----------------------------------------------------------
    def _callers_of(self, args: object) -> dict[str, Any]:
        a = _keys(args, frozenset({"fid", "depth"}))
        fid = self._fid(a["fid"])
        depth = _int(a["depth"], 1, MAX_CALL_DEPTH)
        cap = LIMITS["callers_of"]
        items: list[dict[str, Any]] = []
        truncated = depth_cut = False
        seen = {fid}
        frontier = [fid]
        for d in range(1, depth + 1):
            nxt: list[int] = []
            for target in frontier:
                for c in self.in_edges.get(target, []):
                    if len(items) >= cap:
                        truncated = True
                        break
                    items.append(
                        {
                            **self._ref(c.caller),
                            "line": c.line,
                            "how": c.how,
                            "via_decorator": self.functions[c.callee].decorated,
                            "to": c.callee,
                            "depth": d,
                        }
                    )
                    if c.caller not in seen:
                        seen.add(c.caller)
                        nxt.append(c.caller)
            frontier = sorted(nxt)
        if any(self.in_edges.get(f) for f in frontier):
            depth_cut = True
        complete = not depth_cut and not self.unresolved_anywhere
        return self._finish(
            "callers_of",
            {"items": items},
            complete=complete,
            truncated=truncated,
            lists=("items",),
        )

    def _callees_of(self, args: object) -> dict[str, Any]:
        a = _keys(args, frozenset({"fid", "depth"}))
        fid = self._fid(a["fid"])
        depth = _int(a["depth"], 1, MAX_CALL_DEPTH)
        cap = LIMITS["callees_of"]
        items: list[dict[str, Any]] = []
        truncated = False
        incomplete = False
        seen = {fid}
        frontier = [fid]
        for d in range(1, depth + 1):
            nxt: list[int] = []
            for cur in frontier:
                cur_items = self._callee_items(cur, d)
                if self.functions[cur].unresolved:
                    incomplete = True
                for item in cur_items:
                    if item["type"] == "gap" or item.get("via_decorator"):
                        incomplete = True
                    if len(items) >= cap:
                        truncated = True
                        break
                    items.append(item)
                for c in self.out_edges.get(cur, []):
                    if c.callee not in seen:
                        seen.add(c.callee)
                        nxt.append(c.callee)
            frontier = sorted(nxt)
        # 深さの上限で展開しなかった関数に、さらに先がある
        if any(
            self.out_edges.get(f) or self.sinks_by_fid.get(f) or self.gaps_by_fid.get(f)
            for f in frontier
        ):
            incomplete = True
        return self._finish(
            "callees_of",
            {"items": items},
            complete=not incomplete,
            truncated=truncated,
            lists=("items",),
        )

    def _callee_items(self, cur: int, d: int) -> list[dict[str, Any]]:
        alias = self._alias[self.functions[cur].path]
        rows: list[tuple[int, int, dict[str, Any]]] = []
        for c in self.out_edges.get(cur, []):
            item = {
                "type": "call",
                **self._ref(c.callee),
                "line": c.line,
                "how": c.how,
                "via_decorator": self.functions[c.callee].decorated,
                "from": cur,
                "depth": d,
            }
            rows.append((c.line, 0, item))
        for _i, s in self.sinks_by_fid.get(cur, []):
            item = {
                "type": "sink",
                "kind": s.kind,
                "callee": redact_text(s.callee),
                "path": alias,
                "line": s.line,
                "from": cur,
                "depth": d,
            }
            rows.append((s.line, 1, item))
        for g in self.gaps_by_fid.get(cur, []):
            item = {
                "type": "gap",
                "reason": g.reason,
                "path": alias,
                "line": g.line,
                "from": cur,
                "depth": d,
            }
            rows.append((g.line, 2, item))
        rows.sort(key=lambda r: (r[0], r[1]))
        return [r[2] for r in rows]

    # --- flows_to ---------------------------------------------------------------------------
    def _flows_to(self, args: object) -> dict[str, Any]:
        common = frozenset({"sink_kind", "max_depth"})
        if isinstance(args, dict) and "source" in args:
            a = _keys(args, common | {"source"})
            sid = _int(a["source"], 0, len(self.cm.sources) - 1, "unknown_id")
            src = self.cm.sources[sid]
            start: tuple[int, str, int] = (src.fid, "source", sid)
        else:
            a = _keys(args, common | {"fid", "param"})
            fid = self._fid(a["fid"])
            param = _int(a["param"], 0, A.MAX_PARAMS - 1)
            if param >= len(self.functions[fid].params):
                raise _ArgError("out_of_range")
            start = (fid, "param", param)
        kind = a["sink_kind"]
        if not isinstance(kind, str):
            raise _ArgError("bad_type")
        if kind != SINK_KIND_ALL and kind not in A.SINK_KINDS:
            raise _ArgError("unknown_sink_kind")
        max_depth = _int(a["max_depth"], 1, MAX_FLOW_DEPTH)

        cap = LIMITS["flows_to"]
        search = _Search()
        paths: list[dict[str, Any]] = []
        truncated = False
        states = 0
        # 反復の深さ優先探索: (状態, ここまでの段, 名前だけで結んだ辺を含むか, 経路上の状態)
        stack: list[tuple[tuple[int, str, int], list[dict[str, Any]], bool, frozenset[Any]]] = [
            (start, [], False, frozenset({start}))
        ]
        while stack:
            state, steps, via_name, on_path = stack.pop()
            states += 1
            if states > MAX_SEARCH_STATES:
                search.capped = True
                break
            fid = state[0]
            depth = len(steps)
            nxt: list[tuple[tuple[int, str, int], list[dict[str, Any]], bool, frozenset[Any]]] = []
            for fl in self.flows_from.get(state, []):
                if fl.to == "gap":
                    g = self.cm.gaps[fl.target]
                    search.touch(("gap", g.gid), g.reason)
                elif fl.to == "sink":
                    sink = self.cm.sinks[fl.target]
                    if kind != SINK_KIND_ALL and sink.kind != kind:
                        continue
                    if len(paths) >= cap:
                        truncated = True
                        continue
                    last = {**self._ref(fid), "line": fl.line, "arg": fl.arg}
                    full = [*steps, last]
                    if len(full) > MAX_PATH_STEPS:
                        search.capped = True
                        continue
                    paths.append(
                        {
                            "steps": full,
                            "sink": {
                                "kind": sink.kind,
                                "callee": redact_text(sink.callee),
                                "path": self._alias[sink.path],
                                "line": sink.line,
                                "arg": fl.arg,
                            },
                            "via_name": via_name,
                        }
                    )
                else:
                    callee = fl.target
                    # parse_codemap は流れの call に対応する辺を必ず確かめる（無ければ KeyError）
                    edge = self.edge_at[(fid, fl.line, callee)]
                    if self.functions[callee].decorated:
                        search.touch(("dec", fid, fl.line, callee), VIA_DECORATOR)
                    nstate = (callee, "param", fl.arg if fl.arg is not None else 0)
                    if nstate in on_path:
                        continue
                    if depth + 1 > max_depth:
                        if self._has_flows(nstate):
                            search.depth_cut = True
                        continue
                    step = {**self._ref(fid), "line": fl.line, "arg": fl.arg}
                    nxt.append(
                        (nstate, [*steps, step], via_name or edge.how == "name", on_path | {nstate})
                    )
            stack.extend(reversed(nxt))
        if paths:
            status = "found"
        elif search.touched or self.map_incomplete:
            status = "unknown"
        else:
            status = "none"
        result = {"status": status, "paths": paths, "gaps": dict(sorted(search.gaps.items()))}
        return self._finish(
            "flows_to",
            result,
            complete=not search.touched,
            truncated=truncated,
            lists=("paths",),
        )

    def _has_flows(self, state: tuple[int, str, int]) -> bool:
        return bool(self.flows_from.get(state))

    # --- summary_of -------------------------------------------------------------------------
    def _summary_of(self, args: object) -> dict[str, Any]:
        a = _keys(args, frozenset({"fid"}))
        fid = self._fid(a["fid"])
        f = self.functions[fid]
        kinds, reach_complete = self._reaches_sink(fid)
        to_sink: list[dict[str, Any]] = []
        to_call: list[dict[str, Any]] = []
        for i in range(len(f.params)):
            for fl in self.flows_from.get((fid, "param", i), []):
                if fl.to == "sink":
                    s = self.cm.sinks[fl.target]
                    to_sink.append({"param": i, "kind": s.kind, "line": fl.line, "arg": fl.arg})
                elif fl.to == "call":
                    to_call.append({"param": i, "fid": fl.target, "line": fl.line, "arg": fl.arg})
        sources = [
            {
                "source": s.sid,
                "kind": s.kind,
                "key": None if s.key is None else redact_text(s.key),
                "line": s.line,
                "param": s.param,
            }
            for s in self.cm.sources
            if s.fid == fid
        ]
        gaps: dict[str, int] = {}
        for g in self.gaps_by_fid.get(fid, []):
            gaps[g.reason] = gaps.get(g.reason, 0) + 1
        truncated = False
        lists = {"param_to_sink": to_sink, "param_to_call": to_call, "sources": sources}
        for k, v in lists.items():
            if len(v) > SUMMARY_LIST_CAP:
                lists[k] = v[:SUMMARY_LIST_CAP]
                truncated = True
        result: dict[str, Any] = {
            **self._ref(fid),
            "s": f.start,
            "e": f.end,
            "params": [redact_text(p) for p in f.params],
            "entry_kinds": list(self.entry_kinds.get(fid, [])),
            "decorated": f.decorated,
            "marks": {
                "reaches_sink": kinds,
                "auth_check": "auth_check" in f.marks,
                "input_validation": "input_validation" in f.marks,
            },
            "param_to_return": list(f.ret),
            **lists,
            "gaps": dict(sorted(gaps.items())),
            "unresolved": f.unresolved,
        }
        return self._finish(
            "summary_of",
            result,
            complete=reach_complete,
            truncated=truncated,
            lists=("param_to_sink", "param_to_call", "sources", "params"),
        )

    def _reaches_sink(self, fid: int) -> tuple[list[str], bool]:
        """深さ REACHES_SINK_DEPTH 以内に届く危険な呼び出しの種類と、探索が欠けに触れなかったか。"""

        kinds: set[str] = set()
        complete = True
        seen = {fid}
        frontier = [fid]
        for d in range(REACHES_SINK_DEPTH + 1):
            nxt: list[int] = []
            for cur in frontier:
                kinds |= {s.kind for _i, s in self.sinks_by_fid.get(cur, [])}
                if self.gaps_by_fid.get(cur) or self.functions[cur].unresolved:
                    complete = False
                for c in self.out_edges.get(cur, []):
                    if self.functions[c.callee].decorated:
                        complete = False
                    if c.callee in seen:
                        continue
                    if d == REACHES_SINK_DEPTH:
                        complete = False
                        continue
                    seen.add(c.callee)
                    nxt.append(c.callee)
            frontier = sorted(nxt)
        return sorted(kinds), complete

    # --- entries_reaching -------------------------------------------------------------------
    def _entries_reaching(self, args: object) -> dict[str, Any]:
        a = _keys(args, frozenset({"fid", "max_depth"}))
        fid = self._fid(a["fid"])
        max_depth = _int(a["max_depth"], 1, MAX_FLOW_DEPTH)
        cap = LIMITS["entries_reaching"]
        entries: list[dict[str, Any]] = []
        truncated = depth_cut = False
        seen = {fid}
        frontier = [fid]
        for d in range(max_depth + 1):
            nxt: list[int] = []
            for cur in frontier:
                if cur in self.entry_kinds:
                    if len(entries) >= cap:
                        truncated = True
                    else:
                        entries.append(
                            {**self._ref(cur), "kinds": list(self.entry_kinds[cur]), "depth": d}
                        )
                for c in self.in_edges.get(cur, []):
                    if c.caller in seen:
                        continue
                    if d == max_depth:
                        depth_cut = True
                        continue
                    seen.add(c.caller)
                    nxt.append(c.caller)
            frontier = sorted(nxt)
        complete = not depth_cut and not self.unresolved_anywhere and not self.map_incomplete
        if entries:
            status = "found"
        elif complete and not truncated:
            status = "none"
        else:
            status = "unknown"
        return self._finish(
            "entries_reaching",
            {"status": status, "entries": entries},
            complete=complete,
            truncated=truncated,
            lists=("entries",),
        )


def _build_aliases(
    paths: list[str], given: Mapping[str, str]
) -> tuple[dict[str, str], dict[str, str]]:
    """実パス → 仮名（``F001.py`` 形式）。

    与えられた対応（送った仮名）を優先し、残りは名前順に続き番号を振る。
    """

    alias: dict[str, str] = {}
    used: set[str] = set()
    top = 0
    known = set(paths)
    for real, al in sorted(given.items()):
        m = _ALIAS_RE.fullmatch(al) if isinstance(al, str) else None
        if real not in known or m is None or al in used:
            raise ValueError("invalid path alias table")
        alias[real] = al
        used.add(al)
        top = max(top, int(m.group(1)))
    for real in paths:
        if real in alias:
            continue
        top += 1
        al = f"F{top:03d}.py"
        alias[real] = al
        used.add(al)
    return alias, {al: real for real, al in alias.items()}


# =====================================================================================
# 仲介の分配器（ADR-031 §4: AL-090 の構成 C、開発時の評価だけ）
# =====================================================================================


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _no_constants(name: str) -> Any:
    raise ValueError("non-finite number")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class QuerySession:
    """分担の単位ごとの問い合わせの受け付け（往復 2 回・20 問まで）。

    要求のファイルは査読者（AI）が書いたもので、信頼しない入力。読むのは固定形式の JSON だけで、
    値は固定の関数名と、各関数が検証する引数としてだけ使う（文字列を問い合わせ・コード・パスとして
    解釈しない）。対象のリポジトリは読まない（検証済みの地図だけを使う）。
    """

    graph: CodeGraph
    max_rounds: int = MAX_ROUNDS
    max_queries: int = MAX_QUERIES_PER_UNIT
    rounds_used: int = 0
    queries_used: int = 0
    log: list[dict[str, Any]] = field(default_factory=list)

    def answer_file(self, path: Path) -> dict[str, Any]:
        """要求のファイルを読み（リンクはたどらない・大きさの上限）、答えを返して記録に残す。"""

        if self.rounds_used >= self.max_rounds:
            return self._record(None, {"ok": False, "reason": "round_limit"}, count_round=False)
        data, problem = _read_request(path)
        if problem is not None:
            return self._record(None, {"ok": False, "reason": problem})
        return self.answer_bytes(data)

    def answer_bytes(self, data: bytes) -> dict[str, Any]:
        if self.rounds_used >= self.max_rounds:
            return self._record(None, {"ok": False, "reason": "round_limit"}, count_round=False)
        if len(data) > MAX_REQUEST_BYTES:
            return self._record(None, {"ok": False, "reason": "request_too_large"})
        try:
            text = data.decode("utf-8")
            req = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
        except (UnicodeDecodeError, ValueError, RecursionError):
            return self._record(None, {"ok": False, "reason": "bad_request"})
        queries = _request_queries(req)
        if isinstance(queries, str):
            return self._record(text, {"ok": False, "reason": queries})
        answers: list[dict[str, Any]] = []
        for q in queries:
            fn = q["fn"]
            if self.queries_used >= self.max_queries:
                known = fn if isinstance(fn, str) and fn in QUERY_FUNCTIONS else None
                answers.append({"fn": known, "ok": False, "reason": "query_limit"})
                continue
            self.queries_used += 1
            answers.append(self.graph.query(fn, q["args"]))
        out = {
            "ok": True,
            "format": ANSWER_FORMAT,
            "round": self.rounds_used + 1,
            "answers": answers,
            "queries_used": self.queries_used,
            "queries_left": self.max_queries - self.queries_used,
        }
        return self._record(text, out)

    def _record(
        self, request: str | None, answer: dict[str, Any], *, count_round: bool = True
    ) -> dict[str, Any]:
        if count_round:
            self.rounds_used += 1
        answer_text = json.dumps(answer, sort_keys=True, separators=(",", ":"))
        self.log.append(
            {
                "round": self.rounds_used,
                "request": request,
                "request_sha256": None if request is None else _sha256(request),
                "answer": answer_text,
                "answer_sha256": _sha256(answer_text),
            }
        )
        return answer


def _request_queries(req: object) -> list[dict[str, Any]] | str:
    """要求の形を検証する（未知・欠落のキーは要求全体を拒否）。問い合わせの数の上限も見る。"""

    if not isinstance(req, dict) or set(req) != {"queries"}:
        return "bad_request"
    queries = req["queries"]
    if not isinstance(queries, list):
        return "bad_request"
    if len(queries) > MAX_QUERIES_PER_UNIT:
        return "query_limit"
    for q in queries:
        if not isinstance(q, dict) or set(q) != {"fn", "args"}:
            return "bad_request"
    return queries


def _read_request(path: Path) -> tuple[bytes, str | None]:
    """通常のファイルだけを、リンクをたどらずに、上限 + 1 バイトまで読む。"""

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError:
        return b"", "bad_request"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return b"", "bad_request"
        chunks: list[bytes] = []
        remaining = MAX_REQUEST_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        return b"", "bad_request"
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > MAX_REQUEST_BYTES:
        return b"", "request_too_large"
    return data, None
