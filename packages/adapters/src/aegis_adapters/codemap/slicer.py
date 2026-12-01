"""入口 → 危険な呼び出しの経路の切り出し（スライス）（ホスト側、AL-048 / ADR-021 §K）。

検証済みのコードの地図（``model.CodeMap``）だけを使う純粋な計算で、対象コードを読まない。

- 入口の関数から、解決できた呼び出しをたどって深さ ``max_depth``（呼び出しの段数）以内にある危険な
  呼び出しまでの経路を列挙する。危険な呼び出しへ届かない枝は事前に刈る（最短距離）。分岐数・経路数・
  全体の件数に上限がある。
- 1 経路 = 1 スライス: 経路上の関数の範囲（ファイル・関数・開始行・終了行）を順に並べ、最後に危険な
  呼び出しの行を持つ。大きさの予算（行数・文字数）を超えるときは、各関数を「次の関数を呼ぶ行」
  「危険な呼び出しの行」の前後の窓に縮める。
- 危険な呼び出しに届かない入口の関数は「入口だけ」のスライス（認可・業務論理の確認用、
  優先度は最も低い）。
- どの入口の経路にも入らなかった危険な呼び出しは「危険な呼び出しだけ」のスライス（囲む関数または文）
  として残す（優先度は低い）。
- id はスパンと危険な呼び出しの位置の sha256（決定的）。``path_key`` は行番号に依らない経路の鍵
  （入口の種類・関数の並び・危険な呼び出しの種類と名前）で、行がずれただけの変更で記憶を引き継ぐのに使う。
"""

from __future__ import annotations

import hashlib
import json
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field

from .model import Call, CodeMap, Function, Sink

MODULE_SCOPE = "<module>"


@dataclass(frozen=True)
class SliceConfig:
    max_depth: int = 4  # 入口から危険な呼び出しを含む関数までの呼び出しの段数
    max_fanout: int = 40  # 1 関数からたどる呼び出し先の数
    max_paths_per_entry: int = 200
    max_slices: int = 50_000
    max_lines: int = 400
    max_chars: int = 24_000
    window: int = 20  # 縮めるときの前後の行数（足りなければ window_min まで狭める）
    window_min: int = 6
    use_name_edges: bool = True  # 「同名のメソッドが 1 つだけ」で解決した呼び出しもたどる


@dataclass(frozen=True)
class Span:
    path: str
    qual: str  # 関数の修飾名、またはモジュール直下の文なら "<module>"
    start: int
    end: int
    fid: int | None = None
    trimmed: bool = False

    @property
    def lines(self) -> int:
        return self.end - self.start + 1


@dataclass(frozen=True)
class EntryRef:
    fid: int
    path: str
    qual: str
    kinds: tuple[str, ...]


@dataclass(frozen=True)
class Slice:
    id: str
    path_key: str
    kind: str  # "entry" | "sink-only" | "entry-only"
    entry: EntryRef | None
    sink: Sink | None  # entry-only は None（危険な呼び出しに届かない入口: 認可・論理の確認用）
    spans: tuple[Span, ...]
    lines: int  # スパンの和集合の行数
    chars_est: int
    depth: int
    priority: int
    via_name: bool  # 経路に名前だけで解決した呼び出しを含む
    over_budget: bool


@dataclass
class SliceSet:
    slices: list[Slice] = field(default_factory=list)
    truncated: set[str] = field(default_factory=set)
    unreached_by_depth: int = 0  # 入口から届くが深さの上限で切った危険な呼び出し（概数）


def _sha(obj: object) -> str:
    return hashlib.sha256(json.dumps(obj, separators=(",", ":")).encode()).hexdigest()


def _chars_est(fn: Function | None, span: Span, full_chars: int, full_lines: int) -> int:
    if fn is not None and not span.trimmed:
        return fn.chars
    if full_lines <= 0:
        return 0
    return (full_chars * span.lines + full_lines - 1) // full_lines


def _union_lines(spans: Sequence[Span]) -> int:
    seen: dict[str, set[int]] = {}
    for s in spans:
        seen.setdefault(s.path, set()).update(range(s.start, s.end + 1))
    return sum(len(v) for v in seen.values())


class _Builder:
    def __init__(self, cm: CodeMap, cfg: SliceConfig) -> None:
        self.cm = cm
        self.cfg = cfg
        self.out = SliceSet()
        self.module_chars = {m.path: (m.chars, m.lines) for m in cm.modules}
        self.sinks_by_fid: dict[int, list[Sink]] = {}
        for s in cm.sinks:
            if s.fid is not None:
                self.sinks_by_fid.setdefault(s.fid, []).append(s)
        # 呼び出し先（同じ呼び出し先は最初の行だけ）。
        adj: dict[int, dict[int, Call]] = {}
        for c in sorted(cm.calls, key=lambda c: (c.caller, c.line, c.callee)):
            if c.how == "name" and not cfg.use_name_edges:
                continue
            if c.caller == c.callee:
                continue
            adj.setdefault(c.caller, {}).setdefault(c.callee, c)
        self.adj: dict[int, list[Call]] = {}
        for caller, targets in adj.items():
            lst = sorted(targets.values(), key=lambda c: (c.line, c.callee))
            if len(lst) > cfg.max_fanout:
                self.out.truncated.add("fanout_limit")
                lst = lst[: cfg.max_fanout]
            self.adj[caller] = lst
        self.dist = self._dist_to_sink()
        self.entry_kinds: dict[int, list[str]] = {}
        for e in cm.entries:
            self.entry_kinds.setdefault(e.fid, []).append(e.kind)
        self.seen_ids: set[str] = set()
        self.sinks_on_entry_paths: set[tuple[str, int, str, str]] = set()

    def _dist_to_sink(self) -> dict[int, int]:
        """各関数から危険な呼び出しを含む関数までの最短の段数（届かなければ無い）。"""

        rev: dict[int, list[int]] = {}
        for caller, lst in self.adj.items():
            for c in lst:
                rev.setdefault(c.callee, []).append(caller)
        dist: dict[int, int] = {}
        q: deque[int] = deque()
        for fid in sorted(self.sinks_by_fid):
            dist[fid] = 0
            q.append(fid)
        while q:
            cur = q.popleft()
            if dist[cur] >= self.cfg.max_depth:
                continue
            for prev in rev.get(cur, []):
                if prev not in dist:
                    dist[prev] = dist[cur] + 1
                    q.append(prev)
        return dist

    # --- スパンと予算 -------------------------------------------------------------------
    def _spans_for(self, path_fids: Sequence[int], focus: Sequence[int]) -> tuple[list[Span], bool]:
        fns = [self.cm.functions[f] for f in path_fids]
        spans = [Span(f.path, f.qual, f.start, f.end, f.fid) for f in fns]
        if self._fits(spans):
            return spans, False
        for w in (self.cfg.window, self.cfg.window_min):
            trimmed = [self._window(s, foc, w) for s, foc in zip(spans, focus, strict=True)]
            if self._fits(trimmed):
                return trimmed, False
        return trimmed, True

    @staticmethod
    def _window(span: Span, focus: int, w: int) -> Span:
        start = max(span.start, focus - w)
        end = min(span.end, focus + w)
        if start == span.start and end == span.end:
            return span
        return Span(span.path, span.qual, start, end, span.fid, trimmed=True)

    def _est(self, spans: Sequence[Span]) -> int:
        total = 0
        for s in spans:
            fn = self.cm.functions[s.fid] if s.fid is not None else None
            if fn is not None:
                total += _chars_est(fn, s, fn.chars, fn.end - fn.start + 1)
            else:
                mc, ml = self.module_chars.get(s.path, (0, 0))
                total += _chars_est(None, s, mc, ml)
        return total

    def _fits(self, spans: Sequence[Span]) -> bool:
        return _union_lines(spans) <= self.cfg.max_lines and self._est(spans) <= self.cfg.max_chars

    # --- 生成 -----------------------------------------------------------------------------
    def _emit(
        self,
        *,
        kind: str,
        entry: EntryRef | None,
        sink: Sink | None,
        spans: list[Span],
        over: bool,
        depth: int,
        via_name: bool,
        chain: Sequence[tuple[str, str]],
        ordinal: int,
    ) -> None:
        if len(self.out.slices) >= self.cfg.max_slices:
            self.out.truncated.add("slice_limit")
            return
        sid = _sha(
            {
                "spans": [[s.path, s.qual, s.start, s.end] for s in spans],
                "sink": [sink.path, sink.line, sink.kind, sink.callee] if sink else None,
            }
        )
        if sid in self.seen_ids:
            return
        self.seen_ids.add(sid)
        path_key = _sha(
            {
                "kind": kind,
                "entry": list(entry.kinds) if entry else [],
                "chain": [list(c) for c in chain],
                "sink": [sink.kind, sink.callee, ordinal] if sink else None,
            }
        )
        if sink is None:
            priority = 10
        elif kind == "entry":
            priority = 100 - 10 * sink.tier - depth
        else:
            priority = 50 - 10 * sink.tier
        self.out.slices.append(
            Slice(
                id=sid,
                path_key=path_key,
                kind=kind,
                entry=entry,
                sink=sink,
                spans=tuple(spans),
                lines=_union_lines(spans),
                chars_est=self._est(spans),
                depth=depth,
                priority=priority,
                via_name=via_name,
                over_budget=over,
            )
        )

    def _ordinal(self, sink: Sink) -> int:
        """同じ関数の中で同じ種類・名前の危険な呼び出しの何番目か（行に依らない鍵のため）。"""

        same = [
            s
            for s in (self.sinks_by_fid.get(sink.fid, []) if sink.fid is not None else [])
            if s.kind == sink.kind and s.callee == sink.callee
        ]
        return next((i for i, s in enumerate(same) if s.line == sink.line), 0)

    def entry_paths(self) -> None:
        for fid in sorted(self.entry_kinds):
            if fid not in self.dist:
                continue
            fn = self.cm.functions[fid]
            ref = EntryRef(fid, fn.path, fn.qual, tuple(sorted(set(self.entry_kinds[fid]))))
            count = 0
            # 反復の深さ優先探索: (関数の並び, 次へ進む呼び出し行の並び, 名前解決を含むか)
            stack: list[tuple[list[int], list[int], bool]] = [([fid], [], False)]
            while stack:
                path, lines, via = stack.pop()
                cur = path[-1]
                depth = len(path) - 1
                for sink in self.sinks_by_fid.get(cur, []):
                    if count >= self.cfg.max_paths_per_entry:
                        self.out.truncated.add("path_limit")
                        break
                    focus = [*lines, sink.line]
                    spans, over = self._spans_for(path, focus)
                    chain = [(self.cm.functions[f].path, self.cm.functions[f].qual) for f in path]
                    self._emit(
                        kind="entry",
                        entry=ref,
                        sink=sink,
                        spans=spans,
                        over=over,
                        depth=depth,
                        via_name=via,
                        chain=chain,
                        ordinal=self._ordinal(sink),
                    )
                    self.sinks_on_entry_paths.add(sink.key)
                    count += 1
                if count >= self.cfg.max_paths_per_entry:
                    break
                remaining = self.cfg.max_depth - depth
                if remaining <= 0:
                    continue
                nxt = []
                for c in self.adj.get(cur, []):
                    d = self.dist.get(c.callee)
                    if d is None or d > remaining - 1 or c.callee in path:
                        continue
                    nxt.append(c)
                for c in reversed(nxt):
                    stack.append(([*path, c.callee], [*lines, c.line], via or c.how == "name"))

    def sink_only(self) -> None:
        for sink in sorted(self.cm.sinks, key=lambda s: s.key):
            if sink.key in self.sinks_on_entry_paths:
                continue
            if sink.fid is not None:
                fn = self.cm.functions[sink.fid]
                spans, over = self._spans_for([sink.fid], [sink.line])
                chain = [(fn.path, fn.qual)]
            else:
                span = Span(sink.path, MODULE_SCOPE, sink.start, sink.end, None)
                spans, over = [span], False
                if not self._fits(spans):
                    spans = [self._window(span, sink.line, self.cfg.window)]
                    over = not self._fits(spans)
                chain = [(sink.path, MODULE_SCOPE)]
            self._emit(
                kind="sink-only",
                entry=None,
                sink=sink,
                spans=spans,
                over=over,
                depth=0,
                via_name=False,
                chain=chain,
                ordinal=self._ordinal(sink),
            )

    def entry_only(self) -> None:
        covered = {sp.fid for sl in self.out.slices for sp in sl.spans if sp.fid is not None}
        for fid in sorted(self.entry_kinds):
            if fid in covered:
                continue
            fn = self.cm.functions[fid]
            ref = EntryRef(fid, fn.path, fn.qual, tuple(sorted(set(self.entry_kinds[fid]))))
            spans, over = self._spans_for([fid], [fn.start])
            self._emit(
                kind="entry-only",
                entry=ref,
                sink=None,
                spans=spans,
                over=over,
                depth=0,
                via_name=False,
                chain=[(fn.path, fn.qual)],
                ordinal=0,
            )


def slice_sort_key(s: Slice) -> tuple[int, str, int, str]:
    first = s.spans[0]
    anchor = (s.sink.path, s.sink.line) if s.sink is not None else (first.path, first.start)
    return (-s.priority, anchor[0], anchor[1], s.id)


def build_slices(cm: CodeMap, cfg: SliceConfig | None = None) -> SliceSet:
    """コードの地図からスライスを作る（決定的）。優先度の高い順に並べて返す。"""

    b = _Builder(cm, cfg or SliceConfig())
    b.entry_paths()
    b.sink_only()
    b.entry_only()
    out = b.out
    out.slices.sort(key=slice_sort_key)
    entry_fids = set(b.entry_kinds)
    reached = {s.sink.key for s in out.slices if s.kind == "entry" and s.sink is not None}
    # 入口から（深さ無制限なら）届くが、上限で届かなかった危険な呼び出しの数（参考値）
    reach_all: set[int] = set()
    q = deque(sorted(entry_fids))
    reach_all.update(entry_fids)
    while q:
        cur = q.popleft()
        for c in b.adj.get(cur, []):
            if c.callee not in reach_all:
                reach_all.add(c.callee)
                q.append(c.callee)
    out.unreached_by_depth = sum(
        1 for s in cm.sinks if s.fid is not None and s.fid in reach_all and s.key not in reached
    )
    return out
