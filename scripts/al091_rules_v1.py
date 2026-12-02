"""判定の規則 v1（AL-091 の事前登録で凍結）の写し。**評価用だけ。製品のパッケージには無い。**

AL-095 で、製品のパッケージ（``aegis_adapters.active_confirm``）から v1 の入口
（``link_hypotheses``・``classify``）を除いた。v1 は偽の confirmed（同じ関数の中のおとり）と誤った
refuted（上限で切った入口）を出すことが分かっている（AL-091 の記録 §4、AL-093）。新しい判定は v2
（``active_confirm.link_hypotheses_by_branch``・``classify_by_branch``）だけで行う。

ここに残すのは、AL-091 の記録（docs/evidence/data/al091-record-*.json）を送り直さずに v1 で
再現するため（``scripts/al091_confirm.py rescore``）と、AL-091 の手順どおりの開発時の実行
（``run --rules v1``）のためだけ。中身は AL-093 の時点（``eba7c0d``）の ``active_confirm`` の
v1 の関数の写しで、変えない（記録の再現で一致を確かめる: tests/unit/test_al095_retire_v1.py）。

- scripts/ はパッケージではなく、``aegis_adapters``・``aegis_api``・``aegis_core`` からは import
  できない（試験で固定する）。
- 入力の型（``Hypothesis``・``RegisteredEntry``・``HypothesisLink``・``SendPlan``・``Execution``・
  ``Outcome``）と定数は製品のものを使う（データの形は v1 と v2 で同じ）。規則（結び付けと分類）の
  関数は、製品の非公開の関数も含めてここに写す（製品側が変わっても v1 が変わらないように）。

プロセス起動・ネットワーク・動的評価・モデル（AI）の呼び出しは使わない。
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Final

from aegis_adapters.active_confirm import (
    CLASS_TO_PROBE,
    CONFIRMED,
    LINK_INCOMPLETE,
    LINKED,
    MAX_ENTRIES_PER_HYPOTHESIS,
    NO_LINKED_ENTRY,
    NOT_IN_CATALOG,
    REFUTED,
    UNKNOWN,
    Execution,
    Hypothesis,
    HypothesisLink,
    Outcome,
    RegisteredEntry,
    RegistrationError,
    SendPlan,
)
from aegis_adapters.codemap.graph import MAX_CALL_DEPTH, CodeGraph
from aegis_core.safety import BoundaryStatus, Reason

RULES_V1: Final = "aegis-confirm-rules-v1"  # AL-091（関数の単位の結び付け。凍結）

_VERIFIED = BoundaryStatus.VERIFIED.value
_CONTRACT_ERRORS = frozenset({"LabContractError", "TypeError"})


def _innermost(graph: CodeGraph, file: str, line: int) -> int | None:
    """``function_at`` と同じ規則で、行を含む最も内側の関数（無ければ None）。"""

    lines = graph.lines.get(file)
    if lines is None or not 1 <= line <= lines:
        raise RegistrationError("hypothesis file/line is not in the code map")
    hits = [f for f in graph.functions if f.path == file and f.start <= line <= f.end]
    if not hits:
        return None
    return max(hits, key=lambda f: (f.start, -f.end, f.fid)).fid


def _entry_fid(graph: CodeGraph, fn: tuple[str, str]) -> int:
    found = [f.fid for f in graph.functions if (f.path, f.qual) == fn]
    if len(found) != 1:
        raise RegistrationError("registered entry function is not (uniquely) in the code map")
    return found[0]


def _reach(graph: CodeGraph, src: int, dst: int) -> str:
    """入口の関数 src から仮説の関数 dst へ、呼び出しの辺で深さ 3 まで（``callees_of`` と同じ）。"""

    if src == dst:
        return LINKED
    incomplete = graph.map_incomplete
    seen = {src}
    frontier = [src]
    for _depth in range(MAX_CALL_DEPTH):
        nxt: list[int] = []
        for cur in frontier:
            if graph.functions[cur].unresolved or graph.gaps_by_fid.get(cur):
                incomplete = True
            for call in graph.out_edges.get(cur, []):
                if call.callee == dst:
                    return LINKED
                if graph.functions[call.callee].decorated:
                    incomplete = True
                if call.callee not in seen:
                    seen.add(call.callee)
                    nxt.append(call.callee)
        frontier = sorted(nxt)
    if any(
        graph.out_edges.get(f) or graph.gaps_by_fid.get(f) or graph.functions[f].unresolved
        for f in frontier
    ):
        incomplete = True
    return LINK_INCOMPLETE if incomplete else NO_LINKED_ENTRY


def link_hypotheses(
    hypotheses: Sequence[Hypothesis], entries: Sequence[RegisteredEntry], graph: CodeGraph
) -> dict[str, HypothesisLink]:
    """v1: 仮説の関数へ、入口に登録した関数から地図で届けば結び付ける（関数の単位）。"""

    entry_fids = {e.id: _entry_fid(graph, e.function) for e in entries if e.function is not None}
    ordered = sorted(entries, key=lambda e: e.id)
    out: dict[str, HypothesisLink] = {}
    for h in sorted(hypotheses, key=lambda h: h.id):
        fid = _innermost(graph, h.file, h.line)
        probe = CLASS_TO_PROBE.get(h.cls)
        if probe is None:
            out[h.id] = HypothesisLink(h.id, None, NOT_IN_CATALOG, (), ())
            continue
        linked: list[str] = []
        incomplete = False
        for e in ordered:
            efid = entry_fids.get(e.id)
            if efid is None:
                continue  # 関数を登録していない入口は結び付けられない
            if fid is None:
                incomplete = incomplete or graph.map_incomplete
                continue
            status = _reach(graph, efid, fid)
            if status == LINKED:
                linked.append(e.id)
            elif status == LINK_INCOMPLETE:
                incomplete = True
        if linked:
            planned = tuple(linked[:MAX_ENTRIES_PER_HYPOTHESIS])
            out[h.id] = HypothesisLink(h.id, probe, LINKED, tuple(linked), planned)
        else:
            status = LINK_INCOMPLETE if incomplete else NO_LINKED_ENTRY
            out[h.id] = HypothesisLink(h.id, probe, status, (), ())
    return out


def _stop_reason(ex: Execution) -> str:
    if ex.lab_error is not None:
        return "lab_error"
    if Reason.BOUNDARY_NOT_VERIFIED.value in ex.stop_reasons:
        return "boundary_not_verified"
    return "stopped"


def classify(
    hypotheses: Sequence[Hypothesis],
    links: Mapping[str, HypothesisLink],
    plan: SendPlan,
    execution: Execution,
) -> dict[str, Outcome]:
    """v1: 仮説ごとに confirmed / refuted / unknown（理由つき）を決める。

    上限で切った入口の仮説も refuted にし得る（v1 の誤り。AL-093 の規則 2 で直した）。
    """

    planned_keys = {(p.entry, p.probe) for p in plan.pairs}
    boundary_lost = any(c != _VERIFIED for c in execution.boundary_checks)
    broken = execution.lab_error in _CONTRACT_ERRORS
    out: dict[str, Outcome] = {}
    for h in sorted(hypotheses, key=lambda h: h.id):
        link = links[h.id]

        def unknown(reason: str, link: HypothesisLink = link) -> Outcome:
            return Outcome(link.hypothesis, UNKNOWN, reason, link.planned, link.truncated, (), None)

        if link.status == NOT_IN_CATALOG or link.probe is None:
            out[h.id] = unknown(NOT_IN_CATALOG)
            continue
        probe = link.probe
        if link.status != LINKED:
            hit_elsewhere = any(s.hit and s.probe == probe for s in execution.sends)
            out[h.id] = unknown("hit_unlinked" if hit_elsewhere else link.status)
            continue
        own = {(eid, probe) for eid in link.planned}
        if broken:
            out[h.id] = unknown("lab_error")
            continue
        if not own <= planned_keys:
            out[h.id] = unknown("stopped")
            continue
        own_sends = [s for s in execution.sends if (s.entry, s.probe) in own]
        good = [s for s in own_sends if s.hit and s.reached and s.boundary == _VERIFIED]
        if good:
            out[h.id] = Outcome(
                h.id,
                CONFIRMED,
                None,
                link.planned,
                link.truncated,
                tuple(sorted({s.entry for s in good})),
                min(s.index for s in good),
            )
            continue
        sent = {(s.entry, s.probe) for s in own_sends}
        if any(s.hit or s.boundary != _VERIFIED for s in own_sends):
            out[h.id] = unknown("boundary_not_verified")
        elif own - sent:
            if not execution.completed:
                out[h.id] = unknown(_stop_reason(execution))
            elif probe == "ssrf":
                out[h.id] = unknown("ssrf_without_canary")
            else:
                out[h.id] = unknown("lab_error")
        elif any(not s.reached for s in own_sends):
            out[h.id] = unknown("unreached")
        elif not execution.completed:
            out[h.id] = unknown(_stop_reason(execution))
        elif boundary_lost:
            out[h.id] = unknown("boundary_not_verified")
        else:
            out[h.id] = Outcome(h.id, REFUTED, None, link.planned, link.truncated, (), None)
    return out
