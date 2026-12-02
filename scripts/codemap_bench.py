#!/usr/bin/env python3
"""コードの地図とスライスの「読めば届く」上限を測る（AL-048 / ADR-021 §K。AI モデルは使わない）。

benchmark_oss.py と同じ対象・同じ固定コミット・同じ書き出し（export_snapshot）・同じ採点範囲で、
隔離コンテナ内の解析器（codemap/analyzer.py）→ ホスト側のスライス作成を行い、正解の位置
（config/benchmark/ground-truth*.json の file:line）が **どれかのスライスのスパンに入るか（±3 行）**
を数える（スライス再現率）。入口からの経路のスライスと、危険な呼び出しだけのスライスを分けて出す。

これは「AI がスライスを読めば、原理的に見つけられる位置か」の上限であり、検出の再現率ではない
（読んだうえで正しく判断できるかは §L の AI レビューで別に測る）。

使い方（対象は benchmark_oss.py --clone-only で取得済みであること）:
    uv run python scripts/codemap_bench.py --set dev --workdir DIR --out /tmp/codemap-dev.json
        [--depth 4] [--max-lines 400] [--max-chars 24000]
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchmark_oss as bo

BUDGETS = (1_000, 2_000, 5_000, 10_000, 20_000, 50_000)
CODEMAP_SETS = ("dev", "heldout", "cve", "cve2", "cve3", "cve4")


def _covered(spans: Sequence[tuple[str, int, int]], path: str, line: int, tol: int) -> bool:
    return any(p == path and s - tol <= line <= e + tol for p, s, e in spans)


def _ratio(n: int, d: int) -> float | None:
    return None if d == 0 else round(n / d, 3)


def measure_target(
    t: bo.Target,
    repo: Path,
    snap_root: Path,
    truths: list[bo.Truth],
    cfg: Any,
) -> dict[str, Any]:
    sys.path.insert(0, str(bo.ROOT / "apps" / "api" / "src"))
    from aegis_adapters.codemap.coverage import coverage_metrics
    from aegis_adapters.codemap.runner import run_codemap
    from aegis_adapters.codemap.slicer import build_slices, slice_sort_key
    from aegis_api.snapshot import export_snapshot

    snap = snap_root / t.name
    rev = bo.subset_commit(t, repo) if t.include else t.commit
    info = export_snapshot(repo, rev, snap)
    dropped = [p for p, why in info.coverage_gaps if bo.target_in_scope(t, p)]
    if dropped:
        raise SystemExit(f"{t.name}: {len(dropped)} in-scope files not exported: {dropped[:5]}")
    t0 = time.monotonic()
    run = run_codemap(snap)
    analysis_s = time.monotonic() - t0
    if run.codemap is None:
        raise SystemExit(f"{t.name}: code map failed: {run.problems}")
    cm = run.codemap
    t1 = time.monotonic()
    ss = build_slices(cm, cfg)
    slicing_s = time.monotonic() - t1
    metrics = coverage_metrics(cm, ss)

    def spans_of(kind: str | None) -> list[tuple[str, int, int]]:
        return [
            (sp.path, sp.start, sp.end)
            for s in ss.slices
            if kind is None or s.kind == kind
            for sp in s.spans
        ]

    all_spans = spans_of(None)
    entry_spans = spans_of("entry")
    sink_spans = spans_of("sink-only")
    entry_only_spans = spans_of("entry-only")
    func_spans = [(f.path, f.start, f.end) for f in cm.functions]
    sink_lines = [(s.path, s.line, s.line) for s in cm.sinks]
    parsed = {m.path for m in cm.modules}
    tol = bo.LINE_TOLERANCE

    # 優先度順に読むときの、対象ごとの行数予算での到達（スパンの和集合で数える）
    order = sorted(ss.slices, key=slice_sort_key)
    budget_spans: dict[int, list[tuple[str, int, int]]] = {}
    read: dict[str, set[int]] = {}
    used = 0
    pending = sorted(BUDGETS)
    acc: list[tuple[str, int, int]] = []
    for s in order:
        add = 0
        for sp in s.spans:
            have = read.setdefault(sp.path, set())
            add += sum(1 for ln in range(sp.start, sp.end + 1) if ln not in have)
        while pending and used + add > pending[0]:
            budget_spans[pending.pop(0)] = list(acc)
        if not pending:
            break
        for sp in s.spans:
            read[sp.path].update(range(sp.start, sp.end + 1))
            acc.append((sp.path, sp.start, sp.end))
        used += add
    for b in pending:
        budget_spans[b] = list(acc)

    items = []
    for tr in truths:
        items.append(
            {
                "path": tr.path,
                "line": tr.line,
                "class": tr.cls,
                "detectable": tr.detectable,
                "advisory": tr.advisory,
                "ext": tr.path.rsplit(".", 1)[-1] if "." in tr.path else "",
                "parsed_file": tr.path in parsed,
                "in_function": _covered(func_spans, tr.path, tr.line, 0),
                "near_sink": _covered(sink_lines, tr.path, tr.line, tol),
                "any_slice": _covered(all_spans, tr.path, tr.line, tol),
                "entry_slice": _covered(entry_spans, tr.path, tr.line, tol),
                "sink_only_slice": _covered(sink_spans, tr.path, tr.line, tol),
                "entry_only_slice": _covered(entry_only_spans, tr.path, tr.line, tol),
                "budget": {
                    str(b): _covered(budget_spans[b], tr.path, tr.line, tol) for b in BUDGETS
                },
            }
        )
    in_scope_lines = sum(m.lines for m in cm.modules if bo.target_in_scope(t, m.path))
    scoped_slice_lines: dict[str, set[int]] = {}
    scoped_entry_lines: dict[str, set[int]] = {}
    for s in ss.slices:
        for sp in s.spans:
            if not bo.target_in_scope(t, sp.path):
                continue
            scoped_slice_lines.setdefault(sp.path, set()).update(range(sp.start, sp.end + 1))
            if s.kind == "entry":
                scoped_entry_lines.setdefault(sp.path, set()).update(range(sp.start, sp.end + 1))
    return {
        "target": t.name,
        "commit": t.commit,
        "complete": run.complete,
        "problems": list(run.problems),
        "analysis_seconds": round(analysis_s, 2),
        "slicing_seconds": round(slicing_s, 3),
        "metrics": metrics,
        "py_lines_in_scope": in_scope_lines,
        "slice_lines_in_scope_unique": sum(len(v) for v in scoped_slice_lines.values()),
        "entry_slice_lines_in_scope_unique": sum(len(v) for v in scoped_entry_lines.values()),
        "items": items,
    }


def summarize(rows: list[dict[str, Any]], advisory: bool) -> dict[str, Any]:
    items = [i for r in rows for i in r["items"]]
    keys = (
        "parsed_file",
        "in_function",
        "near_sink",
        "any_slice",
        "entry_slice",
        "sink_only_slice",
        "entry_only_slice",
    )

    def rec(sel: list[dict[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {"n": len(sel)}
        for k in keys:
            out[k] = sum(1 for i in sel if i[k])
        out["sink_only_not_entry"] = sum(
            1 for i in sel if i["sink_only_slice"] and not i["entry_slice"]
        )
        out["entry_only_not_other"] = sum(
            1
            for i in sel
            if i["entry_only_slice"] and not i["entry_slice"] and not i["sink_only_slice"]
        )
        out["budget"] = {str(b): sum(1 for i in sel if i["budget"][str(b)]) for b in BUDGETS}
        return out

    det = [i for i in items if i["detectable"]]
    py = [i for i in items if i["ext"] == "py"]
    summary: dict[str, Any] = {
        "all": rec(items),
        "detectable": rec(det),
        "py_only": rec(py),
        "per_class": {
            c: rec([i for i in items if i["class"] == c])
            for c in sorted({i["class"] for i in items})
        },
    }
    if advisory:
        groups: dict[str, list[dict[str, Any]]] = {}
        for i in items:
            groups.setdefault(i["advisory"], []).append(i)
        adv: dict[str, Any] = {"n": len(groups)}
        for k in (
            "any_slice",
            "entry_slice",
            "sink_only_slice",
            "entry_only_slice",
            "in_function",
            "near_sink",
        ):
            adv[k] = sum(1 for g in groups.values() if any(i[k] for i in g))
        det_groups = {a: g for a, g in groups.items() if any(i["detectable"] for i in g)}
        adv["detectable_n"] = len(det_groups)
        adv["detectable_any_slice"] = sum(
            1 for g in det_groups.values() if any(i["any_slice"] for i in g)
        )
        adv["budget"] = {
            str(b): sum(1 for g in groups.values() if any(i["budget"][str(b)] for i in g))
            for b in BUDGETS
        }
        summary["advisories"] = adv
    tot = {
        k: sum(r["metrics"][k] for r in rows)
        for k in (
            "functions_total",
            "functions_in_slices",
            "sinks_total",
            "sinks_reached_from_entry",
            "entry_functions",
            "calls_resolved",
            "calls_resolved_by_name",
            "calls_unresolved",
            "slices_total",
            "slices_entry",
            "slices_sink_only",
            "slices_entry_only",
            "slices_over_budget",
            "lines_total",
            "lines_in_slices_unique",
            "lines_in_entry_slices_unique",
            "lines_in_slices_sum",
        )
    }
    tot["py_lines_in_scope"] = sum(r["py_lines_in_scope"] for r in rows)
    tot["slice_lines_in_scope_unique"] = sum(r["slice_lines_in_scope_unique"] for r in rows)
    tot["entry_slice_lines_in_scope_unique"] = sum(
        r["entry_slice_lines_in_scope_unique"] for r in rows
    )
    tot["analysis_seconds"] = round(sum(r["analysis_seconds"] for r in rows), 1)
    tot["slicing_seconds"] = round(sum(r["slicing_seconds"] for r in rows), 2)
    tot["incomplete_targets"] = [r["target"] for r in rows if not r["complete"]]
    summary["totals"] = tot
    return summary


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    ap.add_argument("--set", choices=CODEMAP_SETS, default="dev")
    ap.add_argument("--workdir", type=Path, required=True, help="benchmark_oss.py の取得先")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--depth", type=int, default=4)
    ap.add_argument("--max-lines", type=int, default=400)
    ap.add_argument("--max-chars", type=int, default=24_000)
    args = ap.parse_args(argv)
    from aegis_adapters.codemap.slicer import SliceConfig

    cfg = SliceConfig(max_depth=args.depth, max_lines=args.max_lines, max_chars=args.max_chars)
    targets, truth_path = bo._select(args.set)
    if truth_path is None:
        raise SystemExit(f"set {args.set} has no ground truth")
    truths = bo.load_truth(truth_path)
    workdir = args.workdir.resolve()
    if bo.ROOT in workdir.parents or workdir == bo.ROOT:
        raise SystemExit("workdir must be outside the repository")
    snap_root = workdir / "snap-codemap"
    if snap_root.exists():
        shutil.rmtree(snap_root)
    snap_root.mkdir(parents=True)
    rows = []
    started = time.monotonic()
    for t in targets:
        repo = bo.fetch_target(t, workdir / "src")
        row = measure_target(t, repo, snap_root, [x for x in truths if x.target == t.name], cfg)
        rows.append(row)
        hit = sum(1 for i in row["items"] if i["any_slice"])
        print(
            f"{t.name:28s} truths {len(row['items']):3d} in-slice {hit:3d}"
            f" slices {row['metrics']['slices_total']:5d}"
            f" lines {row['metrics']['lines_in_slices_unique']:7d}"
            f"/{row['metrics']['lines_total']:7d}"
            f" {row['analysis_seconds']:6.1f}s{'' if row['complete'] else ' PARTIAL'}"
        )
    summary = summarize(rows, advisory=args.set in bo.ADVISORY_SETS)
    summary["set"] = args.set
    summary["config"] = {
        "max_depth": cfg.max_depth,
        "max_lines": cfg.max_lines,
        "max_chars": cfg.max_chars,
        "line_tolerance": bo.LINE_TOLERANCE,
    }
    summary["wall_seconds"] = round(time.monotonic() - started, 1)
    summary["targets"] = rows
    print(json.dumps({k: v for k, v in summary.items() if k != "targets"}, indent=1))
    args.out.write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
