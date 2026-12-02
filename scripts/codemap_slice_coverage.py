#!/usr/bin/env python3
"""書き出した切り出し（codemap_export_slices.py の JSON）の網羅率を AI なしで採点する（AL-062）。

正解（config/benchmark/ground-truth*.json の file:line）が、同じ対象のどれかの切り出しのスパンに
入る割合（切り出しの網羅率）を、箇所単位・勧告単位で出す。照合は AI レビューの採点と同じく
「スパンの中」（行差の許容なし、``audit_review.Slice.covers`` と同じ）で、参考に ±3 行も出す。
同じ予算での比較が正直になるよう、対象ごとに実際に読ませる量（スパンの和集合の行数・文字数、
重複込みの行数、切り出し数）も出す。文字数はスナップショット（書き出し時の ``export-snap``）
が残っていれば数える（読むだけで実行しない）。

    uv run python scripts/codemap_slice_coverage.py --set cve2 --slices slices.json \\
        [--snap-root WORK/export-snap] [--out coverage.json] [--misses]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchmark_oss as bo

Span = tuple[str, int, int]


def load_spans(path: Path) -> dict[str, list[Span]]:
    """切り出しの JSON → 対象名 → スパンの並び（id の先頭が対象名）。"""

    data = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, list[Span]] = {}
    for s in data["slices"]:
        target = str(s["id"]).split("/", 1)[0]
        for p, a, b in s["spans"]:
            out.setdefault(target, []).append((str(p), int(a), int(b)))
    return out


def count_slices(path: Path) -> dict[str, int]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, int] = {}
    for s in data["slices"]:
        t = str(s["id"]).split("/", 1)[0]
        out[t] = out.get(t, 0) + 1
    return out


def covered(spans: Sequence[Span], path: str, line: int, tol: int = 0) -> bool:
    return any(p == path and a - tol <= line <= b + tol for p, a, b in spans)


def union_lines(spans: Sequence[Span]) -> dict[str, set[int]]:
    seen: dict[str, set[int]] = {}
    for p, a, b in spans:
        seen.setdefault(p, set()).update(range(a, b + 1))
    return seen


def union_chars(snap: Path, lines: Mapping[str, set[int]]) -> int | None:
    """スナップショットの本文から和集合の文字数を数える（無ければ None）。"""

    if not snap.is_dir():
        return None
    total = 0
    for rel, nums in lines.items():
        f = snap / rel
        if not f.is_file() or f.is_symlink():
            return None
        text = f.read_text(encoding="utf-8", errors="replace").splitlines()
        total += sum(len(text[n - 1]) + 1 for n in nums if 0 < n <= len(text))
    return total


def score(
    truths: Sequence[Any],
    spans: Mapping[str, Sequence[Span]],
    targets: Sequence[str],
    snap_root: Path | None = None,
    n_slices: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    items = []
    for t in truths:
        sp = spans.get(t.target, [])
        items.append(
            {
                "target": t.target,
                "path": t.path,
                "line": t.line,
                "class": t.cls,
                "advisory": t.advisory,
                "detectable": t.detectable,
                "in": covered(sp, t.path, t.line),
                "in_tol3": covered(sp, t.path, t.line, bo.LINE_TOLERANCE),
            }
        )
    per_target = []
    for name in targets:
        u = union_lines(spans.get(name, []))
        row: dict[str, Any] = {
            "target": name,
            "slices": (n_slices or {}).get(name, 0),
            "lines_union": sum(len(v) for v in u.values()),
            "lines_sum": sum(b - a + 1 for _p, a, b in spans.get(name, [])),
            "files": len(u),
            "truths": sum(1 for i in items if i["target"] == name),
            "truths_in": sum(1 for i in items if i["target"] == name and i["in"]),
        }
        if snap_root is not None:
            row["chars_union"] = union_chars(snap_root / name, u)
        per_target.append(row)

    def rec(sel: Sequence[dict[str, Any]]) -> dict[str, Any]:
        return {
            "n": len(sel),
            "in": sum(1 for i in sel if i["in"]),
            "in_tol3": sum(1 for i in sel if i["in_tol3"]),
        }

    out: dict[str, Any] = {
        "loci": rec(items),
        "loci_detectable": rec([i for i in items if i["detectable"]]),
        "per_class": {
            c: rec([i for i in items if i["class"] == c])
            for c in sorted({i["class"] for i in items})
        },
    }
    groups: dict[str, list[dict[str, Any]]] = {}
    for i in items:
        if i["advisory"]:
            groups.setdefault(i["advisory"], []).append(i)
    if groups:
        out["advisories"] = {
            "n": len(groups),
            "in": sum(1 for g in groups.values() if any(i["in"] for i in g)),
            "in_tol3": sum(1 for g in groups.values() if any(i["in_tol3"] for i in g)),
        }
    lines = sorted(r["lines_union"] for r in per_target)
    out["read"] = {
        "lines_union_total": sum(lines),
        "lines_union_median": lines[len(lines) // 2] if lines else 0,
        "lines_union_max": lines[-1] if lines else 0,
        "lines_sum_total": sum(r["lines_sum"] for r in per_target),
        "slices_total": sum(r["slices"] for r in per_target),
    }
    if snap_root is not None:
        chars = [r.get("chars_union") for r in per_target]
        out["read"]["chars_union_total"] = (
            None if any(c is None for c in chars) else sum(c for c in chars if c is not None)
        )
    out["per_target"] = per_target
    out["items"] = items
    return out


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    ap.add_argument("--set", choices=bo.SET_NAMES, required=True)
    ap.add_argument("--slices", type=Path, required=True)
    ap.add_argument("--snap-root", type=Path, help="書き出し時のスナップショット（文字数用）")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--misses", action="store_true", help="範囲に入らなかった正解を表示")
    args = ap.parse_args(argv)
    targets, truth_path = bo._select(args.set)
    if truth_path is None:
        raise SystemExit(f"set {args.set} has no ground truth")
    truths = bo.load_truth(truth_path)
    res = score(
        truths,
        load_spans(args.slices),
        [t.name for t in targets],
        args.snap_root,
        count_slices(args.slices),
    )
    res["set"] = args.set
    summary = {k: v for k, v in res.items() if k not in ("items", "per_target")}
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    if args.misses:
        for i in res["items"]:
            if not i["in"]:
                print(f"  MISS {i['target']}:{i['path']}:{i['line']} {i['class']} {i['advisory']}")
    if args.out is not None:
        args.out.write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
