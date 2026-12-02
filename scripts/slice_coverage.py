#!/usr/bin/env python3
"""切り出し JSON に正解の位置が入っているか（読ませた範囲の上限）を数える（AL-061、AI 不使用）。

codemap_export_slices.py が書いた切り出し JSON とセットの正解（config/benchmark/
ground-truth*.json）を読み、正解の file:line がどれかの切り出しのスパン内にあるかを数える。
判定は ai_audit_bench.py の slice_coverage と同じ（同じ対象・同じパス・開始行 <= 行 <= 終了行、
許容幅なし）。箇所単位・勧告単位・「検出可能」限定・クラス別・対象別に出し、読ませる行数
（対象ごとのスパンの和集合）も併記する。

    uv run python scripts/slice_coverage.py --set cve3 --slices slices.json --out coverage.json
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "adapters" / "src"))
sys.path.insert(0, str(ROOT / "packages" / "core" / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchmark_oss as bo  # noqa: E402

from aegis_adapters.audit_review import Slice, load_slices_json  # noqa: E402


def coverage(slices: Sequence[Slice], truths: Sequence[bo.Truth]) -> dict[str, Any]:
    by_target: dict[str, list[Slice]] = {}
    for s in slices:
        by_target.setdefault(s.id.split("/", 1)[0], []).append(s)
    rows = [
        {
            "target": t.target,
            "advisory": t.advisory,
            "class": t.cls,
            "path": t.path,
            "line": t.line,
            "detectable": t.detectable,
            "covered": any(s.covers(t.path, t.line) for s in by_target.get(t.target, [])),
        }
        for t in truths
    ]

    def count(sel: list[dict[str, Any]]) -> dict[str, Any]:
        adv: dict[str, bool] = {}
        for r in sel:
            adv[r["advisory"]] = adv.get(r["advisory"], False) or r["covered"]
        return {
            "locations": len(sel),
            "locations_covered": sum(1 for r in sel if r["covered"]),
            "advisories": len(adv),
            "advisories_covered": sum(1 for v in adv.values() if v),
        }

    det_adv = {r["advisory"] for r in rows if r["detectable"]}
    lines: dict[str, int] = {}
    for target, ss in sorted(by_target.items()):
        read: dict[str, set[int]] = {}
        for s in ss:
            for sp in s.spans:
                read.setdefault(sp.path, set()).update(range(sp.start, sp.end + 1))
        lines[target] = sum(len(v) for v in read.values())
    return {
        "all": count(rows),
        "detectable_locations": count([r for r in rows if r["detectable"]]),
        "detectable_advisories": count([r for r in rows if r["advisory"] in det_adv]),
        "per_class": {
            c: count([r for r in rows if r["class"] == c])
            for c in sorted({r["class"] for r in rows})
        },
        "per_target": {
            n: count([r for r in rows if r["target"] == n])
            for n in sorted({r["target"] for r in rows})
        },
        "slices": len(slices),
        "lines_read_total": sum(lines.values()),
        "lines_read_per_target": lines,
        "items": rows,
    }


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--set", choices=bo.ADVISORY_SETS, required=True)
    ap.add_argument("--slices", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    targets, truth_path = bo._select(args.set)
    if truth_path is None:
        raise SystemExit(f"set {args.set} has no ground truth")
    names = {t.name for t in targets}
    slices = load_slices_json(json.loads(args.slices.read_text(encoding="utf-8")))
    unknown = sorted({s.id.split("/", 1)[0] for s in slices} - names)
    if unknown:
        raise SystemExit(f"slices for targets outside --set {args.set}: {unknown}")
    result = coverage(slices, bo.load_truth(truth_path))
    result["set"] = args.set
    result["slices_file"] = args.slices.name
    print(
        json.dumps({k: v for k, v in result.items() if k not in ("items", "per_target")}, indent=1)
    )
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
