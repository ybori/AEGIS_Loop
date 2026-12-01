"""コードの地図（AL-048）の切り出しを、AI レビュー（AL-049）が読む JSON に書き出す（開発・評価用）。

優先度順（slice_sort_key）に、対象ごとにスパンの和集合が --budget-lines に達するまで採る。
危険な呼び出しを持たない「入口だけ」の切り出しは AI レビューの入力形式に合わないため除外する。
class_hint は危険な呼び出しの種類から決める（正解データは使わない）。

    uv run python scripts/codemap_export_slices.py --set cve2 --workdir DIR --out slices.json \\
        [--budget-lines 1000]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchmark_oss as bo

# 危険な呼び出しの種類 → AI レビューの固定クラス（手がかり。判定には使わない）
KIND_HINT: dict[str, str | None] = {
    "command": "command-injection",
    "code-eval": "code-eval",
    "sql": "sql-injection",
    "deserialization": "deserialization",
    "template": "ssti",
    "xml": "xxe",
    "ldap": "other",
    "archive": "path-traversal",
    "ssrf": "ssrf",
    "redirect": "open-redirect",
    "file": "path-traversal",
    "html-output": "xss",
    "path-join": "path-traversal",
    "weak-crypto": None,
    "insecure-random": "insecure-random",
    "jwt": "jwt-verification",
    "config": None,
}


def export_target(t: bo.Target, repo: Path, snap_root: Path, budget: int) -> list[dict[str, Any]]:
    sys.path.insert(0, str(bo.ROOT / "apps" / "api" / "src"))
    from aegis_adapters.codemap.runner import run_codemap
    from aegis_adapters.codemap.slicer import SliceConfig, build_slices, slice_sort_key
    from aegis_api.snapshot import export_snapshot

    snap = snap_root / t.name
    rev = bo.subset_commit(t, repo) if t.include else t.commit
    export_snapshot(repo, rev, snap)
    run = run_codemap(snap)
    if run.codemap is None:
        raise SystemExit(f"{t.name}: code map failed: {run.problems}")
    cm = run.codemap
    fstart = {f.fid: f.start for f in cm.functions}
    ss = build_slices(cm, SliceConfig())
    out: list[dict[str, Any]] = []
    read: dict[str, set[int]] = {}
    used = 0
    for s in sorted(ss.slices, key=slice_sort_key):
        if s.sink is None:
            continue
        add = sum(
            1
            for sp in s.spans
            for ln in range(sp.start, sp.end + 1)
            if ln not in read.get(sp.path, set())
        )
        if used + add > budget:
            continue
        for sp in s.spans:
            read.setdefault(sp.path, set()).update(range(sp.start, sp.end + 1))
        used += add
        entry = None
        if s.entry is not None and s.entry.fid in fstart:
            entry = {"path": s.entry.path, "line": fstart[s.entry.fid], "label": "entry"}
        out.append(
            {
                "id": f"{t.name}/{s.id}",
                "entry": entry,
                "sink": {"path": s.sink.path, "line": s.sink.line, "label": s.sink.kind},
                "spans": [[sp.path, sp.start, sp.end] for sp in s.spans],
                "class_hint": KIND_HINT.get(s.sink.kind),
            }
        )
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--set", choices=bo.SET_NAMES, required=True)
    ap.add_argument("--workdir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--budget-lines", type=int, default=1_000)
    args = ap.parse_args(argv)
    targets, _truth = bo._select(args.set)
    workdir = args.workdir.resolve()
    repos = {t.name: bo.fetch_target(t, workdir / "src") for t in targets}
    snap_root = workdir / "export-snap"
    if snap_root.exists():
        import shutil

        shutil.rmtree(snap_root)
    snap_root.mkdir(parents=True)
    slices: list[dict[str, Any]] = []
    for t in targets:
        got = export_target(t, repos[t.name], snap_root, args.budget_lines)
        print(f"{t.name}: {len(got)} slices")
        slices += got
    args.out.write_text(json.dumps({"slices": slices}, indent=1), encoding="utf-8")
    print(f"total {len(slices)} slices -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
