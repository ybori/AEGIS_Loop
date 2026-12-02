"""盲検査読（AL-049）の補助: 査読パケットを分担ファイルに束ね、結果を切り出しへ戻す（評価用）。

    shard: パケット（--export-review-packets の出力）→ 重複行をまとめた N 個の分担ファイル
    merge: 査読者の出力（[{target,class,path,line,...}] の配列）→ {slice_id: {"hypotheses": [...]}}

査読者には分担ファイルと SYSTEM.txt だけを渡し、正解データ・リポジトリ・Web を見せないこと。
仮説は、その行を含む切り出しのうち仮説の少ないものに割り当てる（範囲外の行は捨てて数える）。

    uv run python scripts/blind_review_shards.py shard --packets DIR --out DIR [--n 8]
    uv run python scripts/blind_review_shards.py merge --slices slices.json --out hyp.json HYP...
"""

from __future__ import annotations

import argparse
import collections
import json
import re
from pathlib import Path
from typing import Any

_LINE = re.compile(r"(\d+): ?(.*)", re.S)  # fullmatch（AL-083。re.S なので結果は同じ）
_KEYS = (
    "class",
    "path",
    "line",
    "confidence",
    "rationale",
    "source_description",
    "sink_description",
)


def shard(packets: Path, out: Path, n: int) -> None:
    idx = json.loads((packets / "index.json").read_text(encoding="utf-8"))
    lines: dict[tuple[str, str], dict[int, str]] = collections.defaultdict(dict)
    paths: dict[str, list[tuple[Any, Any]]] = collections.defaultdict(list)
    system = ""
    for p in idx["packets"]:
        d = json.loads((packets / p["file"]).read_text(encoding="utf-8"))
        system = d["system_prompt"]
        data = json.loads(d["user_message"].split("\n", 1)[1].rsplit("\nReturn only", 1)[0])
        t = d["slice_id"].split("/")[0]
        for sp in data["spans"]:
            for line in sp["code"].split("\n"):
                m = _LINE.fullmatch(line)
                if m:
                    lines[(t, sp["path"])][int(m.group(1))] = m.group(2)
        paths[t].append((data.get("class_hint"), data.get("path_summary")))
    size = collections.Counter(
        {
            t: sum(len(x) + 8 for (tt, _), m in lines.items() if tt == t for x in m.values())
            for t in paths
        }
    )
    shards: list[list[str]] = [[] for _ in range(n)]
    tot = [0] * n
    for t, s in size.most_common():
        i = tot.index(min(tot))
        shards[i].append(t)
        tot[i] += s
    out.mkdir(parents=True, exist_ok=True)
    (out / "SYSTEM.txt").write_text(system, encoding="utf-8")
    for i, ts in enumerate(shards):
        buf: list[str] = []
        for t in ts:
            buf.append(f"\n######## TARGET {t}\n")
            buf.append(
                "Paths of interest (class_hint | entry -> sink), "
                "from a rule-based code map; hints may be wrong:\n"
            )
            for ch, ps in dict.fromkeys(paths[t]):
                buf.append(f"  - {ch} | {ps}\n")
            for (tt, path), rows in sorted(lines.items()):
                if tt != t:
                    continue
                buf.append(f"\n--- FILE {path}\n")
                prev = None
                for ln in sorted(rows):
                    if prev is not None and ln != prev + 1:
                        buf.append("     ...\n")
                    buf.append(f"{ln}: {rows[ln]}\n")
                    prev = ln
        (out / f"shard-{i}.txt").write_text("".join(buf), encoding="utf-8")
        print(i, ts, tot[i])


def merge(slices_file: Path, out: Path, hyps: list[Path]) -> None:
    sl = json.loads(slices_file.read_text(encoding="utf-8"))["slices"]
    res: dict[str, dict[str, list[dict[str, Any]]]] = {s["id"]: {"hypotheses": []} for s in sl}
    total = unplaced = 0
    for f in hyps:
        for h in json.loads(f.read_text(encoding="utf-8")):
            total += 1
            line = int(h["line"])
            cands = [
                s
                for s in sl
                if s["id"].startswith(h["target"] + "/")
                and any(p == h["path"] and a <= line <= b for p, a, b in s["spans"])
            ]
            if not cands:
                unplaced += 1
                continue
            best = min(cands, key=lambda s: len(res[s["id"]]["hypotheses"]))
            res[best["id"]]["hypotheses"].append({k: h[k] for k in _KEYS if k in h})
    out.write_text(json.dumps(res), encoding="utf-8")
    print(f"hypotheses {total} placed {total - unplaced} unplaced {unplaced}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("shard")
    a.add_argument("--packets", type=Path, required=True)
    a.add_argument("--out", type=Path, required=True)
    a.add_argument("--n", type=int, default=8)
    b = sub.add_parser("merge")
    b.add_argument("--slices", type=Path, required=True)
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("hyps", type=Path, nargs="+")
    args = ap.parse_args(argv)
    if args.cmd == "shard":
        shard(args.packets, args.out, args.n)
    else:
        merge(args.slices, args.out, args.hyps)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
