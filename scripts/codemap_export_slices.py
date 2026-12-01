"""コードの地図（AL-048）の切り出しを、AI レビュー（AL-049）が読む JSON に書き出す（開発・評価用）。

優先度順（slice_sort_key）に、対象ごとにスパンの和集合が --budget-lines に達するまで採る。
危険な呼び出しを持たない「入口だけ」の切り出しは AI レビューの入力形式に合わないため除外する。
class_hint は危険な呼び出しの種類から決める（正解データは使わない）。

ファイル単位の第 2 パス（--file-pass-lines）: 危険な呼び出しの関数だけでは読めない論理の欠陥
（署名検証・リダイレクト判定・認可など）のため、ファイルを「危険な呼び出しの数 + パスに含まれる
一般的なセキュリティ語の数 × 5」で順位づけし、対象ごとに予算行数まで丸ごと読む。AI レビューの
上限（1 スパン 400 行・送信コード 24,000 文字）を超えないよう、ファイルを窓に分けて切り出す。
語の一覧は cve2 の取りこぼしを見た後に作ったため、cve2 での効果は楽観的（cve で別途確認すること）。

    uv run python scripts/codemap_export_slices.py --set cve2 --workdir DIR --out slices.json \\
        [--budget-lines 1000] [--file-pass-lines 0]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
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


# ファイル単位の第 2 パスの順位づけに使う一般的なセキュリティ語（パス名に対して照合）
FILE_KEYWORDS = re.compile(
    r"(auth|login|oauth|saml|jwt|jws|jwe|jose|token|session|cookie|crypt|secur|permission|acl|"
    r"redirect|upload|download|xml|yaml|template|render|sql|exec|shell|command|proxy|url|fetch|"
    r"sign|verify|password|secret|key)",
    re.IGNORECASE,
)
WINDOW_LINES = 300
WINDOW_CHARS = 20_000


def file_score(path: str, n_sinks: int) -> int:
    return n_sinks + 5 * len({m.lower() for m in FILE_KEYWORDS.findall(path)})


def file_windows(text: str) -> list[tuple[int, int]]:
    """ファイルを AI レビューの上限内の窓（開始行, 終了行）に分ける。"""

    lines = text.splitlines()
    out: list[tuple[int, int]] = []
    start = 1
    chars = 0
    for n, line in enumerate(lines, start=1):
        cost = len(line) + len(str(n)) + 3
        if n > start and (n - start >= WINDOW_LINES or chars + cost > WINDOW_CHARS):
            out.append((start, n - 1))
            start, chars = n, 0
        chars += cost
    if lines:
        out.append((start, len(lines)))
    return out


def file_pass(
    target: str, snap: Path, modules: list[tuple[str, int]], sinks: dict[str, int], budget: int
) -> list[dict[str, Any]]:
    """順位の高いファイルから予算まで丸ごと窓に分けて切り出す（大きすぎるファイルは飛ばす）。"""

    ranked = sorted(
        (m for m in modules if file_score(m[0], sinks.get(m[0], 0)) > 0),
        key=lambda m: (-file_score(m[0], sinks.get(m[0], 0)), m[1], m[0]),
    )
    out: list[dict[str, Any]] = []
    used = 0
    for path, n_lines in ranked:
        if n_lines == 0 or used + n_lines > budget:
            continue
        used += n_lines
        text = (snap / path).read_text(encoding="utf-8", errors="replace")
        for a, b in file_windows(text):
            digest = hashlib.sha256(f"{path}:{a}".encode()).hexdigest()[:32]
            out.append(
                {
                    "id": f"{target}/file-{digest}",
                    "entry": None,
                    "sink": {"path": path, "line": a, "label": "file-window"},
                    "spans": [[path, a, b]],
                    "class_hint": None,
                }
            )
    return out


def export_target(
    t: bo.Target, repo: Path, snap_root: Path, budget: int, file_budget: int = 0
) -> list[dict[str, Any]]:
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
    if file_budget > 0:
        sinks: dict[str, int] = {}
        for sk in cm.sinks:
            sinks[sk.path] = sinks.get(sk.path, 0) + 1
        modules = [(m.path, m.lines) for m in cm.modules]
        out += file_pass(t.name, snap, modules, sinks, file_budget)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--set", choices=bo.SET_NAMES, required=True)
    ap.add_argument("--workdir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--budget-lines", type=int, default=1_000)
    ap.add_argument("--file-pass-lines", type=int, default=0, help="ファイル単位の第 2 パスの予算")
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
        got = export_target(t, repos[t.name], snap_root, args.budget_lines, args.file_pass_lines)
        print(f"{t.name}: {len(got)} slices")
        slices += got
    args.out.write_text(json.dumps({"slices": slices}, indent=1), encoding="utf-8")
    print(f"total {len(slices)} slices -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
