"""コードの地図（AL-048）の切り出しを、AI レビュー（AL-049）が読む JSON に書き出す（開発・評価用）。

対象ごとに、スパンの和集合が --budget-lines に収まるまで切り出しを採る（選び方は下の --strategy）。
legacy では優先度順（slice_sort_key）で、危険な呼び出しを持たない「入口だけ」の切り出しは除外する。
class_hint は危険な呼び出しの種類から決める（正解データは使わない）。

ファイル単位の第 2 パス（--file-pass-lines）: 危険な呼び出しの関数だけでは読めない論理の欠陥
（署名検証・リダイレクト判定・認可など）のため、ファイルを「危険な呼び出しの数 + パスに含まれる
一般的なセキュリティ語の数 × 5」で順位づけし、対象ごとに予算行数まで丸ごと読む。AI レビューの
上限（1 スパン 400 行・送信コード 24,000 文字）を超えないよう、ファイルを窓に分けて切り出す。
語の一覧は cve2 の取りこぼしを見た後に作ったため、cve2 での効果は楽観的（cve で別途確認すること）。

選び方（--strategy、AL-062）:
- coverage（既定）: ``aegis_adapters.codemap.budget.coverage_order`` の順（危険な呼び出し
  ごとに 1 つ・種類ごとに順番に → 入口だけ → 名前にセキュリティ語を含む関数 → 別の経路）で、
  スパンの和集合が --budget-lines に収まるものを採る。第 2 パスは上と同じ順位のファイルを、
  既に読んだ行を数えずに丸ごと読み、余った予算でセキュリティ語を含む関数を読む（和集合が
  第 1 パス + --file-pass-lines 以内）。入口だけ・セキュリティ語の関数は危険な呼び出しを
  持たないため、sink は関数の先頭行（label は entry-only / security-relevant）、class_hint は null。
- legacy: AL-048/049 と同じ（危険な呼び出しを持つスライスだけを優先度順、第 2 パスは
  ファイルの行数で数える）。

    uv run python scripts/codemap_export_slices.py --set cve2 --workdir DIR --out slices.json \\
        [--budget-lines 2000] [--file-pass-lines 5000] [--strategy coverage|legacy]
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
STRATEGIES = ("coverage", "legacy")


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


def _windows_of(target: str, snap: Path, path: str) -> list[dict[str, Any]]:
    text = (snap / path).read_text(encoding="utf-8", errors="replace")
    out = []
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


def slice_record(target: str, s: Any, fstart: dict[int, int]) -> dict[str, Any]:
    """codemap の Slice → AI レビューの入力形式（slice_from_mapping が受ける dict）。"""

    entry = None
    if s.entry is not None and s.entry.fid in fstart:
        entry = {"path": s.entry.path, "line": fstart[s.entry.fid], "label": "entry"}
    if s.sink is not None:
        sink = {"path": s.sink.path, "line": s.sink.line, "label": s.sink.kind}
        hint = KIND_HINT.get(s.sink.kind)
    else:
        first = s.spans[0]
        label = "entry-only" if s.kind == "entry-only" else "security-relevant"
        sink = {"path": first.path, "line": first.start, "label": label}
        hint = None
    return {
        "id": f"{target}/{s.id}",
        "entry": entry,
        "sink": sink,
        "spans": [[sp.path, sp.start, sp.end] for sp in s.spans],
        "class_hint": hint,
    }


def select_coverage(
    target: str, snap: Path, cm: Any, budget: int, file_budget: int
) -> list[dict[str, Any]]:
    """AL-062 の選び方（--strategy coverage）。"""

    from aegis_adapters.codemap.budget import (
        Reader,
        coverage_order,
        relevance_slices,
        select_within_budget,
    )
    from aegis_adapters.codemap.slicer import SliceConfig, build_slices

    cfg = SliceConfig()
    fstart = {f.fid: f.start for f in cm.functions}
    ss = build_slices(cm, cfg)
    relevant = relevance_slices(cm, cfg)
    reader = Reader(budget)
    chosen = select_within_budget(coverage_order(ss, relevant), reader)
    out = [slice_record(target, s, fstart) for s in chosen]
    if file_budget <= 0:
        return out
    cap = reader.used + file_budget
    sinks: dict[str, int] = {}
    for sk in cm.sinks:
        sinks[sk.path] = sinks.get(sk.path, 0) + 1
    ranked = sorted(
        (m for m in cm.modules if m.lines > 0 and file_score(m.path, sinks.get(m.path, 0)) > 0),
        key=lambda m: (-file_score(m.path, sinks.get(m.path, 0)), m.lines, m.path),
    )
    for m in ranked:
        if reader.cost([(m.path, 1, m.lines)]) > 0 and reader.take([(m.path, 1, m.lines)], cap):
            out += _windows_of(target, snap, m.path)
    taken = {s.id for s in chosen}
    for s in relevant:
        if s.id in taken:
            continue
        spans = [(sp.path, sp.start, sp.end) for sp in s.spans]
        if reader.cost(spans) > 0 and reader.take(spans, cap):
            out.append(slice_record(target, s, fstart))
    return out


def export_target(
    t: bo.Target,
    repo: Path,
    snap_root: Path,
    budget: int,
    file_budget: int = 0,
    strategy: str = "coverage",
) -> list[dict[str, Any]]:
    sys.path.insert(0, str(bo.ROOT / "apps" / "api" / "src"))
    from aegis_adapters.codemap.runner import run_codemap
    from aegis_adapters.codemap.slicer import SliceConfig, build_slices, slice_sort_key
    from aegis_api.snapshot import export_snapshot

    if strategy not in STRATEGIES:
        raise ValueError(f"unknown strategy: {strategy}")
    snap = snap_root / t.name
    rev = bo.subset_commit(t, repo) if t.include else t.commit
    export_snapshot(repo, rev, snap)
    run = run_codemap(snap)
    if run.codemap is None:
        raise SystemExit(f"{t.name}: code map failed: {run.problems}")
    cm = run.codemap
    if strategy == "coverage":
        return select_coverage(t.name, snap, cm, budget, file_budget)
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
    # 既定は精度優先（2026-12-02 利用者の判断）: cve3 での 1 回限りの評価で最も多くの勧告を含んだ
    # coverage・2,000 行 + ファイル単位 5,000 行（33/40）。読む行数は従来の同構成の
    # 約 1.27 倍（AL-062）。
    ap.add_argument("--budget-lines", type=int, default=2_000)
    ap.add_argument(
        "--file-pass-lines",
        type=int,
        default=5_000,
        help="ファイル単位の第 2 パスの予算（0 で無効）",
    )
    ap.add_argument(
        "--strategy",
        choices=STRATEGIES,
        default="coverage",
        help="coverage: AL-062 の選び方（既定）、legacy: AL-048/049 と同じ",
    )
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
        got = export_target(
            t, repos[t.name], snap_root, args.budget_lines, args.file_pass_lines, args.strategy
        )
        print(f"{t.name}: {len(got)} slices")
        slices += got
    args.out.write_text(json.dumps({"slices": slices}, indent=1), encoding="utf-8")
    print(f"total {len(slices)} slices -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
