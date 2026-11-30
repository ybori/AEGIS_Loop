#!/usr/bin/env python3
"""意図的に脆弱な OSS 4 本で静的検出の適合率・再現率を測る（ベンチマーク）。

手順（再現可能）:
1. 4 対象を固定コミットで一時ディレクトリへ取得する（第三者コードはリポジトリに置かない）。
2. 製品と同じ export_snapshot で .git を含まない書き出しを作り、実 SemgrepScanner /
   GitleaksScanner（隔離 docker）で検査する。
3. 指摘をクラスへ写像し、config/benchmark/ground-truth.json（人手の正解）と
   (path, class, |行差| <= 3) で 1 対 1 に照合する。
4. 対象別・クラス別の TP/FP/FN、適合率・再現率（全体と「静的に検出可能」限定）を表示し、
   --out に JSON を書く。

採点範囲: 正解と同じく tests/・tests.py・test_*.py・migrations/・静的 JS（*.js）は除外する。
範囲外の指摘は数えず件数だけ報告する。
同じ正解に 2 件目以降が当たった指摘は「重複」として FP に数えない。

使い方:
    uv run python scripts/benchmark_oss.py --out /tmp/bench.json [--workdir DIR] [--clone-only]
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH = ROOT / "config" / "benchmark" / "ground-truth.json"
LINE_TOLERANCE = 3


@dataclass(frozen=True)
class Target:
    name: str
    url: str
    commit: str


TARGETS: tuple[Target, ...] = (
    Target(
        "pygoat",
        "https://github.com/adeyosemanputra/pygoat",
        "2aa4cc14f251e4a780e94e200aed6b36a5b15c21",
    ),
    Target(
        "dvga",
        "https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application",
        "a961308c02d1fb462b192681c336b0739e432da7",
    ),
    Target(
        "vulpy",
        "https://github.com/fportantier/vulpy",
        "5249cc8b05a1c37f6b2f757b1cf16a509c327122",
    ),
    Target(
        "dvpwa",
        "https://github.com/anxolerd/dvpwa",
        "4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756",
    ),
)

# AEGIS ルール id → 正解のクラス。Gitleaks の全ルールは hardcoded-secret。
RULE_CLASS: dict[str, str] = {
    "aegis.python.subprocess-shell-true": "command-injection",
    "aegis.python.yaml-unsafe-load": "yaml-load",
    "aegis.python.pickle-load": "deserialization",
    "aegis.python.eval-dynamic": "code-eval",
    "aegis.python.sql-string-build": "sql-injection",
    "aegis.python.weak-password-hash": "weak-password-hash",
    "aegis.python.template-injection": "ssti",
    "aegis.python.ssrf-request-url": "ssrf",
    "aegis.python.jwt-signature-not-verified": "jwt-verification",
    "aegis.python.debug-enabled": "debug-enabled",
    "aegis.python.hardcoded-secret-key": "hardcoded-secret",
    "aegis.python.template-autoescape-off": "xss",
    "aegis.python.path-from-parameter": "path-traversal",
    "aegis.html.template-safe-filter": "xss",
    "aegis.python.insecure-random-secret": "insecure-random",
    "aegis.python.xxe-external-entities": "xxe",
    "aegis.python.cookie-httponly-off": "other",
    "aegis.python.dynamic-import": "other",
}


def rule_class(scanner: str, rule_id: str) -> str:
    if scanner == "gitleaks":
        return "hardcoded-secret"
    return RULE_CLASS.get(rule_id, "other")


def in_scope(path: str) -> bool:
    """正解と同じ採点範囲（tests/・migrations/・静的 JS を除外）。"""

    parts = path.split("/")
    if any(p in ("tests", "test", "migrations") for p in parts[:-1]):
        return False
    name = parts[-1]
    return not (name.endswith(".js") or name.startswith("test_") or name == "tests.py")


@dataclass(frozen=True)
class Finding:
    target: str
    path: str
    line: int
    cls: str
    rule_id: str
    scanner: str


@dataclass(frozen=True)
class Truth:
    target: str
    path: str
    line: int
    cls: str
    detectable: bool
    note: str = ""


@dataclass
class MatchResult:
    tp: list[tuple[Finding, Truth]]
    fp: list[Finding]
    fn: list[Truth]
    duplicates: list[tuple[Finding, Truth]]


def match(
    findings: Sequence[Finding], truths: Sequence[Truth], tolerance: int = LINE_TOLERANCE
) -> MatchResult:
    """指摘と正解を 1 対 1 に照合する（同じ対象・パス・クラス、行差 tolerance 以内）。

    決定的にするため、指摘は (target, path, line, rule) 順に処理し、未使用の正解のうち
    行差が最小のものへ割り当てる。未使用の候補が無く、既に使用済みの正解に当たる指摘は
    重複（FP に数えない）、どの正解にも当たらない指摘は FP。
    """

    used: dict[int, Finding] = {}
    tp: list[tuple[Finding, Truth]] = []
    fp: list[Finding] = []
    dups: list[tuple[Finding, Truth]] = []
    order = sorted(findings, key=lambda f: (f.target, f.path, f.line, f.cls, f.rule_id))
    for f in order:
        cands = [
            (abs(t.line - f.line), i)
            for i, t in enumerate(truths)
            if t.target == f.target
            and t.path == f.path
            and t.cls == f.cls
            and abs(t.line - f.line) <= tolerance
        ]
        free = sorted(c for c in cands if c[1] not in used)
        if free:
            idx = free[0][1]
            used[idx] = f
            tp.append((f, truths[idx]))
        elif cands:
            dups.append((f, truths[min(cands)[1]]))
        else:
            fp.append(f)
    fn = [t for i, t in enumerate(truths) if i not in used]
    return MatchResult(tp=tp, fp=fp, fn=fn, duplicates=dups)


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def metrics(res: MatchResult) -> dict[str, object]:
    """全体と「静的に検出可能」限定の TP/FP/FN・適合率・再現率。"""

    tp = len(res.tp)
    fp = len(res.fp)
    fn = len(res.fn)
    tp_d = sum(1 for _, t in res.tp if t.detectable)
    fn_d = sum(1 for t in res.fn if t.detectable)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "duplicates": len(res.duplicates),
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "detectable": {
            "tp": tp_d,
            "fn": fn_d,
            "precision": _ratio(tp_d, tp_d + fp),
            "recall": _ratio(tp_d, tp_d + fn_d),
        },
    }


def _subset(res: MatchResult, attr: str, value: str) -> MatchResult:
    """target または cls が value のものだけに絞る（Finding/Truth 共通の属性）。"""

    def keep(x: Finding | Truth) -> bool:
        return bool(getattr(x, attr) == value)

    return MatchResult(
        tp=[(f, t) for f, t in res.tp if keep(t)],
        fp=[f for f in res.fp if keep(f)],
        fn=[t for t in res.fn if keep(t)],
        duplicates=[(f, t) for f, t in res.duplicates if keep(t)],
    )


def summarize(res: MatchResult, targets: Iterable[str]) -> dict[str, Any]:
    classes = sorted({t.cls for _, t in res.tp} | {f.cls for f in res.fp} | {t.cls for t in res.fn})
    return {
        "overall": metrics(res),
        "per_target": {name: metrics(_subset(res, "target", name)) for name in targets},
        "per_class": {c: metrics(_subset(res, "cls", c)) for c in classes},
        "false_positives": [asdict(f) for f in res.fp],
        "false_negatives": [asdict(t) for t in res.fn],
        "duplicates": [{"finding": asdict(f), "truth": asdict(t)} for f, t in res.duplicates],
    }


def load_truth(path: Path = GROUND_TRUTH) -> list[Truth]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [
        Truth(
            target=e["target"],
            path=e["path"],
            line=int(e["line"]),
            cls=e["class"],
            detectable=bool(e["detectable"]),
            note=e.get("note", ""),
        )
        for e in data["items"]
    ]


# --- 実行（ネットワーク・docker が必要） -------------------------------------------


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=True, timeout=600
    )
    return proc.stdout.strip()


def fetch_target(t: Target, workdir: Path) -> Path:
    """固定コミットだけを浅く取得する。HEAD が固定コミットであることを確認する。"""

    dest = workdir / t.name
    if not dest.exists():
        dest.mkdir(parents=True)
        _git(dest, "init", "--quiet")
        _git(dest, "remote", "add", "origin", t.url)
        _git(dest, "fetch", "--quiet", "--depth", "1", "origin", t.commit)
        _git(dest, "-c", "advice.detachedHead=false", "checkout", "--quiet", "FETCH_HEAD")
    head = _git(dest, "rev-parse", "HEAD")
    if head != t.commit:
        raise SystemExit(f"{t.name}: HEAD {head} != pinned {t.commit}")
    return dest


def scan_target(t: Target, repo: Path, snap_root: Path) -> tuple[list[Finding], dict[str, Any]]:
    sys.path.insert(0, str(ROOT / "apps" / "api" / "src"))
    from aegis_adapters.base import ScanRequest
    from aegis_adapters.gitleaks import GitleaksScanner
    from aegis_adapters.semgrep import SemgrepScanner
    from aegis_api.snapshot import export_snapshot

    snap = snap_root / t.name
    info = export_snapshot(repo, t.commit, snap)
    req = ScanRequest(snapshot_dir=snap, profile="python-static-v1", project_id=t.name)
    findings: list[Finding] = []
    meta: dict[str, Any] = {"files": len(info.files), "scanners": {}}
    out_of_scope = 0
    for scanner in (SemgrepScanner(), GitleaksScanner()):
        result = scanner.scan(req)
        meta["scanners"][scanner.name] = {
            "status": result.status.value,
            "version": result.version,
            "observations": len(result.observations),
            "error_code": result.error_code,
        }
        if result.status.value not in ("success", "partial"):
            raise SystemExit(f"{t.name}/{scanner.name}: scan failed ({result.error_code})")
        for o in result.observations:
            if not in_scope(o.relative_path):
                out_of_scope += 1
                continue
            findings.append(
                Finding(
                    target=t.name,
                    path=o.relative_path,
                    line=o.line or 0,
                    cls=rule_class(scanner.name, o.rule_id),
                    rule_id=o.rule_id,
                    scanner=scanner.name,
                )
            )
    meta["out_of_scope_findings"] = out_of_scope
    return findings, meta


def _fmt(v: object) -> str:
    return "-" if v is None else f"{v:.3f}" if isinstance(v, float) else str(v)


def print_report(summary: dict[str, Any]) -> None:
    def row(name: str, m: dict[str, Any]) -> str:
        d = m["detectable"]
        return (
            f"{name:22} TP={m['tp']:>3} FP={m['fp']:>3} FN={m['fn']:>3} dup={m['duplicates']:>2}"
            f"  P={_fmt(m['precision'])} R={_fmt(m['recall'])}"
            f"  | detectable TP={d['tp']:>3} FN={d['fn']:>3} R={_fmt(d['recall'])}"
        )

    print(row("OVERALL", summary["overall"]))
    print("\n-- per target")
    for name, m in summary["per_target"].items():
        print(row(name, m))
    print("\n-- per class")
    for name, m in summary["per_class"].items():
        print(row(name, m))
    print("\n-- false positives")
    for f in summary["false_positives"]:
        print(f"  {f['target']}:{f['path']}:{f['line']} {f['cls']} ({f['rule_id']})")
    print("\n-- false negatives")
    for t in summary["false_negatives"]:
        flag = "D" if t["detectable"] else "L"
        print(f"  [{flag}] {t['target']}:{t['path']}:{t['line']} {t['cls']}")


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    ap.add_argument("--out", type=Path, required=True, help="結果 JSON の書き出し先")
    ap.add_argument("--workdir", type=Path, help="取得先（既定: 一時ディレクトリ、終了時に削除）")
    ap.add_argument("--clone-only", action="store_true", help="取得のみ（正解作成用）")
    args = ap.parse_args(argv)

    tmp: tempfile.TemporaryDirectory[str] | None = None
    if args.workdir is None:
        tmp = tempfile.TemporaryDirectory(prefix="aegis-bench-")
        workdir = Path(tmp.name)
    else:
        workdir = args.workdir.resolve()
        workdir.mkdir(parents=True, exist_ok=True)
    if ROOT in workdir.parents or workdir == ROOT:
        raise SystemExit("workdir must be outside the repository")
    try:
        repos = {t.name: fetch_target(t, workdir / "src") for t in TARGETS}
        if args.clone_only:
            print(json.dumps({k: str(v) for k, v in repos.items()}, indent=2))
            return 0
        snap_root = workdir / "snap"
        if snap_root.exists():
            shutil.rmtree(snap_root)
        snap_root.mkdir()
        findings: list[Finding] = []
        target_meta: dict[str, Any] = {}
        for t in TARGETS:
            f, meta = scan_target(t, repos[t.name], snap_root)
            findings += f
            target_meta[t.name] = meta | {"commit": t.commit}
        truths = load_truth()
        res = match(findings, truths)
        summary = summarize(res, [t.name for t in TARGETS])
        summary["line_tolerance"] = LINE_TOLERANCE
        summary["targets"] = target_meta
        summary["ground_truth_items"] = len(truths)
        summary["findings_in_scope"] = len(findings)
        print_report(summary)
        args.out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    finally:
        if tmp is not None:
            tmp.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
