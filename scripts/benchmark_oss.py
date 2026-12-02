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

保留データ（--set heldout）: ルール設計に使っていない対象を config/benchmark/heldout-targets.json、
正解を config/benchmark/ground-truth-heldout.json から読む。照合・指標は同じ。対象ごとに
include（パス接頭辞。空なら全体）と、全対象共通の exclude_dir_names（同梱の静的資産）を
採点範囲に加える。

実 CVE（--set cve）: 公開アドバイザリの修正コミットの親（脆弱なコミット）を対象とし、
config/benchmark/cve-targets.json・ground-truth-cve.json を使う。他の指摘は未ラベルであり FP とは
限らないため、件数だけを報告する。アドバイザリ単位の再現率（そのアドバイザリの正解のどれかに
当たれば検出）も出す。--fix-check で、当たった指摘が修正コミットで消えるか（同じパス・ルールの
指摘件数が減るか）も測る。

実コード（--set realcode）: 意図的に脆弱でないコードを検査し、全指摘を
config/benchmark/triage-realcode.json の人手判定（true-issue / acceptable / false-positive）と
(target, path, line, rule_id) の完全一致で突き合わせる。未判定の指摘があれば失敗として報告する。

第 2 の独立セット（--set cve2 / realcode2、docs/evidence/benchmark-independent2.md）: 既存セットと
勧告・リポジトリが重ならない対象で、それぞれ cve / realcode と同じ機構で採点する
（config/benchmark/cve2-targets.json・ground-truth-cve2.json・triage-realcode2.json）。
凍結後にルールが変わって新しく出た指摘は、判定ファイルに無いため untriaged として報告される。

第 3 の独立セット（--set cve3、docs/evidence/benchmark-independent3.md、AL-061）: cve2 と
同じ方法で選んだ実勧告セット。cve と同じ機構で採点する（config/benchmark/cve3-targets.json・
ground-truth-cve3.json）。

第 4 の独立セット（--set cve4、docs/evidence/benchmark-independent4.md、AL-089）: AL-061 と
同じ方法で選んだ中小規模（リポジトリの .py 非空行 20,000 行以下）の実勧告セット。cve と同じ機構で
採点する（config/benchmark/cve4-targets.json・ground-truth-cve4.json）。

第 5 の独立セット（--set cve5、docs/evidence/benchmark-independent5.md、AL-096）: ファイルを
またぐ脆弱性を多く含む（18 勧告中 12）実勧告セット。cve と同じ機構で採点する
（config/benchmark/cve5-targets.json・ground-truth-cve5.json）。AL-097 で配線した。

使い方:
    uv run python scripts/benchmark_oss.py --out /tmp/bench.json
        [--set dev|heldout|cve|realcode|cve2|realcode2|cve3|cve4|cve5] [--fix-check] [--workdir DIR]
        [--clone-only] [--with-bandit] [--with-opengrep] [--wrapper-sinks default|on|off]

--with-opengrep（ADR-019）: 関数・ファイル間 taint 追跡の Opengrep を加える。
製品と同じく、Semgrep の同じ種類の指摘と同じパス・行にある Opengrep の指摘は落としてから採点する。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH = ROOT / "config" / "benchmark" / "ground-truth.json"
HELDOUT_TARGETS = ROOT / "config" / "benchmark" / "heldout-targets.json"
HELDOUT_TRUTH = ROOT / "config" / "benchmark" / "ground-truth-heldout.json"
CVE_TARGETS = ROOT / "config" / "benchmark" / "cve-targets.json"
CVE_TRUTH = ROOT / "config" / "benchmark" / "ground-truth-cve.json"
REALCODE_TRIAGE = ROOT / "config" / "benchmark" / "triage-realcode.json"
CVE2_TARGETS = ROOT / "config" / "benchmark" / "cve2-targets.json"
CVE2_TRUTH = ROOT / "config" / "benchmark" / "ground-truth-cve2.json"
REALCODE2_TRIAGE = ROOT / "config" / "benchmark" / "triage-realcode2.json"
CVE3_TARGETS = ROOT / "config" / "benchmark" / "cve3-targets.json"
CVE3_TRUTH = ROOT / "config" / "benchmark" / "ground-truth-cve3.json"
CVE4_TARGETS = ROOT / "config" / "benchmark" / "cve4-targets.json"
CVE4_TRUTH = ROOT / "config" / "benchmark" / "ground-truth-cve4.json"
CVE5_TARGETS = ROOT / "config" / "benchmark" / "cve5-targets.json"
CVE5_TRUTH = ROOT / "config" / "benchmark" / "ground-truth-cve5.json"
# 採点方式ごとのセット。advisory: 実在の勧告（再現率・修正検出）、triage: 実コード（人手判定）。
ADVISORY_SETS = ("cve", "cve2", "cve3", "cve4", "cve5")
TRIAGE_SETS: dict[str, Path] = {"realcode": REALCODE_TRIAGE, "realcode2": REALCODE2_TRIAGE}
SET_NAMES = ("dev", "heldout", *ADVISORY_SETS, *TRIAGE_SETS)
VERDICTS = ("true-issue", "acceptable", "false-positive")
LINE_TOLERANCE = 3


@dataclass(frozen=True)
class Target:
    name: str
    url: str
    commit: str
    include: tuple[str, ...] = ()
    exclude_dirs: tuple[str, ...] = ()
    fix_commit: str = ""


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
    # rules v2（docs/evidence/rules-v2.md）。正解に専用クラスが無い種類は other
    "aegis.python.open-redirect": "other",
    "aegis.python.xss-response-from-input": "xss",
    "aegis.python.path-traversal-from-input": "path-traversal",
    "aegis.python.format-string-from-input": "ssti",
    "aegis.python.xpath-from-input": "other",
    "aegis.python.header-injection": "other",
    "aegis.python.ldap-injection": "other",
    "aegis.python.reflection-from-input": "other",
    "aegis.python.html-marked-safe-interpolated": "xss",
    "aegis.html.template-autoescape-block-off": "xss",
    "aegis.python.weak-cipher": "other",
    # ADR-018: ラッパー関数の呼び出し箇所（生成規則）
    "aegis.python.wrapped-sink.command": "command-injection",
    "aegis.python.wrapped-sink.code-eval": "code-eval",
}


# Bandit（ADR-017）の採用 id → 正解のクラス。アダプターが採用しない id はここに無くてよい（other）。
BANDIT_CLASS: dict[str, str] = {
    "bandit.B102": "code-eval",
    "bandit.B307": "code-eval",
    "bandit.B105": "hardcoded-secret",
    "bandit.B106": "hardcoded-secret",
    "bandit.B107": "hardcoded-secret",
    "bandit.B201": "debug-enabled",
    "bandit.B202": "path-traversal",
    "bandit.B301": "deserialization",
    "bandit.B302": "deserialization",
    "bandit.B614": "deserialization",
    "bandit.B506": "yaml-load",
    "bandit.B324": "weak-password-hash",
    "bandit.B602": "command-injection",
    "bandit.B605": "command-injection",
    "bandit.B609": "command-injection",
    "bandit.B608": "sql-injection",
    "bandit.B610": "sql-injection",
    "bandit.B611": "sql-injection",
    "bandit.B701": "xss",
    "bandit.B703": "xss",
    "bandit.B704": "xss",
    **{f"bandit.B{n}": "xxe" for n in range(313, 320)},
}


# Opengrep（ADR-019）の固定ルール → 正解のクラス
OPENGREP_CLASS: dict[str, str] = {
    "aegis.interfile.command": "command-injection",
    "aegis.interfile.code-eval": "code-eval",
    "aegis.interfile.sql": "sql-injection",
    "aegis.interfile.path": "path-traversal",
    "aegis.interfile.ssrf": "ssrf",
    "aegis.interfile.redirect": "other",
    "aegis.interfile.template": "ssti",
    "aegis.interfile.deserialization": "deserialization",
    "aegis.interfile.yaml-load": "yaml-load",
}


def rule_class(scanner: str, rule_id: str) -> str:
    if scanner == "gitleaks":
        return "hardcoded-secret"
    if scanner == "bandit":
        return BANDIT_CLASS.get(rule_id, "other")
    if scanner == "opengrep":
        return OPENGREP_CLASS.get(rule_id, "other")
    return RULE_CLASS.get(rule_id, "other")


def in_scope(path: str) -> bool:
    """正解と同じ採点範囲（tests/・migrations/・静的 JS を除外）。"""

    parts = path.split("/")
    if any(p in ("tests", "test", "migrations") for p in parts[:-1]):
        return False
    name = parts[-1]
    return not (name.endswith(".js") or name.startswith("test_") or name == "tests.py")


def target_in_scope(t: Target, path: str) -> bool:
    """in_scope に、対象ごとの include 接頭辞と除外ディレクトリ名を加えた採点範囲。"""

    if not in_scope(path):
        return False
    if t.include and not any(path.startswith(prefix) for prefix in t.include):
        return False
    return not any(p in t.exclude_dirs for p in path.split("/")[:-1])


def load_targets(path: Path = HELDOUT_TARGETS) -> tuple[Target, ...]:
    data = json.loads(path.read_text(encoding="utf-8"))
    exclude = tuple(str(x) for x in data.get("exclude_dir_names", []))
    return tuple(
        Target(
            name=e["name"],
            # "self" は本リポジトリ自身（実コードの誤検出測定用）。
            url=str(ROOT) if e["url"] == "self" else e["url"],
            commit=e["commit"],
            include=tuple(str(x) for x in e.get("include", [])),
            exclude_dirs=exclude,
            fix_commit=str(e.get("fix_commit", "")),
        )
        for e in data["targets"]
    )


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
    advisory: str = ""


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
        "true_positives": [{"finding": asdict(f), "truth": asdict(t)} for f, t in res.tp],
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
            advisory=e.get("advisory", ""),
        )
        for e in data["items"]
    ]


def advisory_recall(res: MatchResult) -> dict[str, Any]:
    """アドバイザリ単位の再現率。正解のどれか 1 件に当たればそのアドバイザリは検出とする。

    「静的に検出可能」なアドバイザリは、検出可能な正解を 1 件以上含むもの。
    """

    hit = {t.advisory for _, t in res.tp}
    groups: dict[str, list[Truth]] = {}
    for t in [t for _, t in res.tp] + res.fn:
        groups.setdefault(t.advisory, []).append(t)
    per: dict[str, dict[str, Any]] = {
        adv: {
            "detected": adv in hit,
            "class": ts[0].cls,
            "target": ts[0].target,
            "items": len(ts),
            "detectable": any(t.detectable for t in ts),
        }
        for adv, ts in sorted(groups.items())
    }
    det = [a for a, v in per.items() if v["detectable"]]
    classes = sorted({str(v["class"]) for v in per.values()})
    return {
        "advisories": len(per),
        "detected": len(hit & set(per)),
        "recall": _ratio(len(hit & set(per)), len(per)),
        "detectable_advisories": len(det),
        "detectable_recall": _ratio(len(hit & set(det)), len(det)),
        "per_class": {
            c: {
                "advisories": sum(1 for v in per.values() if v["class"] == c),
                "detected": sum(1 for v in per.values() if v["class"] == c and v["detected"]),
            }
            for c in classes
        },
        "per_advisory": per,
    }


def fix_detection(
    tp: Sequence[tuple[Finding, Truth]],
    vuln_findings: Sequence[Finding],
    fix_findings: Sequence[Finding],
) -> list[dict[str, Any]]:
    """当たった指摘が修正コミットで消えたかを、同じ (対象, パス, ルール) の件数の減少で判定する。

    行番号は修正で動くため行では比べない。件数が減らなければ「残存」（修正を認識できていない）。
    """

    def count(fs: Sequence[Finding], f: Finding) -> int:
        return sum(1 for x in fs if (x.target, x.path, x.rule_id) == (f.target, f.path, f.rule_id))

    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for f, t in sorted(tp, key=lambda p: (p[0].target, p[0].path, p[0].rule_id, p[0].line)):
        key = (f.target, f.path, f.rule_id)
        if key in seen:
            continue
        seen.add(key)
        before, after = count(vuln_findings, f), count(fix_findings, f)
        out.append(
            {
                "target": f.target,
                "advisory": t.advisory,
                "path": f.path,
                "rule_id": f.rule_id,
                "vulnerable_count": before,
                "fix_count": after,
                "disappeared": after < before,
            }
        )
    return out


@dataclass(frozen=True)
class TriageItem:
    target: str
    path: str
    line: int
    rule_id: str
    verdict: str
    reason: str = ""


def load_triage(path: Path = REALCODE_TRIAGE) -> list[TriageItem]:
    data = json.loads(path.read_text(encoding="utf-8"))
    items = [
        TriageItem(
            target=e["target"],
            path=e["path"],
            line=int(e["line"]),
            rule_id=e["rule_id"],
            verdict=e["verdict"],
            reason=e.get("reason", ""),
        )
        for e in data.get("items", [])
    ]
    bad = [i for i in items if i.verdict not in VERDICTS]
    if bad:
        raise ValueError(f"unknown verdict: {bad[0]}")
    return items


def apply_triage(findings: Sequence[Finding], items: Sequence[TriageItem]) -> dict[str, Any]:
    """全指摘を人手判定と (target, path, line, rule_id) の完全一致で突き合わせる。

    未判定の指摘（untriaged）と、指摘が無くなった判定（stale）は別に返す。未判定が残る場合、
    適合率は計算しない（検査不能を合格にしない）。適合率は true-issue のみを正とする厳格値と、
    acceptable（設計上許容）も正とする緩和値を出す。
    """

    index = {(i.target, i.path, i.line, i.rule_id): i for i in items}
    keys = {(f.target, f.path, f.line, f.rule_id) for f in findings}
    counts = {v: 0 for v in VERDICTS}
    untriaged: list[Finding] = []
    for f in findings:
        item = index.get((f.target, f.path, f.line, f.rule_id))
        if item is None:
            untriaged.append(f)
        else:
            counts[item.verdict] += 1
    stale = [i for k, i in index.items() if k not in keys]
    total = len(findings)
    complete = not untriaged
    per_target: dict[str, dict[str, int]] = {}
    for f in findings:
        row = per_target.setdefault(
            f.target, {"findings": 0, "untriaged": 0} | dict.fromkeys(VERDICTS, 0)
        )
        row["findings"] += 1
        item = index.get((f.target, f.path, f.line, f.rule_id))
        row[item.verdict if item is not None else "untriaged"] += 1
    return {
        "findings": total,
        "counts": counts,
        "per_target": dict(sorted(per_target.items())),
        "untriaged": [asdict(f) for f in untriaged],
        "stale": [asdict(i) for i in stale],
        "precision_strict": _ratio(counts["true-issue"], total) if complete else None,
        "precision_lenient": (
            _ratio(counts["true-issue"] + counts["acceptable"], total) if complete else None
        ),
    }


def count_lines(snap: Path, t: Target) -> dict[str, int]:
    """書き出し内の採点範囲にある .py / .html の非空行数（指摘/KLOC の分母）。"""

    out = {"py": 0, "html": 0}
    for p in sorted(snap.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(snap).as_posix()
        ext = p.suffix.lstrip(".")
        if ext not in out or not target_in_scope(t, rel):
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        out[ext] += sum(1 for ln in text.splitlines() if ln.strip())
    return out


# --- 実行（ネットワーク・docker が必要） -------------------------------------------


def _git(cwd: Path, *args: str, env: dict[str, str] | None = None, stdin: str = "") -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
        timeout=600,
        env=None if env is None else os.environ | env,
        input=stdin,
    )
    return proc.stdout.strip()


# 部分集合コミットを決定的にするための固定の作者・日時（内容は固定コミットの blob そのもの）。
_SUBSET_ENV = {
    "GIT_AUTHOR_NAME": "aegis-benchmark",
    "GIT_AUTHOR_EMAIL": "benchmark@invalid",
    "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
    "GIT_COMMITTER_NAME": "aegis-benchmark",
    "GIT_COMMITTER_EMAIL": "benchmark@invalid",
    "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
}


def subset_commit(t: Target, repo: Path) -> str:
    """include 接頭辞のファイルだけを含むコミットを同じリポジトリ内に作り、その SHA を返す。

    大きなモノレポ（skf-labs）は製品の書き出し上限（総バイト数）に達して採点対象のファイルが
    書き出されないため、採点範囲だけを書き出せるようにする。blob は固定コミットのものを
    そのまま使い（ls-tree → update-index）、作業ツリーは変更しない。
    include の空文字列（リポジトリ直下。cve4 の blender-mcp、``target_in_scope`` では全体に一致）は
    git の pathspec に空文字列を渡せないため ``.`` にする（AL-090 で判明。採点範囲は変わらない）。
    """

    specs = [p if p else "." for p in t.include]
    listing = _git(repo, "ls-tree", "-r", t.commit, "--", *specs)
    if not listing:
        raise SystemExit(f"{t.name}: include paths not found at {t.commit}")
    env = _SUBSET_ENV | {"GIT_INDEX_FILE": str(repo / ".git" / "aegis-bench-subset.index")}
    _git(repo, "read-tree", "--empty", env=env)
    _git(repo, "update-index", "--index-info", env=env, stdin=listing + "\n")
    tree = _git(repo, "write-tree", env=env)
    return _git(repo, "commit-tree", tree, "-m", f"subset of {t.commit}", env=env)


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


def ensure_commit(repo: Path, sha: str) -> None:
    """修正コミット等を浅く取得する（書き出しは rev 指定なので checkout は不要）。"""

    try:
        _git(repo, "cat-file", "-e", f"{sha}^{{commit}}")
    except subprocess.CalledProcessError:
        _git(repo, "fetch", "--quiet", "--depth", "1", "origin", sha)


def scan_target(
    t: Target,
    repo: Path,
    snap_root: Path,
    *,
    with_bandit: bool = False,
    with_opengrep: bool = False,
    wrapper_sinks: bool | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    sys.path.insert(0, str(ROOT / "apps" / "api" / "src"))
    from aegis_adapters.bandit import BanditScanner
    from aegis_adapters.base import ScannerAdapter, ScanRequest, UnsafeObservation
    from aegis_adapters.gitleaks import GitleaksScanner
    from aegis_adapters.opengrep import OpengrepScanner, dedupe_results
    from aegis_adapters.semgrep import SemgrepScanner
    from aegis_api.snapshot import export_snapshot
    from aegis_core.scanning import ScannerResult

    snap = snap_root / t.name
    rev = subset_commit(t, repo) if t.include else t.commit
    info = export_snapshot(repo, rev, snap)
    # 採点範囲のファイルが書き出されなかった（上限超過等）まま採点すると、見逃しが
    # 「検出なし」に化ける。検査不能を合格にしないため、その場合は中止する。
    # 設計上の除外（シンボリックリンク・検査器設定ファイル）は製品と同じく欠けに数えない。
    dropped = [p for p, why in info.coverage_gaps if target_in_scope(t, p)]
    if dropped:
        raise SystemExit(f"{t.name}: {len(dropped)} in-scope files not exported: {dropped[:5]}")
    req = ScanRequest(snapshot_dir=snap, profile="python-static-v1", project_id=t.name)
    findings: list[Finding] = []
    meta: dict[str, Any] = {
        "files": len(info.files),
        "skipped": len(info.skipped),
        "skipped_reasons": sorted({why for _, why in info.skipped}),
        "exported_rev": rev,
        "scanners": {},
    }
    out_of_scope = 0
    scanners: list[ScannerAdapter] = [
        SemgrepScanner(wrapper_sinks=wrapper_sinks),
        GitleaksScanner(),
    ]
    if with_bandit:
        scanners.append(BanditScanner())
    if with_opengrep:
        scanners.append(OpengrepScanner())
    results: list[ScannerResult] = []
    for scanner in scanners:
        try:
            result = scanner.scan(req)
        except UnsafeObservation as exc:
            # 製品のアダプターが契約検証で例外を投げた（製品では実行が失敗する）。指摘 0 件として
            # 採点を続け、meta に記録して報告で明示する（その対象の正解は見逃しとして数える）。
            meta["scanners"][scanner.name] = {"status": "crashed", "error": str(exc)}
            print(f"!! {t.name}/{scanner.name}: adapter raised {type(exc).__name__}: {exc}")
            continue
        if result.status.value not in ("success", "partial"):
            raise SystemExit(f"{t.name}/{scanner.name}: scan failed ({result.error_code})")
        results.append(result)
    # 製品（scan_worker）と同じく、Semgrep と同じ行の同じ種類の Opengrep 指摘を落とす
    for result in dedupe_results(results):
        meta["scanners"][result.scanner] = {
            "status": result.status.value,
            "version": result.version,
            "observations": len(result.observations),
            "duration_ms": result.duration_ms,
            "error_code": result.error_code,
            "notes": list(result.notes),
        }
        for o in result.observations:
            if not target_in_scope(t, o.relative_path):
                out_of_scope += 1
                continue
            findings.append(
                Finding(
                    target=t.name,
                    path=o.relative_path,
                    line=o.line or 0,
                    cls=rule_class(result.scanner, o.rule_id),
                    rule_id=o.rule_id,
                    scanner=result.scanner,
                )
            )
    meta["out_of_scope_findings"] = out_of_scope
    meta["lines_in_scope"] = count_lines(snap, t)
    return findings, meta


def _fmt(v: object) -> str:
    return "-" if v is None else f"{v:.3f}" if isinstance(v, float) else str(v)


def print_report(summary: dict[str, Any], show_fp: bool = True) -> None:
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
    if show_fp:
        print("\n-- false positives")
        for f in summary["false_positives"]:
            print(f"  {f['target']}:{f['path']}:{f['line']} {f['cls']} ({f['rule_id']})")
    print("\n-- false negatives")
    for t in summary["false_negatives"]:
        flag = "D" if t["detectable"] else "L"
        print(f"  [{flag}] {t['target']}:{t['path']}:{t['line']} {t['cls']}")


def _select(name: str) -> tuple[tuple[Target, ...], Path | None]:
    """セット名 → (対象, 正解ファイル)。triage 方式のセットは正解ファイルを持たない。"""

    if name == "heldout":
        return load_targets(), HELDOUT_TRUTH
    if name == "cve":
        return load_targets(CVE_TARGETS), CVE_TRUTH
    if name == "cve2":
        return load_targets(CVE2_TARGETS), CVE2_TRUTH
    if name == "cve3":
        return load_targets(CVE3_TARGETS), CVE3_TRUTH
    if name == "cve4":
        return load_targets(CVE4_TARGETS), CVE4_TRUTH
    if name == "cve5":
        return load_targets(CVE5_TARGETS), CVE5_TRUTH
    if name in TRIAGE_SETS:
        return load_targets(TRIAGE_SETS[name]), None
    if name != "dev":
        raise ValueError(f"unknown set: {name}")
    return TARGETS, GROUND_TRUTH


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    ap.add_argument("--out", type=Path, required=True, help="結果 JSON の書き出し先")
    ap.add_argument("--workdir", type=Path, help="取得先（既定: 一時ディレクトリ、終了時に削除）")
    ap.add_argument("--clone-only", action="store_true", help="取得のみ（正解作成用）")
    ap.add_argument(
        "--set",
        choices=SET_NAMES,
        default="dev",
        help="dev: ルール設計に使った 4 本（既定）、heldout: 保留データ、cve: 実 CVE、"
        "realcode: 意図的に脆弱でない実コード（誤検出の人手判定）、"
        "cve2 / realcode2: 第 2 の独立セット（benchmark-independent2.md）、"
        "cve3: 第 3 の独立セット（benchmark-independent3.md）、"
        "cve4: 第 4 の独立セット（benchmark-independent4.md）、"
        "cve5: 第 5 の独立セット（benchmark-independent5.md）",
    )
    ap.add_argument(
        "--fix-check",
        action="store_true",
        help="cve / cve2 / cve3 / cve4 / cve5 のみ: 当たった指摘が修正コミットで消えるか",
    )
    ap.add_argument(
        "--with-bandit",
        action="store_true",
        help="Semgrep + Gitleaks に Bandit（ADR-017、ローカルで作った固定イメージ）を加える",
    )
    ap.add_argument(
        "--with-opengrep",
        action="store_true",
        help="関数・ファイル間 taint の Opengrep（ADR-019、ローカルで作った固定イメージ）を加える",
    )
    ap.add_argument(
        "--wrapper-sinks",
        choices=("default", "on", "off"),
        default="default",
        help="ADR-018 のラッパー推定（default: 製品の既定値に従う）",
    )
    args = ap.parse_args(argv)
    wrapper_flag = {"default": None, "on": True, "off": False}[args.wrapper_sinks]
    targets, truth_path = _select(args.set)
    if args.fix_check and args.set not in ADVISORY_SETS:
        raise SystemExit("--fix-check requires --set cve, cve2, cve3, cve4 or cve5")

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
        repos = {t.name: fetch_target(t, workdir / "src") for t in targets}
        if args.clone_only:
            print(json.dumps({k: str(v) for k, v in repos.items()}, indent=2))
            return 0
        snap_root = workdir / "snap"
        if snap_root.exists():
            shutil.rmtree(snap_root)
        snap_root.mkdir()
        findings: list[Finding] = []
        target_meta: dict[str, Any] = {}
        started = time.monotonic()
        for t in targets:
            f, meta = scan_target(
                t,
                repos[t.name],
                snap_root,
                with_bandit=args.with_bandit,
                with_opengrep=args.with_opengrep,
                wrapper_sinks=wrapper_flag,
            )
            findings += f
            target_meta[t.name] = meta | {"commit": t.commit, "findings_in_scope": len(f)}
        scan_seconds = round(time.monotonic() - started, 1)
        print(f"scan time (all targets, incl. snapshot export): {scan_seconds} s")
        truths = load_truth(truth_path) if truth_path is not None else []
        res = match(findings, truths)
        summary = summarize(res, [t.name for t in targets])
        summary["set"] = args.set
        summary["scanners"] = [
            "semgrep",
            "gitleaks",
            *(["bandit"] if args.with_bandit else []),
            *(["opengrep"] if args.with_opengrep else []),
        ]
        summary["wrapper_sinks"] = args.wrapper_sinks
        summary["line_tolerance"] = LINE_TOLERANCE
        summary["scan_seconds"] = scan_seconds
        summary["targets"] = target_meta
        summary["ground_truth_items"] = len(truths)
        summary["findings_in_scope"] = len(findings)
        if args.set in TRIAGE_SETS:
            summary["triage"] = apply_triage(findings, load_triage(TRIAGE_SETS[args.set]))
            summary["findings"] = [asdict(f) for f in findings]
            print(json.dumps({k: v for k, v in summary["triage"].items()}, indent=1))
        else:
            print_report(summary, show_fp=args.set not in ADVISORY_SETS)
        if args.set in ADVISORY_SETS:
            # 他の指摘は未ラベル（誤検出とは限らない）。FP としてではなく件数として出す。
            summary["unlabeled_findings"] = summary.pop("false_positives")
            summary["advisory_recall"] = advisory_recall(res)
            ar = summary["advisory_recall"]
            print(
                f"\nadvisories detected {ar['detected']}/{ar['advisories']}"
                f" (detectable {ar['detectable_recall']}); unlabeled findings"
                f" {len(summary['unlabeled_findings'])}"
            )
        if args.fix_check:
            fix_root = workdir / "snap-fix"
            if fix_root.exists():
                shutil.rmtree(fix_root)
            fix_root.mkdir()
            hit = {f.target for f, _ in res.tp}
            fix_findings: list[Finding] = []
            for t in targets:
                if t.name not in hit or not t.fix_commit:
                    continue
                ensure_commit(repos[t.name], t.fix_commit)
                ft = replace(t, commit=t.fix_commit)
                f, _ = scan_target(
                    ft,
                    repos[t.name],
                    fix_root,
                    with_bandit=args.with_bandit,
                    with_opengrep=args.with_opengrep,
                    wrapper_sinks=wrapper_flag,
                )
                fix_findings += f
            summary["fix_detection"] = fix_detection(res.tp, findings, fix_findings)
            for row in summary["fix_detection"]:
                print(
                    f"  fix {row['target']}:{row['path']} {row['rule_id']}"
                    f" {row['vulnerable_count']}->{row['fix_count']}"
                )
        args.out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    finally:
        if tmp is not None:
            tmp.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
