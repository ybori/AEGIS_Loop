#!/usr/bin/env python3
"""全評価セット（dev・heldout・cve・cve2・cve3）を同じ形式の表にまとめる（AL-064、集計のみ）。

製品・ルール・正解・切り出しは変えない。既存の測定結果を正解の箇所ごとに束ね、同じ定義で数え直す。

1. collect: 記録済み・再実行済みの結果 JSON から、正解の箇所ごとの「静的検出に当たったか」
   「切り出しの範囲に入ったか」を 1 つのデータファイルにまとめる。
   - benchmark_oss.py の出力（--static SET=PATH）: true_positives の truth を当たりとする。
     当たり + 見逃しが正解ファイルの全件と一致しなければ中止する（取り違え・欠けを合格にしない）。
   - slice_coverage.py の出力（--coverage SET:LABEL=PATH）: items の covered。
   - AL-061 の cve3 ベースライン（--cve3-baseline PATH）: static_hit_rule と export_* の判定。
2. report: データファイルと対象ファイル（cve*-targets.json の severity・cwe_ids）から、
   全セット共通の表（Markdown）と集計 JSON を出す。

    uv run python scripts/eval_report.py collect --out data.json \\
        --static dev=dev.json --static heldout=heldout.json --static cve=cve.json \\
        --static cve2=cve2.json --cve3-baseline docs/evidence/data/al061-cve3-baseline.json \\
        --coverage cve:b2000=cov.json --coverage cve:fp5000=cov-fp.json ...
    uv run python scripts/eval_report.py report --data data.json \\
        [--markdown out.md] [--json out.json]

定義（docs/evidence/eval-metrics.md）:
- 勧告単位: 勧告の正解のどれか 1 箇所に当たれば検出（範囲なら、どれか 1 箇所が範囲内なら入った）。
- 検出可能: 箇所は正解の detectable。勧告は検出可能な正解を 1 箇所以上含むもの。
- CVSS 重み付き再現率 = Σ(検出した勧告の CVSS v3 基本値) / Σ(全勧告の CVSS v3 基本値)。
  勧告レコードに CVSS v3 が無い勧告は分子・分母の両方から除き、一覧に出す（推定しない）。
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchmark_oss as bo  # noqa: E402

SETS = ("dev", "heldout", "cve", "cve2", "cve3")
ADVISORY_SETS = ("cve", "cve2", "cve3")
# 切り出しの範囲の構成（AL-049 / AL-061 で記録した予算）。ラベル → 説明
COVERAGE_LABELS: dict[str, str] = {
    "b2000": "関数の切り出し 2,000 行",
    "fp5000": "2,000 行 + ファイル単位の第 2 パス 5,000 行",
}
CVE3_BASELINE_KEYS = {"b2000": "export_b2000", "fp5000": "export_b2000_filepass5000"}
BANDS = ("Critical", "High", "Medium", "Low", "None")
NO_V3 = "v3 なし"
GHSA_LABELS = ("CRITICAL", "HIGH", "MODERATE", "LOW")
NO_LABEL = "ラベルなし"

Item = dict[str, Any]


def _key(target: str, path: str, line: int, cls: str, advisory: str) -> tuple[str, ...]:
    return (target, path, str(line), cls, advisory or "")


def _truth_key(t: bo.Truth) -> tuple[str, ...]:
    return _key(t.target, t.path, t.line, t.cls, t.advisory)


def _dict_key(d: Mapping[str, Any]) -> tuple[str, ...]:
    cls = d.get("cls", d.get("class"))
    return _key(d["target"], d["path"], int(d["line"]), str(cls), d.get("advisory") or "")


# --- collect --------------------------------------------------------------------


def items_from_static(truths: Sequence[bo.Truth], result: Mapping[str, Any]) -> list[Item]:
    """benchmark_oss.py の出力から、正解の箇所ごとの当たりを作る（全件の一致を確かめる）。"""

    hits = Counter(_dict_key(tp["truth"]) for tp in result["true_positives"])
    misses = Counter(_dict_key(fn) for fn in result["false_negatives"])
    want = Counter(_truth_key(t) for t in truths)
    if hits + misses != want:
        raise ValueError(
            f"static result does not cover the ground truth exactly "
            f"(hits {sum(hits.values())} + misses {sum(misses.values())} vs {len(truths)})"
        )
    out: list[Item] = []
    left = hits.copy()
    for t in truths:
        k = _truth_key(t)
        hit = left[k] > 0
        if hit:
            left[k] -= 1
        out.append(
            {
                "target": t.target,
                "advisory": t.advisory or None,
                "class": t.cls,
                "path": t.path,
                "line": t.line,
                "detectable": t.detectable,
                "static_hit": hit,
                "coverage": {},
            }
        )
    return out


def add_coverage(items: list[Item], label: str, cov: Mapping[str, Any]) -> None:
    """slice_coverage.py の出力の covered を items に付ける（全件の一致を確かめる）。"""

    rows = Counter(_dict_key(r) for r in cov["items"])
    covered = Counter(_dict_key(r) for r in cov["items"] if r["covered"])
    if rows != Counter(_dict_key(i) for i in items):
        raise ValueError(f"coverage {label} does not match the ground truth items")
    for i in items:
        k = _dict_key(i)
        i["coverage"][label] = covered[k] > 0
        if covered[k] > 0:
            covered[k] -= 1


def items_from_cve3_baseline(baseline: Mapping[str, Any]) -> list[Item]:
    return [
        {
            "target": r["target"],
            "advisory": r["advisory"],
            "class": r["class"],
            "path": r["path"],
            "line": r["line"],
            "detectable": r["detectable"],
            "static_hit": r["static_hit_rule"] is not None,
            "coverage": {lab: bool(r[key]) for lab, key in CVE3_BASELINE_KEYS.items()},
        }
        for r in baseline["items"]
    ]


def _pairs(values: Iterable[str]) -> list[tuple[str, str]]:
    out = []
    for v in values:
        k, sep, p = v.partition("=")
        if not sep:
            raise SystemExit(f"expected NAME=PATH: {v}")
        out.append((k, p))
    return out


def collect(args: argparse.Namespace) -> int:
    sets: dict[str, dict[str, Any]] = {}
    for name, p in _pairs(args.static):
        if name not in SETS:
            raise SystemExit(f"unknown set {name}")
        _targets, truth_path = bo._select(name)
        if truth_path is None:
            raise SystemExit(f"set {name} has no ground truth")
        result = json.loads(Path(p).read_text(encoding="utf-8"))
        if result.get("set") != name:
            raise SystemExit(f"{p} is a result for set {result.get('set')}, not {name}")
        sets[name] = {
            "static_source": f"scripts/benchmark_oss.py --set {name} ({Path(p).name})",
            "items": items_from_static(bo.load_truth(truth_path), result),
        }
    if args.cve3_baseline:
        base = json.loads(Path(args.cve3_baseline).read_text(encoding="utf-8"))
        sets["cve3"] = {
            "static_source": "docs/evidence/data/al061-cve3-baseline.json (AL-061)",
            "coverage_source": "docs/evidence/data/al061-cve3-baseline.json (AL-061)",
            "items": items_from_cve3_baseline(base),
        }
    for spec, p in _pairs(args.coverage):
        name, _, label = spec.partition(":")
        if name not in sets or label not in COVERAGE_LABELS:
            raise SystemExit(f"bad --coverage {spec}")
        add_coverage(sets[name]["items"], label, json.loads(Path(p).read_text(encoding="utf-8")))
        sets[name].setdefault("coverage_source", "scripts/slice_coverage.py")
    data: dict[str, Any] = {
        "description": (
            "AL-064 per ground-truth location: static detection hit (default config) and "
            "slice coverage, collected from recorded/re-run results without changing rules, "
            "labels or slicing. See docs/evidence/eval-metrics.md."
        ),
        "coverage_labels": COVERAGE_LABELS,
        "sets": {k: sets[k] for k in SETS if k in sets},
    }
    Path(args.out).write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", "utf-8")
    for k, v in data["sets"].items():
        n = len(v["items"])
        hit = sum(1 for i in v["items"] if i["static_hit"])
        print(f"{k}: {hit}/{n} locations hit")
    return 0


# --- 集計 --------------------------------------------------------------------------


def advisories(items: Sequence[Item]) -> dict[str, Item]:
    """勧告単位にまとめる（どれか 1 箇所が当たれば検出、どれか 1 箇所が範囲内なら入った）。"""

    out: dict[str, Item] = {}
    for i in items:
        adv = i["advisory"]
        if adv is None:
            continue
        a = out.setdefault(
            adv,
            {
                "advisory": adv,
                "target": i["target"],
                "class": i["class"],
                "detectable": False,
                "static_hit": False,
                "coverage": {},
                "locations": 0,
            },
        )
        a["locations"] += 1
        a["detectable"] = a["detectable"] or i["detectable"]
        a["static_hit"] = a["static_hit"] or i["static_hit"]
        for lab, v in i["coverage"].items():
            a["coverage"][lab] = a["coverage"].get(lab, False) or v
    return out


def frac(k: int, n: int) -> dict[str, Any]:
    return {"k": k, "n": n, "rate": round(k / n, 3) if n else None}


def _count(rows: Sequence[Item], pred: Callable[[Item], bool]) -> dict[str, Any]:
    return frac(sum(1 for r in rows if pred(r)), len(rows))


def _covered(label: str) -> Callable[[Item], bool]:
    """構成 label の範囲に入ったかを返す述語。"""

    return lambda r: bool(r["coverage"][label])


def cell_metrics(items: Sequence[Item], labels: Sequence[str]) -> dict[str, Any]:
    """箇所・勧告・検出可能限定の静的検出と、構成ごとの範囲（勧告・箇所）。"""

    advs = list(advisories(items).values())
    has_adv = any(i["advisory"] for i in items)
    det_items = [i for i in items if i["detectable"]]
    det_advs = [a for a in advs if a["detectable"]]
    out: dict[str, Any] = {
        "locations": _count(items, lambda r: r["static_hit"]),
        "detectable_locations": _count(det_items, lambda r: r["static_hit"]),
        "advisories": _count(advs, lambda r: r["static_hit"]) if has_adv else None,
        "detectable_advisories": _count(det_advs, lambda r: r["static_hit"]) if has_adv else None,
        "coverage": {},
    }
    for lab in labels:
        if not items or any(lab not in i["coverage"] for i in items):
            continue
        out["coverage"][lab] = {
            "advisories": _count(advs, _covered(lab)) if has_adv else None,
            "locations": _count(items, _covered(lab)),
        }
    return out


def weighted_recall(
    advs: Iterable[Item], scores: Mapping[str, float | None], pred: Callable[[Item], bool]
) -> dict[str, Any]:
    """CVSS 重み付き再現率 = Σ(pred を満たす勧告の v3 基本値) / Σ(v3 基本値)。

    勧告レコードに CVSS v3 が無い勧告は分子・分母の両方から除き、excluded に入れる。
    """

    num = 0.0
    den = 0.0
    included = 0
    excluded: list[str] = []
    for a in sorted(advs, key=lambda x: x["advisory"]):
        s = scores.get(a["advisory"])
        if s is None:
            excluded.append(a["advisory"])
            continue
        included += 1
        den += s
        if pred(a):
            num += s
    return {
        "numerator": round(num, 1),
        "denominator": round(den, 1),
        "value": round(num / den, 3) if den else None,
        "included": included,
        "excluded": excluded,
    }


def class_cwe(target: Mapping[str, Any], cwe_map: Mapping[str, str], other: Sequence[str]) -> str:
    """クラスを決めた CWE（選定規則 4: 対応表の最初の CWE、無ければ other_cwes の最初）。"""

    for c in target.get("cwe_ids", []):
        if c in cwe_map:
            return str(c)
    for c in target.get("cwe_ids", []):
        if c in other:
            return str(c)
    return "（対応なし）"


def advisory_meta(targets_json: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """勧告 → CVSS v3 基本値・区分・GHSA ラベル・クラスを決めた CWE（対象ファイルの記録のまま）。"""

    cmap = targets_json.get("cwe_class_map", {})
    other = targets_json.get("other_cwes", [])
    out = {}
    for t in targets_json["targets"]:
        sev = t.get("severity")
        if sev is None:
            raise ValueError(f"{t['name']}: no severity metadata (run advisory_severity.py)")
        out[t["advisory"]] = {
            "name": t["name"],
            "v3_score": sev["cvss_v3_base_score"],
            "v3_band": sev["cvss_v3_band"] or NO_V3,
            "ghsa": sev["ghsa_severity"] or NO_LABEL,
            "cwe": class_cwe(t, cmap, other),
            "has_v4": any(e["type"] == "CVSS_V4" for e in sev["cvss"]),
        }
    return out


def _cwe_sort(c: str) -> tuple[int, str]:
    return (int(c[4:]), c) if c.startswith("CWE-") and c[4:].isdigit() else (10**9, c)


def breakdown(
    items: Sequence[Item],
    keyf: Callable[[Item], str],
    order: Sequence[str] | None,
    labels: Sequence[str],
) -> dict[str, Any]:
    groups: dict[str, list[Item]] = {}
    for i in items:
        groups.setdefault(keyf(i), []).append(i)
    keys = [k for k in order if k in groups] if order is not None else sorted(groups)
    keys += sorted(k for k in groups if k not in keys)
    return {k: cell_metrics(groups[k], labels) for k in keys}


def set_report(
    name: str, items: Sequence[Item], meta: Mapping[str, Mapping[str, Any]] | None
) -> dict[str, Any]:
    labels = list(COVERAGE_LABELS)
    rep: dict[str, Any] = {
        "overall": cell_metrics(items, labels),
        "by_class": breakdown(items, lambda i: str(i["class"]), None, labels),
    }
    if meta is None:
        rep["cvss"] = "not applicable (synthetic/training apps without advisories)"
        return rep
    missing = sorted({str(i["advisory"]) for i in items} - set(meta))
    if missing:
        raise ValueError(f"{name}: advisories without metadata: {missing}")

    def m(i: Item) -> Mapping[str, Any]:
        return meta[str(i["advisory"])]

    rep["by_cvss_v3_band"] = breakdown(
        items, lambda i: str(m(i)["v3_band"]), [*BANDS, NO_V3], labels
    )
    rep["by_ghsa_label"] = breakdown(
        items, lambda i: str(m(i)["ghsa"]), [*GHSA_LABELS, NO_LABEL], labels
    )
    cwes = sorted({str(m(i)["cwe"]) for i in items}, key=_cwe_sort)
    rep["by_cwe"] = breakdown(items, lambda i: str(m(i)["cwe"]), cwes, labels)
    advs = list(advisories(items).values())
    scores = {a: v["v3_score"] for a, v in meta.items()}
    w: dict[str, Any] = {
        "static": weighted_recall(advs, scores, lambda a: bool(a["static_hit"])),
        "static_detectable": weighted_recall(
            [a for a in advs if a["detectable"]], scores, lambda a: bool(a["static_hit"])
        ),
    }
    for lab in labels:
        if all(lab in a["coverage"] for a in advs):
            w[lab] = weighted_recall(advs, scores, _covered(lab))
    rep["cvss_weighted"] = w
    rep["excluded_without_v3"] = [
        {
            "advisory": a,
            "name": meta[a]["name"],
            "ghsa": meta[a]["ghsa"],
            "has_v4": meta[a]["has_v4"],
        }
        for a in w["static"]["excluded"]
    ]
    return rep


def build_report(
    data: Mapping[str, Any], targets: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, s in data["sets"].items():
        meta = advisory_meta(targets[name]) if name in ADVISORY_SETS else None
        out[name] = set_report(name, s["items"], meta)
    return out


# --- 表 ----------------------------------------------------------------------------


def fmt(c: Mapping[str, Any] | None) -> str:
    if c is None:
        return "—"
    rate = "—" if c["rate"] is None else f"{c['rate']:.3f}"
    return f"{c['k']}/{c['n']} ({rate})"


def fmt_w(w: Mapping[str, Any] | None) -> str:
    if w is None:
        return "—"
    v = "—" if w["value"] is None else f"{w['value']:.3f}"
    return f"{w['numerator']:.1f}/{w['denominator']:.1f} ({v})"


COLUMNS = (
    "静的 勧告",
    "静的 勧告（検出可能）",
    "静的 箇所",
    "静的 箇所（検出可能）",
    "範囲 2,000 行（勧告）",
    "範囲 + 第 2 パス（勧告）",
)
HEAD = "| {0} | " + " | ".join(COLUMNS) + " |\n|---" + "|---" * len(COLUMNS) + "|"


def row(label: str, c: Mapping[str, Any]) -> str:
    cov = c["coverage"]
    b = cov.get("b2000", {}).get("advisories") if "b2000" in cov else None
    f = cov.get("fp5000", {}).get("advisories") if "fp5000" in cov else None
    cells = [
        fmt(c["advisories"]),
        fmt(c["detectable_advisories"]),
        fmt(c["locations"]),
        fmt(c["detectable_locations"]),
        fmt(b),
        fmt(f),
    ]
    return f"| {label} | " + " | ".join(cells) + " |"


def table(title: str, groups: Mapping[str, Mapping[str, Any]]) -> list[str]:
    return [HEAD.format(title), *(row(k, v) for k, v in groups.items())]


def markdown(report: Mapping[str, Any]) -> str:
    lines: list[str] = [
        "### 全セットの要約（静的検出は既定構成、範囲は AI に読ませる切り出し）",
        "",
    ]
    lines += table("セット", {k: v["overall"] for k, v in report.items()})
    lines += ["", "範囲の箇所単位（範囲 2,000 行 / 範囲 + 第 2 パス）:", ""]
    lines += ["| セット | 範囲 2,000 行（箇所） | 範囲 + 第 2 パス（箇所） |", "|---|---|---|"]
    for k, v in report.items():
        cov = v["overall"]["coverage"]
        b = cov["b2000"]["locations"] if "b2000" in cov else None
        f = cov["fp5000"]["locations"] if "fp5000" in cov else None
        lines.append(f"| {k} | {fmt(b)} | {fmt(f)} |")
    lines += ["", "### CVSS 重み付き再現率（勧告単位、重み = CVSS v3 基本値）", ""]
    lines += [
        "| セット | 対象（v3 あり） | 除外（v3 なし） | 静的 | 静的（検出可能のみ）"
        " | 範囲 2,000 行 | 範囲 + 第 2 パス |",
        "|---|---|---|---|---|---|---|",
    ]
    for k, v in report.items():
        w = v.get("cvss_weighted")
        if w is None:
            lines.append(f"| {k} | — | — | 対象外 | 対象外 | 対象外 | 対象外 |")
            continue
        ex = v["excluded_without_v3"]
        lines.append(
            f"| {k} | {w['static']['included']} | {len(ex)} | {fmt_w(w['static'])} | "
            f"{fmt_w(w['static_detectable'])} | {fmt_w(w.get('b2000'))} | "
            f"{fmt_w(w.get('fp5000'))} |"
        )
    lines += ["", "CVSS v3 が無いため重み付きから除いた勧告（件数の表には含む）:", ""]
    for k, v in report.items():
        ex = v.get("excluded_without_v3")
        if ex is None:
            continue
        names = "、".join(
            f"{e['name']}（{e['advisory']}、GHSA {e['ghsa']}"
            + ("、v4 あり）" if e["has_v4"] else "）")
            for e in ex
        )
        lines.append(f"- {k}: {len(ex)} 件" + (f" — {names}" if ex else ""))
    for k, v in report.items():
        lines += ["", f"### {k}", ""]
        if "by_cvss_v3_band" in v:
            lines += [*table("CVSS v3 区分", v["by_cvss_v3_band"]), ""]
            lines += [*table("GHSA ラベル", v["by_ghsa_label"]), ""]
            lines += [*table("CWE", v["by_cwe"]), ""]
        else:
            lines += [
                "CVSS: 対象外（学習用アプリで、勧告・CVSS の記録が無い）。"
                "クラス別（箇所単位）のみ。",
                "",
            ]
        lines += table("クラス", v["by_class"])
    return "\n".join(lines) + "\n"


def load_targets_json() -> dict[str, dict[str, Any]]:
    paths = {"cve": bo.CVE_TARGETS, "cve2": bo.CVE2_TARGETS, "cve3": bo.CVE3_TARGETS}
    return {k: json.loads(p.read_text(encoding="utf-8")) for k, p in paths.items()}


def report_cmd(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.data).read_text(encoding="utf-8"))
    rep = build_report(data, load_targets_json())
    md = markdown(rep)
    if args.markdown:
        Path(args.markdown).write_text(md, encoding="utf-8")
    else:
        print(md)
    if args.json:
        Path(args.json).write_text(json.dumps(rep, ensure_ascii=False, indent=1) + "\n", "utf-8")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="結果 JSON を正解の箇所ごとのデータにまとめる")
    c.add_argument("--out", required=True)
    c.add_argument("--static", action="append", default=[], metavar="SET=PATH")
    c.add_argument("--coverage", action="append", default=[], metavar="SET:LABEL=PATH")
    c.add_argument("--cve3-baseline")
    r = sub.add_parser("report", help="共通の表を出す")
    r.add_argument("--data", required=True)
    r.add_argument("--markdown")
    r.add_argument("--json")
    args = ap.parse_args(argv)
    return collect(args) if args.cmd == "collect" else report_cmd(args)


if __name__ == "__main__":
    raise SystemExit(main())
