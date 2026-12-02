#!/usr/bin/env python3
"""実勧告セット（cve〜cve5）の各勧告に勧告レコードの深刻度を記録する（AL-061・064・089・096）。

検査結果ではない。OSV の PyPI 一括データ（sha256 で照合）から、各勧告の `severity`（CVSS の
ベクトルと版）と GHSA の `database_specific.severity` をそのまま写す。CVSS v3.0 / v3.1 の基本値は
本ファイルの決定的な関数で計算する（仕様書の式と丸め）。CVSS v4.0 の基本値は公式のマクロベクトル表が
必要なため計算せず null とする（推定しない）。CVSS が無ければ null。対象・正解・選定規則には触れず、
各対象の `severity` だけを書き換える。

    uv run python scripts/advisory_severity.py --set cve3 --dump all.zip [--check]
    uv run python scripts/advisory_severity.py --set cve --dump all.zip \\
        --downloaded 2026-12-01T23:41Z

一括データの出所（URL・取得日時・バイト数・sha256）は、cve3〜cve5 では選定に使った
`osv_dump` を使う（cve4 は AL-089 で取得した別の一括データ。cve5 は AL-096 で
取得し直したが、cve4 と sha256 が同じ）。
cve / cve2 は選定時の一括データ（cve は未記録、cve2 は別の sha256）を今は取得できないため、
深刻度に使った一括データを `severity_dump` として別に記録する（初回だけ --downloaded が必要）。
--check は書き換えずに、ファイルの記録が一括データから再計算した値と一致するかだけを確かめる。
ファイルの書式（字下げ・改行）は元のまま保つ（cve3 は従来の cve3_severity.py とバイト単位で同じ）。
"""

from __future__ import annotations

import argparse
import decimal
import hashlib
import json
import math
import sys
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "config" / "benchmark"
OSV_PYPI_URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
# セット名 → (対象ファイル, 一括データの出所を記録するキー)
SETS: dict[str, tuple[Path, str]] = {
    "cve": (BENCH / "cve-targets.json", "severity_dump"),
    "cve2": (BENCH / "cve2-targets.json", "severity_dump"),
    "cve3": (BENCH / "cve3-targets.json", "osv_dump"),
    "cve4": (BENCH / "cve4-targets.json", "osv_dump"),
    "cve5": (BENCH / "cve5-targets.json", "osv_dump"),
}
SEVERITY_DUMP_NOTE = (
    "OSV dump used only for the per-target severity metadata (AL-064), added after the set was "
    "frozen. Targets, labels and selection were not changed and come from the dump named in "
    "selection_rule / osv_dump."
)

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _roundup_31(x: float) -> float:
    """CVSS v3.1 仕様 Appendix A の Roundup（浮動小数点の誤差を避ける版）。"""

    i = round(x * 100_000)
    if i % 10_000 == 0:
        return i / 100_000.0
    return (math.floor(i / 10_000) + 1) / 10.0


def _roundup_30(x: float) -> float:
    """CVSS v3.0 の Roundup（小数第 1 位へ切り上げ）。"""

    d = decimal.Decimal(repr(x)).quantize(decimal.Decimal("0.1"), rounding=decimal.ROUND_CEILING)
    return float(d)


def cvss3_base_score(vector: str) -> tuple[str, float]:
    """CVSS:3.0 / CVSS:3.1 のベクトル文字列から (版, 基本値) を返す。不正なら ValueError。"""

    parts = vector.split("/")
    head = parts[0]
    if head not in ("CVSS:3.0", "CVSS:3.1"):
        raise ValueError(f"not a CVSS v3 vector: {vector}")
    metrics: dict[str, str] = {}
    for p in parts[1:]:
        k, _, v = p.partition(":")
        if not v or k in metrics:
            raise ValueError(f"bad metric {p!r} in {vector}")
        metrics[k] = v
    if any(k not in metrics for k in _REQUIRED):
        raise ValueError(f"missing base metric in {vector}")
    scope_changed = metrics["S"] == "C"
    if metrics["S"] not in ("U", "C"):
        raise ValueError(f"bad scope in {vector}")
    pr = (_PR_C if scope_changed else _PR_U)[metrics["PR"]]
    iss = 1 - ((1 - _CIA[metrics["C"]]) * (1 - _CIA[metrics["I"]]) * (1 - _CIA[metrics["A"]]))
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    exploitability = 8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]] * pr * _UI[metrics["UI"]]
    version = head.split(":")[1]
    roundup = _roundup_31 if version == "3.1" else _roundup_30
    if impact <= 0:
        return version, 0.0
    total = impact + exploitability
    if scope_changed:
        total *= 1.08
    return version, roundup(min(total, 10.0))


def band(score: float | None) -> str | None:
    """CVSS v3 の質的評価（None / Low / Medium / High / Critical）。"""

    if score is None:
        return None
    if score == 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def severity_of(record: dict[str, Any]) -> dict[str, Any]:
    """勧告レコードから深刻度のメタデータを作る（値は写すだけ。v3 の基本値だけ計算する）。"""

    entries = []
    v3_score: float | None = None
    v3_version: str | None = None
    for s in record.get("severity") or []:
        kind, vector = s.get("type"), s.get("score")
        entry: dict[str, Any] = {"type": kind, "vector": vector, "base_score": None}
        if kind == "CVSS_V3" and isinstance(vector, str):
            ver, score = cvss3_base_score(vector)
            entry["version"] = ver
            entry["base_score"] = score
            entry["band"] = band(score)
            v3_score, v3_version = score, ver
        elif kind == "CVSS_V4" and isinstance(vector, str):
            entry["version"] = "4.0"
            entry["base_score_note"] = "not computed (needs the CVSS v4.0 macrovector table)"
        entries.append(entry)
    return {
        "source": "advisory record (OSV severity[] and GHSA database_specific.severity)",
        "cvss": entries,
        "cvss_v3_base_score": v3_score,
        "cvss_v3_version": v3_version,
        "cvss_v3_band": band(v3_score),
        "ghsa_severity": (record.get("database_specific") or {}).get("severity"),
    }


# --- 書式を保った書き出し ----------------------------------------------------------


def _dumps_indent1(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, indent=1)


def _dumps_one_line_per_target(data: dict[str, Any]) -> str:
    """cve-targets.json の書式（最上位のキーごとに 1 行、targets は 1 対象 1 行）。"""

    lines = ["{"]
    items = list(data.items())
    for i, (k, v) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        if k == "targets":
            lines.append(' "targets": [')
            for j, t in enumerate(v):
                sep = "," if j < len(v) - 1 else ""
                lines.append("  " + json.dumps(t, ensure_ascii=False) + sep)
            lines.append(" ]" + comma)
        else:
            lines.append(f" {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}{comma}")
    lines.append("}")
    return "\n".join(lines)


_FORMATS = (_dumps_indent1, _dumps_one_line_per_target)


def render_like(original: str, data: dict[str, Any]) -> str:
    """original と同じ書式で data を書く。元の書式を再現できなければ推測せず ValueError。"""

    parsed = json.loads(original)
    for fmt in _FORMATS:
        for tail in ("\n", ""):
            if fmt(parsed) + tail == original:
                return fmt(data) + tail
    raise ValueError("unknown JSON layout; refusing to rewrite")


def _insert_after(data: dict[str, Any], after: str, key: str, value: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in data.items():
        out[k] = v
        if k == after:
            out[key] = value
    if key not in out:
        out[key] = value
    return out


def without_severity(data: dict[str, Any]) -> dict[str, Any]:
    """比較用: 各対象の severity と severity_dump を除いたもの（対象・正解が不変かの確認）。"""

    out = {k: v for k, v in data.items() if k not in ("targets", "severity_dump")}
    out["targets"] = [{k: v for k, v in t.items() if k != "severity"} for t in data["targets"]]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--set", choices=sorted(SETS), required=True)
    ap.add_argument("--dump", type=Path, required=True, help="OSV PyPI all.zip")
    ap.add_argument("--check", action="store_true", help="書き換えずに一致だけ確かめる")
    ap.add_argument(
        "--downloaded",
        help="severity_dump が未記録のときだけ: 一括データの取得日時（例 2026-12-01T23:41Z）",
    )
    args = ap.parse_args(argv)
    path, dump_key = SETS[args.set]
    original = path.read_text(encoding="utf-8")
    data = json.loads(original)
    blob = args.dump.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    recorded = data.get(dump_key)
    if recorded is not None:
        if digest != recorded["sha256"]:
            raise SystemExit(f"dump sha256 {digest} != recorded {recorded['sha256']}")
    elif args.check or not args.downloaded:
        raise SystemExit(f"{path.name} has no {dump_key}; run once with --downloaded")
    with zipfile.ZipFile(args.dump) as z:
        names = set(z.namelist())
        missing = [t["advisory"] for t in data["targets"] if f"{t['advisory']}.json" not in names]
        if missing:
            raise SystemExit(f"advisories not in the dump (not guessed): {missing}")
        computed = {
            t["advisory"]: severity_of(json.loads(z.read(f"{t['advisory']}.json")))
            for t in data["targets"]
        }
    if args.check:
        bad = [t["name"] for t in data["targets"] if t.get("severity") != computed[t["advisory"]]]
        if bad:
            raise SystemExit(f"severity mismatch: {bad}")
        print(f"ok: {len(computed)} advisories")
        return 0
    if recorded is None:
        record = {
            "url": OSV_PYPI_URL,
            "downloaded": args.downloaded,
            "bytes": len(blob),
            "sha256": digest,
            "note": SEVERITY_DUMP_NOTE,
        }
        data = _insert_after(data, "selected_at", dump_key, record)
    for t in data["targets"]:
        t["severity"] = computed[t["advisory"]]
    path.write_text(render_like(original, data), encoding="utf-8")
    for t in data["targets"]:
        s = t["severity"]
        v3 = f"{s['cvss_v3_base_score']} ({s['cvss_v3_band']})"
        print(f"{t['name']:22s} v3={v3} ghsa={s['ghsa_severity']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
