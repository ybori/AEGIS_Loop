#!/usr/bin/env python3
"""cve3 の各勧告に勧告レコード自身の深刻度を記録する（AL-061、検査結果ではない）。

OSV の PyPI 一括データ（cve3-targets.json の osv_dump と同じ sha256 のファイル）から、各勧告の
`severity`（CVSS ベクトルと版）と GHSA の `database_specific.severity` をそのまま写す。
CVSS v3.0 / v3.1 の基本値は本ファイルの決定的な関数で計算する（仕様書の式と丸め）。CVSS v4.0 の
基本値は公式のマクロベクトル表が必要なため計算せず null とする（推定しない）。CVSS が無ければ null。

    uv run python scripts/cve3_severity.py --dump all.zip [--check]

--check は書き換えずに、ファイルの記録が一括データから再計算した値と一致するかだけを確かめる。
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
TARGETS = ROOT / "config" / "benchmark" / "cve3-targets.json"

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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--dump", type=Path, required=True, help="OSV PyPI all.zip")
    ap.add_argument("--check", action="store_true", help="書き換えずに一致だけ確かめる")
    args = ap.parse_args(argv)
    data = json.loads(TARGETS.read_text(encoding="utf-8"))
    digest = hashlib.sha256(args.dump.read_bytes()).hexdigest()
    if digest != data["osv_dump"]["sha256"]:
        raise SystemExit(f"dump sha256 {digest} != recorded {data['osv_dump']['sha256']}")
    with zipfile.ZipFile(args.dump) as z:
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
    for t in data["targets"]:
        t["severity"] = computed[t["advisory"]]
    TARGETS.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for t in data["targets"]:
        s = t["severity"]
        v3 = f"{s['cvss_v3_base_score']} ({s['cvss_v3_band']})"
        print(f"{t['name']:22s} v3={v3} ghsa={s['ghsa_severity']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
