"""全セット共通の評価表（scripts/eval_report.py、AL-064）の集計。固定の合成データのみ。"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "docs" / "evidence" / "data" / "al064-eval-locations.json"


def _load() -> ModuleType:
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location(
        "eval_report", ROOT / "scripts" / "eval_report.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


E = _load()
bo = E.bo


def _item(
    adv: str | None, line: int, *, hit: bool, det: bool = True, cov: bool = False, cls: str = "xss"
) -> dict[str, Any]:
    return {
        "target": "t",
        "advisory": adv,
        "class": cls,
        "path": "a.py",
        "line": line,
        "detectable": det,
        "static_hit": hit,
        "coverage": {"b2000": cov, "fp5000": cov or hit},
    }


def test_weighted_recall_excludes_advisories_without_v3() -> None:
    advs = [
        {"advisory": "A", "static_hit": True},
        {"advisory": "B", "static_hit": False},
        {"advisory": "C", "static_hit": True},  # v3 なし: 分子・分母とも除く
        {"advisory": "D", "static_hit": True},  # 基本値 0.0: 分母にも分子にも 0 を足す
    ]
    w = E.weighted_recall(
        advs, {"A": 9.8, "B": 5.0, "C": None, "D": 0.0}, lambda a: a["static_hit"]
    )
    assert w == {
        "numerator": 9.8,
        "denominator": 14.8,
        "value": round(9.8 / 14.8, 3),
        "included": 3,
        "excluded": ["C"],
    }
    empty = E.weighted_recall([{"advisory": "C", "static_hit": True}], {"C": None}, bool)
    assert empty["value"] is None and empty["excluded"] == ["C"]


def test_cell_metrics_counts_advisory_by_any_location() -> None:
    items = [
        _item("A", 1, hit=True),
        _item("A", 2, hit=False, det=False),
        _item("B", 3, hit=False, det=False, cov=True),
        _item("C", 4, hit=False),
    ]
    c = E.cell_metrics(items, ["b2000", "fp5000"])
    assert c["advisories"] == {"k": 1, "n": 3, "rate": 0.333}
    assert c["detectable_advisories"] == {"k": 1, "n": 2, "rate": 0.5}  # A と C
    assert c["locations"] == {"k": 1, "n": 4, "rate": 0.25}
    assert c["detectable_locations"] == {"k": 1, "n": 2, "rate": 0.5}
    assert c["coverage"]["b2000"]["advisories"]["k"] == 1  # B だけ
    assert c["coverage"]["fp5000"]["advisories"]["k"] == 2  # A（当たり）と B


def test_cell_metrics_without_advisories_has_location_level_only() -> None:
    c = E.cell_metrics([_item(None, 1, hit=True), _item(None, 2, hit=False)], ["b2000"])
    assert c["advisories"] is None and c["detectable_advisories"] is None
    assert c["locations"] == {"k": 1, "n": 2, "rate": 0.5}
    assert E.fmt(None) == "—" and E.fmt(E.frac(0, 0)) == "0/0 (—)"


def _meta(score: float | None, band: str | None, ghsa: str | None) -> dict[str, Any]:
    return {
        "name": "n",
        "advisory": "x",
        "cwe_ids": ["CWE-1", "CWE-79"],
        "severity": {
            "cvss": [] if score is None else [{"type": "CVSS_V3"}],
            "cvss_v3_base_score": score,
            "cvss_v3_band": band,
            "ghsa_severity": ghsa,
        },
    }


def test_set_report_breaks_down_by_band_with_counts_and_lists_exclusions() -> None:
    targets = {
        "cwe_class_map": {"CWE-79": "xss"},
        "targets": [
            _meta(9.8, "Critical", "CRITICAL") | {"name": "a", "advisory": "A"},
            _meta(5.0, "Medium", "MODERATE") | {"name": "b", "advisory": "B"},
            _meta(None, None, "LOW") | {"name": "c", "advisory": "C"},
        ],
    }
    meta = E.advisory_meta(targets)
    assert meta["A"]["cwe"] == "CWE-79" and meta["C"]["v3_band"] == E.NO_V3
    items = [_item("A", 1, hit=True), _item("B", 2, hit=False), _item("C", 3, hit=True)]
    rep = E.set_report("cve", items, meta)
    assert list(rep["by_cvss_v3_band"]) == ["Critical", "Medium", E.NO_V3]
    assert rep["by_cvss_v3_band"]["Medium"]["advisories"] == {"k": 0, "n": 1, "rate": 0.0}
    assert rep["cvss_weighted"]["static"]["value"] == round(9.8 / 14.8, 3)
    assert [e["name"] for e in rep["excluded_without_v3"]] == ["c"]
    md = E.markdown({"cve": rep})
    assert "| Critical | 1/1 (1.000) |" in md and "c（C、GHSA LOW）" in md
    # CVSS が無いセット（dev/heldout）はクラス別だけ
    dev = E.set_report("dev", [_item(None, 1, hit=True)], None)
    assert "by_cvss_v3_band" not in dev and "cvss_weighted" not in dev


def test_advisory_meta_requires_recorded_severity() -> None:
    with pytest.raises(ValueError):
        E.advisory_meta({"targets": [{"name": "a", "advisory": "A"}]})


def test_class_cwe_uses_map_then_other() -> None:
    cmap = {"CWE-94": "code-eval"}
    assert E.class_cwe({"cwe_ids": ["CWE-74", "CWE-94"]}, cmap, []) == "CWE-94"
    assert E.class_cwe({"cwe_ids": ["CWE-20", "CWE-614"]}, cmap, ["CWE-614"]) == "CWE-614"
    assert E.class_cwe({"cwe_ids": ["CWE-20"]}, cmap, []) == "（対応なし）"


def _truth(line: int, adv: str = "A") -> Any:
    return bo.Truth(target="t", path="a.py", line=line, cls="xss", detectable=True, advisory=adv)


def _tdict(t: Any) -> dict[str, Any]:
    return {
        "target": t.target,
        "path": t.path,
        "line": t.line,
        "cls": t.cls,
        "detectable": t.detectable,
        "note": "",
        "advisory": t.advisory,
    }


def test_items_from_static_requires_exact_cover() -> None:
    truths = [_truth(1), _truth(5)]
    result = {
        "true_positives": [{"finding": {}, "truth": _tdict(truths[0])}],
        "false_negatives": [_tdict(truths[1])],
    }
    items = E.items_from_static(truths, result)
    assert [i["static_hit"] for i in items] == [True, False]
    with pytest.raises(ValueError):  # 見逃しの欠け（取り違え）は中止
        E.items_from_static(
            truths, {"true_positives": result["true_positives"], "false_negatives": []}
        )
    cov = {"items": [_tdict(truths[0]) | {"covered": False}, _tdict(truths[1]) | {"covered": True}]}
    E.add_coverage(items, "b2000", cov)
    assert [i["coverage"]["b2000"] for i in items] == [False, True]
    with pytest.raises(ValueError):
        E.add_coverage(items, "fp5000", {"items": cov["items"][:1]})


def test_recorded_data_reproduces_recorded_totals() -> None:
    """記録データ（al064-eval-locations.json）が、既存の記録と同じ合計になる（集計の追加のみ）。"""

    data = json.loads(DATA.read_text(encoding="utf-8"))
    rep = E.build_report(data, E.load_targets_json())

    def kn(c: dict[str, Any]) -> tuple[int, int]:
        return c["k"], c["n"]

    o = {k: v["overall"] for k, v in rep.items()}
    assert kn(o["dev"]["locations"]) == (110, 177)
    assert kn(o["heldout"]["locations"]) == (51, 86)
    assert kn(o["cve"]["advisories"]) == (11, 27) and kn(o["cve"]["locations"]) == (14, 73)
    assert kn(o["cve"]["detectable_advisories"]) == (11, 23)
    assert kn(o["cve2"]["advisories"]) == (5, 38) and kn(o["cve2"]["locations"]) == (12, 75)
    assert kn(o["cve2"]["detectable_advisories"]) == (5, 22)
    assert kn(o["cve3"]["advisories"]) == (11, 40) and kn(o["cve3"]["locations"]) == (24, 79)
    assert kn(o["cve3"]["coverage"]["b2000"]["advisories"]) == (19, 40)
    assert kn(o["cve3"]["coverage"]["fp5000"]["advisories"]) == (32, 40)
    assert kn(o["cve2"]["coverage"]["b2000"]["advisories"]) == (16, 38)
    assert kn(o["cve2"]["coverage"]["b2000"]["locations"]) == (34, 75)
    assert kn(o["cve2"]["coverage"]["fp5000"]["advisories"]) == (26, 38)
    assert kn(o["cve"]["coverage"]["b2000"]["advisories"]) == (15, 27)
    assert kn(o["cve"]["coverage"]["fp5000"]["advisories"]) == (18, 27)
    assert kn(o["cve"]["coverage"]["fp5000"]["locations"]) == (52, 73)
    # 正解ファイルの全件がそろっている
    for name in ("dev", "heldout", "cve", "cve2", "cve3"):
        _t, truth_path = bo._select(name)
        assert len(data["sets"][name]["items"]) == len(bo.load_truth(truth_path))
