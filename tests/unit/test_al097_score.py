"""AL-097: 採点器（scripts/abc_score.py）の構成 A・B・B2・D、ラベルの部分集合、判定の規則。

パケットは固定の合成フィクスチャから作り、正解・対象の JSON は本試験の中で決めた合成のもの
（実在の勧告ではない）。AI は使わない。事前登録: docs/evidence/AL-097-prereg.md §7・§8。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.abc_support import build_fixture_packets, load_script
from tests.unit.test_abc_score import SCORES, TARGETS, TRUTHS, Run, X, Y, Z

S = load_script("abc_score")

# 合成の対象の JSON（cve5 と同じ形の cross_file ラベル）:
# ADV-X は X1 と X2、ADV-Y は X1 だけ、ADV-Z はまたがない
TARGETS_JSON: dict[str, Any] = {
    "targets": [
        {"advisory": "ADV-X", "cross_file": {"flag": True, "x1_diff": True, "x2_flow": True}},
        {"advisory": "ADV-Y", "cross_file": {"flag": True, "x1_diff": True, "x2_flow": False}},
        {"advisory": "ADV-Z", "cross_file": {"flag": False, "x1_diff": False, "x2_flow": False}},
    ]
}


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    out = tmp_path / "packets"
    build_fixture_packets(out, experiment="al097")
    return out


def test_dataset_subsets_from_cross_file_labels() -> None:
    subsets = S.dataset_subsets(TARGETS_JSON)
    assert subsets == {
        "dataset_cross_file": {"ADV-X", "ADV-Y"},
        "dataset_x2_flow": {"ADV-X"},
        "dataset_not_cross_file": {"ADV-Z"},
    }
    assert S.dataset_subsets({"targets": [{"advisory": "A"}]}) is None
    assert S.dataset_subsets({"targets": []}) is None


def test_al097_configs_are_scored_with_subsets_and_the_decision_rule(root: Path) -> None:
    r = Run(root)
    r.write("A", [r.hyp("A", Z, "med")] if _shown(r, "A", Z) else [])
    r.write("B", [r.hyp("B", X, "med")])
    r.write("B2", [r.hyp("B2", X, "high"), r.hyp("B2", Y, "low")])
    r.write("D", [r.hyp("D", X, "med"), r.hyp("D", Y, "med"), r.hyp("D", Z, "high")])
    p = S.load_packets(root, "fixture")
    assert S.configs_of(p.manifest) == ("A", "B", "B2", "D")
    res = S.score(p, TRUTHS, TARGETS, SCORES, subsets=S.dataset_subsets(TARGETS_JSON))
    assert list(res["configs"]) == ["A", "B", "B2", "D"]
    assert res["advisory_subsets"] == {
        "dataset_cross_file": {"advisories": 2, "truths": 2},
        "dataset_not_cross_file": {"advisories": 1, "truths": 2},
        "dataset_x2_flow": {"advisories": 1, "truths": 1},
    }
    d = res["configs"]["D"]["headline"]
    assert d["advisory"]["k"] == 3
    assert d["advisory_subsets"]["dataset_cross_file"]["advisories"] == {
        "k": 2,
        "n": 2,
        "ratio": 1.0,
    }
    assert d["advisory_subsets"]["dataset_x2_flow"]["locations"] == {"k": 1, "n": 1, "ratio": 1.0}
    assert d["advisory_subsets"]["dataset_not_cross_file"]["locations"]["n"] == 2
    # B2 の Y は low なので med の見出しでは数えない
    assert res["configs"]["B2"]["headline"]["advisory"]["detected"] == ["ADV-X"]
    rule = res["decision"]
    all_ = rule["scopes"]["all"]
    assert all_["noise_B_vs_B2"] == 0 and all_["threshold"] == 1
    assert all_["contrasts"]["D-B"] == {
        "diff": 2,
        "only_D": ["ADV-Y", "ADV-Z"],
        "only_B": [],
        "beyond_noise": True,
    }
    x2 = rule["scopes"]["dataset_x2_flow"]["contrasts"]["D-B"]
    assert x2["diff"] == 0 and not x2["beyond_noise"]
    # AL-090 の codemap による定義も引き続き出す
    assert "cross_file" in d and res["cross_file_truths"] == 2
    # 費用は構成ごと（B2 は B と同じパケット）
    assert (
        res["configs"]["B2"]["cost"]["chars_presented_total"]
        == res["configs"]["B"]["cost"]["chars_presented_total"]
    )
    assert (
        res["configs"]["D"]["cost"]["chars_presented_total"]
        > res["configs"]["B"]["cost"]["chars_presented_total"]
    )


def _shown(r: Run, cfg: str, t: Any) -> bool:
    try:
        r.where(cfg, t)
    except AssertionError:
        return False
    return True


def _result(det: dict[str, list[str]]) -> dict[str, Any]:
    return {
        "configs": {
            c: {"headline": {"advisory": {"detected": v}, "advisory_subsets": {}}}
            for c, v in det.items()
        }
    }


def test_decision_rule_uses_the_b_vs_b2_difference_as_noise() -> None:
    # ぶれ 2（B 4 件・B2 2 件）: D−B = +2 はぶれを超えない、D−A = +3 は超える
    res = _result(
        {
            "A": ["a1", "a2", "a3"],
            "B": ["a1", "a2", "a3", "a4"],
            "B2": ["a1", "a2"],
            "D": ["a1", "a2", "a3", "a4", "a5", "a6"],
        }
    )
    e = S.decision(res)["scopes"]["all"]
    assert e["noise_B_vs_B2"] == 2 and e["threshold"] == 2 and e["discordant_B_vs_B2"] == 2
    assert e["contrasts"]["D-B"]["diff"] == 2 and not e["contrasts"]["D-B"]["beyond_noise"]
    assert e["contrasts"]["D-A"]["diff"] == 3 and e["contrasts"]["D-A"]["beyond_noise"]
    assert e["contrasts"]["B-A"]["diff"] == 1 and not e["contrasts"]["B-A"]["beyond_noise"]
    # ぶれ 0 でも、1 件の差はぶれを超えるとしない（下限 1）
    res = _result({"A": [], "B": ["a1"], "B2": ["a1"], "D": ["a1", "a2"]})
    e = S.decision(res)["scopes"]["all"]
    assert e["threshold"] == 1 and not e["contrasts"]["D-B"]["beyond_noise"]
    # 負の差も同じ規則（|差|）
    res = _result({"A": [], "B": ["a1", "a2", "a3"], "B2": ["a1", "a2", "a3"], "D": ["a1"]})
    assert S.decision(res)["scopes"]["all"]["contrasts"]["D-B"]["beyond_noise"]
    # B2 が無い（AL-090）なら判定しない
    assert S.decision(_result({"A": [], "B": [], "C": []})) is None


def test_al090_results_have_no_subsets_or_decision(tmp_path: Path) -> None:
    out = tmp_path / "p"
    build_fixture_packets(out)
    r = Run(out)
    r.write("B", [r.hyp("B", X, "high")])
    p = S.load_packets(out, "fixture")
    assert S.configs_of(p.manifest) == ("A", "B", "C")
    res = S.score(p, TRUTHS, TARGETS, SCORES, ("B",))
    assert "decision" not in res and "advisory_subsets" not in res
    assert "advisory_subsets" not in res["configs"]["B"]["headline"]


def test_check_output_accepts_b2_and_d(root: Path) -> None:
    r = Run(root)
    for cfg in ("B2", "D"):
        shard, item = r.hyp(cfg, X, "high")
        (root / cfg / f"hyp-{shard}-a1.json").write_text(json.dumps([item]), encoding="utf-8")
        p = S.load_packets(root, "fixture")
        assert S.check_output(p, cfg, shard, 1) == "valid: 1 hypotheses, dropped {}"
    with pytest.raises(S.ScoreRefused):
        S.check_output(S.load_packets(root, "fixture"), "C", "001", 1)


def test_modified_b2_or_d_packets_are_refused(root: Path) -> None:
    for cfg in ("B2", "D"):
        shard = root / cfg / "shard-001.txt"
        original = shard.read_text(encoding="utf-8")
        shard.write_text(original + "x", encoding="utf-8")
        with pytest.raises(S.ScoreRefused, match="does not match the manifest"):
            S.load_packets(root, "fixture")
        shard.write_text(original, encoding="utf-8")
    S.load_packets(root, "fixture")


def test_range_only_is_refused_on_cve5(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "o.json"
    args = ["--set", "cve5", "--root", str(tmp_path), "--out", str(out), "--range-only"]
    assert S.main(args) == 2
    assert "frozen set cve5" in capsys.readouterr().err
    assert not out.exists()


def test_range_only_counts_all_al097_configs(root: Path) -> None:
    p = S.load_packets(root, "fixture")
    res = S.range_only(p, TRUTHS)
    assert list(res["configs"]) == ["A", "B", "B2", "D"]
    for cfg in ("B", "B2", "D"):
        assert res["configs"][cfg]["locations"] == {"k": 4, "n": 4, "ratio": 1.0}
    assert res["configs"]["D"]["union_lines"] == res["configs"]["B"]["union_lines"]
    assert res["configs"]["D"]["shard_chars_total"] > res["configs"]["B"]["shard_chars_total"]
    assert Y.advisory == "ADV-Y"
