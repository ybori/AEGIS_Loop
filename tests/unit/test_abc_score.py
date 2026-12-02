"""AL-090: 採点器（scripts/abc_score.py）を、合成の正解と合成の査読結果で確かめる。

パケットは固定の合成フィクスチャ（tests/fixtures/codegraph-app・vulnlab）から作り、正解は本試験の中で
決めた合成のもの（実在の勧告ではない）。AI は使わない。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.abc_support import CODEGRAPH, LAB, SHOP, VULNLAB, build_fixture_packets, load_script

S = load_script("abc_score")
Q = load_script("abc_query_answer")
bo = load_script("benchmark_oss")

X = bo.Truth(SHOP, "shop/storage/runner.py", 7, "command-injection", True, "", "ADV-X")
Y = bo.Truth(SHOP, "shop/helpers.py", 13, "command-injection", True, "", "ADV-Y")
Z = bo.Truth(LAB, "app.py", 92, "sql-injection", True, "", "ADV-Z")
Z2 = bo.Truth(LAB, "app.py", 1, "sql-injection", False, "", "ADV-Z")
TRUTHS = [X, Y, Z, Z2]
SCORES: dict[str, float | None] = {"ADV-X": 9.8, "ADV-Y": None, "ADV-Z": 5.0}
TARGETS = {n: bo.Target(n, "https://example.invalid/r.git", "0" * 40) for n in (SHOP, LAB)}


def _load(p: Path) -> Any:
    return json.loads(p.read_text(encoding="utf-8"))


class Run:
    """合成の査読結果を書く補助（親が書く runlog.json と、査読者の hyp ファイル）。"""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.ranges = _load(root / "private" / "ranges.json")
        self.aliases = _load(root / "private" / "aliases.json")
        self.t2a = {v: k for k, v in self.aliases["targets"].items()}

    def where(self, cfg: str, t: Any) -> tuple[str, str, str]:
        ta = self.t2a[t.target]
        pa = {v: k for k, v in self.aliases["files"][ta].items()}[t.path]
        for shard, e in sorted(self.ranges[cfg].items()):
            if e["target"] == ta and any(a <= t.line <= b for a, b in e["files"].get(pa, [])):
                return shard, ta, pa
        raise AssertionError("not shown")

    def hyp(
        self, cfg: str, t: Any, conf: str, cls: str | None = None, **kw: Any
    ) -> tuple[str, dict[str, Any]]:
        shard, ta, pa = self.where(cfg, t)
        item = {
            "target": ta,
            "path": pa,
            "line": t.line,
            "class": cls or t.cls,
            "cwe": None,
            "confidence": conf,
            "rationale": "synthetic",
            "source_description": "",
            "sink_description": "",
        }
        item.update(kw)
        return shard, item

    def write(
        self,
        cfg: str,
        items: list[tuple[str, dict[str, Any]]],
        statuses: dict[str, list[str]] | None = None,
    ) -> None:
        statuses = statuses or {}
        by_shard: dict[str, list[dict[str, Any]]] = {}
        for shard, it in items:
            by_shard.setdefault(shard, []).append(it)
        runlog: dict[str, Any] = {"config": cfg, "shards": {}}
        for shard in sorted(self.ranges[cfg]):
            st = statuses.get(shard, ["ok"])
            runlog["shards"][shard] = {
                "attempts": [
                    {"attempt": i, "status": s, "reason": "synthetic"} for i, s in enumerate(st, 1)
                ]
            }
            if st[-1] == "ok":
                (self.root / cfg / f"hyp-{shard}-a{len(st)}.json").write_text(
                    json.dumps(by_shard.get(shard, [])), encoding="utf-8"
                )
        (self.root / cfg / "runlog.json").write_text(json.dumps(runlog), encoding="utf-8")


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    out = tmp_path / "packets"
    build_fixture_packets(out)
    return out


def _score(root: Path, configs: tuple[str, ...] = ("B",)) -> dict[str, Any]:
    p = S.load_packets(root, "fixture")
    result: dict[str, Any] = S.score(p, TRUTHS, TARGETS, SCORES, configs)
    return result


def test_cross_file_definition_on_the_fixture_map() -> None:
    from aegis_adapters.codemap import analyzer as A
    from aegis_adapters.codemap.model import parse_codemap

    cm = parse_codemap(json.dumps(A.analyze(CODEGRAPH)))
    assert S.is_cross_file(cm, "shop/storage/runner.py", 7)  # 呼び出し元が別のファイル
    assert S.is_cross_file(cm, "shop/helpers.py", 13)  # 呼び出し先が別のファイル
    assert not S.is_cross_file(cm, "shop/util.py", 9)  # デコレーターとしての使用は辺にならない
    assert not S.is_cross_file(cm, "shop/helpers.py", 1)  # モジュール直下
    lab = parse_codemap(json.dumps(A.analyze(VULNLAB)))
    assert not S.is_cross_file(lab, "app.py", 92)
    assert not S.is_cross_file(None, "app.py", 92)


def test_scores_recall_cvss_in_range_cross_file_and_precision(root: Path) -> None:
    r = Run(root)
    items = [
        r.hyp("B", X, "high"),
        r.hyp("B", Y, "low"),
        r.hyp("B", Z, "med", cls="xss"),
        r.hyp("B", X, "med", extra=1),  # unknown_field
        r.hyp("B", X, "med", line=9999),  # line_not_in_shard
        r.hyp("B", X, "med", cwe="89"),  # bad_cwe
        r.hyp("B", X, "med", path="app.py"),  # unknown_path
        r.hyp("B", X, "sure"),  # bad_confidence
    ]
    r.write("B", items)
    res = _score(root)
    assert res["cross_file_truths"] == 2 and res["cross_file_advisories"] == 2
    b = res["configs"]["B"]
    assert b["hypotheses_valid"] == 3
    assert b["hypotheses_dropped"] == {
        "bad_confidence": 1,
        "bad_cwe": 1,
        "line_not_in_shard": 1,
        "unknown_field": 1,
        "unknown_path": 1,
    }
    assert b["shards_missing"] == []
    assert b["range_all_shards"]["advisories"] == {"k": 3, "n": 3, "ratio": 1.0}
    assert b["range_all_shards"]["locations"]["k"] == 4
    h = b["headline"]  # min_confidence = med
    assert (
        h["advisory"]["k"] == 1
        and h["advisory"]["n"] == 3
        and h["advisory"]["detected"] == ["ADV-X"]
    )
    assert h["location"]["k"] == 1 and h["location"]["n"] == 4
    assert h["cvss_weighted"] == {
        "numerator": 9.8,
        "denominator": 14.8,
        "value": 0.662,
        "included": 2,
        "excluded": ["ADV-Y"],
    }
    assert h["in_range_but_missed"]["advisories"] == ["ADV-Y", "ADV-Z"]
    assert h["in_range_but_missed"]["locations_count"] == {"k": 3, "n": 4, "ratio": 0.75}
    assert h["cross_file"]["locations"] == {"k": 1, "n": 2, "ratio": 0.5}
    assert h["cross_file"]["advisories"] == {"k": 1, "n": 2, "ratio": 0.5}
    assert h["unmatched_findings"] == 1
    low = b["by_threshold"]["low"]
    assert low["advisory"]["detected"] == ["ADV-X", "ADV-Y"]
    assert low["cross_file"]["advisories"]["k"] == 2
    assert b["by_threshold"]["high"]["advisory"]["k"] == 1
    prec = b["precision"]
    assert prec["bucket"]["high"] == {
        "hypotheses": 1,
        "tp_one_to_one": 1,
        "matched": 1,
        "precision_lower_bound": 1.0,
    }
    assert prec["bucket"]["med"]["precision_lower_bound"] == 0.0
    assert prec["bucket"]["low"]["matched"] == 1
    assert prec["threshold"]["med"] == {
        "hypotheses": 2,
        "tp_one_to_one": 1,
        "matched": 1,
        "precision_lower_bound": 0.5,
    }
    assert prec["threshold"]["low"]["precision_lower_bound"] == 0.667


def test_duplicates_count_as_matched_for_precision(root: Path) -> None:
    r = Run(root)
    r.write("B", [r.hyp("B", X, "high"), r.hyp("B", X, "high", line=6)])  # 行差 1 の重複
    prec = _score(root)["configs"]["B"]["precision"]["bucket"]["high"]
    assert prec == {"hypotheses": 2, "tp_one_to_one": 1, "matched": 2, "precision_lower_bound": 1.0}


def test_failed_shards_are_reported_missing_not_dropped(root: Path) -> None:
    r = Run(root)
    shard_x = r.where("B", X)[0]
    r.write("B", [r.hyp("B", X, "high")], {shard_x: ["failed", "failed"]})
    b = _score(root)["configs"]["B"]
    assert b["shards_missing"] == [shard_x]
    assert b["reruns"] == 1
    assert b["headline"]["advisory"]["k"] == 0 and b["headline"]["advisory"]["n"] == 3
    assert b["range_all_shards"]["locations"]["k"] == 4
    assert b["range_reviewed_shards"]["locations"]["k"] < 4  # 見られなかった範囲は数えない
    assert b["shard_problems"][shard_x] == "synthetic"


def test_rerun_output_is_used_and_cost_counts_every_attempt(root: Path) -> None:
    r = Run(root)
    shard_x = r.where("C", X)[0]
    Q.request_path(root, shard_x, 2, 1).write_text(
        json.dumps({"queries": [{"fn": "summary_of", "args": {"fid": 0}}]}), encoding="utf-8"
    )
    Q.answer(root, shard_x, 1, attempt=2)
    r.write("C", [r.hyp("C", X, "med")], {shard_x: ["failed", "ok"]})
    res = _score(root, ("C",))["configs"]["C"]
    assert res["headline"]["advisory"]["detected"] == ["ADV-X"]
    cost = res["cost"]
    m = _load(root / "manifest.json")["configs"]["C"]
    one_each = m["chars_presented_one_attempt_each"]
    shard_chars = next(e["chars"] for e in m["shard_files"] if e["file"] == f"shard-{shard_x}.txt")
    extra = m["prompt_chars_per_reviewer"] + shard_chars
    assert cost["reviewer_invocations"] == m["shards"] + 1
    assert cost["chars_presented_shards_and_prompts"] == one_each + extra
    assert cost["query"]["queries"] == 1 and cost["query"]["by_function"] == {"summary_of": 1}
    assert cost["query"]["answer_chars"] > 0
    assert cost["chars_presented_total"] == one_each + extra + cost["query"]["answer_chars"]


def test_ok_without_a_valid_output_file_is_missing(root: Path) -> None:
    r = Run(root)
    r.write("B", [])
    shard = sorted(r.ranges["B"])[0]
    (root / "B" / f"hyp-{shard}-a1.json").write_text('{"not": "an array"}', encoding="utf-8")
    b = _score(root)["configs"]["B"]
    assert b["shards_missing"] == [shard]
    assert "output_not_array" in b["shard_problems"][shard]


def test_whole_file_parse_rules() -> None:
    shown = {"F001.py": [(1, 10)]}
    assert S.parse_hyp_file("[", "T01", shown, "t", {"F001.py": "a.py"}) == "output_not_json"
    assert S.parse_hyp_file('[{"a":1,"a":2}]', "T01", shown, "t", {}) == "output_not_json"
    many = json.dumps([{}] * (S.MAX_HYPOTHESES_PER_SHARD + 3))
    res = S.parse_hyp_file(many, "T01", shown, "t", {})
    assert not isinstance(res, str)
    assert (
        res[1]["too_many_hypotheses"] == 3 and res[1]["missing_field"] == S.MAX_HYPOTHESES_PER_SHARD
    )


def test_refuses_incomplete_or_modified_runs(root: Path) -> None:
    with pytest.raises(S.ScoreRefused, match=r"runlog\.json is missing"):
        _score(root)
    r = Run(root)
    r.write("B", [])
    runlog = _load(root / "B" / "runlog.json")
    runlog["shards"].pop(sorted(runlog["shards"])[0])
    (root / "B" / "runlog.json").write_text(json.dumps(runlog), encoding="utf-8")
    with pytest.raises(S.ScoreRefused, match="every shard"):
        _score(root)
    r.write("B", [], {sorted(r.ranges["B"])[0]: ["ok", "ok"]})
    with pytest.raises(S.ScoreRefused, match="status sequence"):
        _score(root)
    shard = root / "B" / "shard-001.txt"
    shard.write_text(shard.read_text(encoding="utf-8") + "x", encoding="utf-8")
    with pytest.raises(S.ScoreRefused, match="does not match the manifest"):
        S.load_packets(root, "fixture")
    with pytest.raises(S.ScoreRefused, match="built for set"):
        S.load_packets(root, "cve3")


def test_range_only_is_refused_on_the_frozen_set(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        S.main(
            [
                "--set",
                "cve4",
                "--root",
                str(tmp_path),
                "--out",
                str(tmp_path / "o.json"),
                "--range-only",
            ]
        )
        == 2
    )
    assert "frozen set cve4" in capsys.readouterr().err
    assert not (tmp_path / "o.json").exists()


def test_range_only_counts_coverage(root: Path) -> None:
    p = S.load_packets(root, "fixture")
    res = S.range_only(p, TRUTHS)
    assert res["configs"]["B"]["locations"] == {"k": 4, "n": 4, "ratio": 1.0}
    assert res["configs"]["B"]["union_lines"] == p.manifest["configs"]["B"]["distinct_lines_shown"]


def test_check_output_reports_only_counts(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    r = Run(root)
    shard, item = r.hyp("B", X, "high")
    (root / "B" / f"hyp-{shard}-a1.json").write_text(
        json.dumps([item, {**item, "class": "nope"}]), encoding="utf-8"
    )
    p = S.load_packets(root, "fixture")
    assert S.check_output(p, "B", shard, 1) == "valid: 1 hypotheses, dropped {'unknown_class': 1}"
    assert S.check_output(p, "B", shard, 2) == "invalid: output_missing"
    with pytest.raises(S.ScoreRefused):
        S.check_output(p, "B", "../1", 1)
    args = ["--set", "cve4", "--root", str(root), "--check-output", "B", shard, "1"]
    assert S.main(args) == 2  # パケットのセットが違う
    out = capsys.readouterr()
    assert "rationale" not in out.out + out.err
