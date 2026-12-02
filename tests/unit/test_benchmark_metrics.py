"""ベンチマーク（scripts/benchmark_oss.py）の照合・指標計算。ネットワーク・docker 不要。"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "benchmark_oss", ROOT / "scripts" / "benchmark_oss.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["benchmark_oss"] = mod  # dataclass が自モジュールを参照するため
    spec.loader.exec_module(mod)
    return mod


B = _load()


def _f(path: str, line: int, cls: str, target: str = "t") -> object:
    return B.Finding(target=target, path=path, line=line, cls=cls, rule_id="r", scanner="s")


def _t(path: str, line: int, cls: str, detectable: bool = True, target: str = "t") -> object:
    return B.Truth(target=target, path=path, line=line, cls=cls, detectable=detectable)


def test_bandit_ids_map_to_classes() -> None:
    from aegis_adapters.bandit import KEPT_TESTS

    assert B.rule_class("bandit", "bandit.B602") == "command-injection"
    assert B.rule_class("bandit", "bandit.B105") == "hardcoded-secret"
    assert B.rule_class("bandit", "bandit.B101") == "other"  # 採用外
    # 通信（B323/B501）以外の採用 id はすべて正解のクラスへ写像する
    unmapped = {t for t in KEPT_TESTS if "bandit." + t not in B.BANDIT_CLASS}
    assert unmapped == {"B323", "B501"}


def test_match_tolerance_class_and_path() -> None:
    truths = [
        _t("a.py", 10, "sql-injection"),
        _t("a.py", 30, "xss", detectable=False),
        _t("b.py", 5, "hardcoded-secret"),
    ]
    findings = [
        _f("a.py", 13, "sql-injection"),  # 行差 3 → TP
        _f("a.py", 30, "sql-injection"),  # クラス違い → FP
        _f("b.py", 9, "hardcoded-secret"),  # 行差 4 → FP
        _f("c.py", 5, "hardcoded-secret"),  # パス違い → FP
    ]
    res = B.match(findings, truths)
    assert [(f.path, f.line) for f, _ in res.tp] == [("a.py", 13)]
    assert len(res.fp) == 3
    assert {(t.path, t.line) for t in res.fn} == {("a.py", 30), ("b.py", 5)}
    assert res.duplicates == []


def test_match_is_one_to_one_and_counts_duplicates() -> None:
    truths = [_t("a.py", 10, "hardcoded-secret"), _t("a.py", 12, "hardcoded-secret")]
    findings = [
        _f("a.py", 10, "hardcoded-secret"),
        _f("a.py", 11, "hardcoded-secret"),
        _f("a.py", 12, "hardcoded-secret"),
    ]
    res = B.match(findings, truths)
    # 10→10, 11→12（未使用で最も近い）、12 は使用済みにしか当たらない → 重複
    assert len(res.tp) == 2
    assert len(res.duplicates) == 1
    assert res.fp == [] and res.fn == []


def test_match_other_target_does_not_match() -> None:
    res = B.match([_f("a.py", 1, "xss", target="x")], [_t("a.py", 1, "xss", target="y")])
    assert len(res.fp) == 1 and len(res.fn) == 1 and res.tp == []


def test_metrics_overall_and_detectable() -> None:
    truths = [
        _t("a.py", 1, "sql-injection"),
        _t("a.py", 20, "sql-injection"),
        _t("a.py", 40, "auth-logic", detectable=False),
        _t("a.py", 60, "auth-logic", detectable=False),
    ]
    findings = [_f("a.py", 1, "sql-injection"), _f("a.py", 80, "code-eval")]
    m = B.metrics(B.match(findings, truths))
    assert (m["tp"], m["fp"], m["fn"]) == (1, 1, 3)
    assert m["precision"] == 0.5
    assert m["recall"] == 0.25
    d = m["detectable"]
    assert (d["tp"], d["fn"], d["recall"]) == (1, 1, 0.5)


def test_metrics_empty_is_none_not_zero() -> None:
    m = B.metrics(B.match([], []))
    assert m["precision"] is None and m["recall"] is None


def test_summarize_per_target_and_class() -> None:
    truths = [_t("a.py", 1, "xss", target="p"), _t("b.py", 1, "ssrf", target="q")]
    findings = [_f("a.py", 1, "xss", target="p"), _f("z.py", 1, "ssrf", target="q")]
    s = B.summarize(B.match(findings, truths), ["p", "q"])
    assert s["per_target"]["p"]["recall"] == 1.0
    assert s["per_target"]["q"]["tp"] == 0 and s["per_target"]["q"]["fp"] == 1
    assert s["per_class"]["ssrf"]["fn"] == 1


def test_rule_class_mapping_and_scope() -> None:
    assert B.rule_class("gitleaks", "generic-api-key") == "hardcoded-secret"
    assert B.rule_class("semgrep", "aegis.python.sql-string-build") == "sql-injection"
    assert B.rule_class("semgrep", "unknown.rule") == "other"
    assert not B.in_scope("app/tests/test_x.py")
    assert not B.in_scope("app/tests.py")
    assert not B.in_scope("x/migrations/0001.py")
    assert not B.in_scope("static/js/app.js")
    assert B.in_scope("app/views.py")


def test_every_semgrep_rule_is_mapped() -> None:
    rules = (ROOT / "packages/adapters/src/aegis_adapters/rules/semgrep-python-v1.yml").read_text()
    ids = [
        ln.split("id:", 1)[1].strip() for ln in rules.splitlines() if ln.strip().startswith("- id:")
    ]
    # ADR-018 の生成規則（クラスごとに固定 id）も写像されていること
    from aegis_adapters.wrapper_sinks import RULE_ID_PREFIX, SINK_CLASSES

    generated = {RULE_ID_PREFIX + c for c in SINK_CLASSES}
    assert ids and set(ids) | generated == set(B.RULE_CLASS)


def test_ground_truth_file_is_well_formed() -> None:
    data = json.loads((ROOT / "config/benchmark/ground-truth.json").read_text(encoding="utf-8"))
    commits = {t.name: t.commit for t in B.TARGETS}
    for item in data["items"]:
        assert item["commit"] == commits[item["target"]]
        assert isinstance(item["detectable"], bool) and item["line"] > 0
        assert B.in_scope(item["path"])
    assert len(B.load_truth()) == len(data["items"])


def test_target_scope_include_and_excluded_dirs() -> None:
    t = B.Target("s", "u", "c", include=("python/LFI/",), exclude_dirs=("static",))
    assert B.target_in_scope(t, "python/LFI/LFI.py")
    assert not B.target_in_scope(t, "python/CMD/CMD.py")  # include 外
    assert not B.target_in_scope(t, "python/LFI/static/css/x.css")  # 同梱の静的資産
    assert not B.target_in_scope(t, "python/LFI/tests/test_a.py")  # 共通の除外は維持
    assert B.target_in_scope(B.Target("a", "u", "c"), "any/file.py")  # include 空 = 全体


def test_heldout_files_are_well_formed_and_disjoint_from_dev() -> None:
    targets = B.load_targets()
    by_name = {t.name: t for t in targets}
    assert not set(by_name) & {t.name for t in B.TARGETS}
    assert not {t.url for t in targets} & {t.url for t in B.TARGETS}
    data = json.loads(B.HELDOUT_TRUTH.read_text(encoding="utf-8"))
    for item in data["items"]:
        t = by_name[item["target"]]
        assert item["commit"] == t.commit
        assert isinstance(item["detectable"], bool) and item["line"] > 0
        assert B.target_in_scope(t, item["path"])
    assert len(B.load_truth(B.HELDOUT_TRUTH)) == len(data["items"])


def _ta(path: str, line: int, cls: str, adv: str, detectable: bool = True) -> object:
    return B.Truth(target="t", path=path, line=line, cls=cls, detectable=detectable, advisory=adv)


def test_advisory_recall_counts_advisory_once_if_any_item_hit() -> None:
    truths = [
        _ta("a.py", 10, "open-redirect", "GHSA-1"),
        _ta("a.py", 50, "open-redirect", "GHSA-1"),
        _ta("b.py", 5, "sql-injection", "GHSA-2", detectable=False),
        _ta("c.py", 7, "xss", "GHSA-3"),
    ]
    res = B.match([_f("a.py", 51, "open-redirect")], truths)
    ar = B.advisory_recall(res)
    assert (ar["advisories"], ar["detected"], ar["recall"]) == (3, 1, 0.3333)
    # GHSA-2 は検出可能な正解を含まない → 検出可能アドバイザリは 2 件
    assert (ar["detectable_advisories"], ar["detectable_recall"]) == (2, 0.5)
    assert ar["per_advisory"]["GHSA-1"]["detected"] is True
    assert ar["per_advisory"]["GHSA-1"]["items"] == 2
    assert ar["per_class"]["xss"] == {"advisories": 1, "detected": 0}


def _fr(path: str, line: int, rule: str, target: str = "t") -> object:
    return B.Finding(target=target, path=path, line=line, cls="c", rule_id=rule, scanner="s")


def test_fix_detection_compares_counts_per_path_and_rule() -> None:
    t1 = _ta("a.py", 10, "c", "GHSA-1")
    t2 = _ta("b.py", 3, "c", "GHSA-2")
    v1, v1b, v2 = _fr("a.py", 10, "r1"), _fr("a.py", 40, "r1"), _fr("b.py", 3, "r2")
    tp = [(v1, t1), (v2, t2)]
    vuln = [v1, v1b, v2, _fr("z.py", 1, "r1")]
    fix = [_fr("a.py", 44, "r1"), _fr("b.py", 9, "r2")]  # a.py は 2→1、b.py は 1→1
    rows = {r["advisory"]: r for r in B.fix_detection(tp, vuln, fix)}
    assert (rows["GHSA-1"]["vulnerable_count"], rows["GHSA-1"]["fix_count"]) == (2, 1)
    assert rows["GHSA-1"]["disappeared"] is True
    assert rows["GHSA-2"]["disappeared"] is False


def test_apply_triage_exact_match_untriaged_and_stale() -> None:
    items = [
        B.TriageItem("t", "a.py", 1, "r", "true-issue"),
        B.TriageItem("t", "a.py", 9, "r", "acceptable"),
        B.TriageItem("t", "b.py", 2, "r", "false-positive"),
        B.TriageItem("t", "gone.py", 1, "r", "false-positive"),
    ]
    found = [_fr("a.py", 1, "r"), _fr("a.py", 9, "r"), _fr("b.py", 2, "r")]
    out = B.apply_triage(found, items)
    assert out["counts"] == {"true-issue": 1, "acceptable": 1, "false-positive": 1}
    assert (out["precision_strict"], out["precision_lenient"]) == (0.3333, 0.6667)
    assert [s["path"] for s in out["stale"]] == ["gone.py"]
    # 行がずれた指摘は未判定。未判定があれば適合率は出さない（検査不能を合格にしない）
    out2 = B.apply_triage([*found, _fr("b.py", 3, "r")], items)
    assert len(out2["untriaged"]) == 1
    assert out2["precision_strict"] is None and out2["precision_lenient"] is None


def test_load_triage_rejects_unknown_verdict(tmp_path: Path) -> None:
    p = tmp_path / "t.json"
    item = {"target": "t", "path": "a.py", "line": 1, "rule_id": "r", "verdict": "maybe"}
    p.write_text(json.dumps({"targets": [], "items": [item]}), encoding="utf-8")
    try:
        B.load_triage(p)
    except ValueError:
        return
    raise AssertionError("unknown verdict accepted")


def test_count_lines_only_in_scope_py_and_html(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.py").write_text("x = 1\n\n  \ny = 2\n", encoding="utf-8")
    (tmp_path / "pkg" / "t.html").write_text("<p>\n</p>\n", encoding="utf-8")
    (tmp_path / "pkg" / "tests").mkdir()
    (tmp_path / "pkg" / "tests" / "b.py").write_text("z = 3\n", encoding="utf-8")
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "c.py").write_text("w = 4\n", encoding="utf-8")
    (tmp_path / "pkg" / "s.js").write_text("var a;\n", encoding="utf-8")
    t = B.Target("t", "u", "c", include=("pkg/",))
    assert B.count_lines(tmp_path, t) == {"py": 2, "html": 2}


def test_cve_files_are_well_formed() -> None:
    targets = B.load_targets(B.CVE_TARGETS)
    by_name = {t.name: t for t in targets}
    assert len(by_name) == len(targets)
    assert len({t.url.lower() for t in targets}) == len(targets)  # 1 リポジトリ 1 対象
    raw = json.loads(B.CVE_TARGETS.read_text(encoding="utf-8"))["targets"]
    advisories = {e["advisory"]: e for e in raw}
    for t in targets:
        assert t.include and len(t.commit) == 40 and len(t.fix_commit) == 40
        assert t.commit != t.fix_commit
    data = json.loads(B.CVE_TRUTH.read_text(encoding="utf-8"))
    for item in data["items"]:
        t = by_name[item["target"]]
        assert item["commit"] == t.commit
        assert advisories[item["advisory"]]["name"] == t.name
        assert advisories[item["advisory"]]["class"] == item["class"]
        assert isinstance(item["detectable"], bool) and item["line"] > 0
        assert B.target_in_scope(t, item["path"])
    truths = B.load_truth(B.CVE_TRUTH)
    assert len(truths) == len(data["items"]) and all(t.advisory for t in truths)
    assert {t.advisory for t in truths} == set(advisories)  # 全アドバイザリに正解がある


def test_realcode_triage_file_is_well_formed() -> None:
    targets = B.load_targets(B.REALCODE_TRIAGE)
    by_name = {t.name: t for t in targets}
    assert all(len(t.commit) == 40 for t in targets)
    assert by_name["aegis"].url == str(ROOT)  # "self" は本リポジトリ
    items = B.load_triage()
    keys = [(i.target, i.path, i.line, i.rule_id) for i in items]
    assert len(keys) == len(set(keys))  # 1 指摘 1 判定
    for i in items:
        assert B.target_in_scope(by_name[i.target], i.path)
        assert i.reason


def test_apply_triage_per_target_counts_untriaged_separately() -> None:
    items = [
        B.TriageItem("t", "a.py", 1, "r", "acceptable"),
        B.TriageItem("u", "b.py", 2, "r", "false-positive"),
    ]
    found = [_fr("a.py", 1, "r"), _fr("a.py", 5, "r"), _fr("b.py", 2, "r", target="u")]
    per = B.apply_triage(found, items)["per_target"]
    assert per["t"] == {
        "findings": 2,
        "untriaged": 1,
        "true-issue": 0,
        "acceptable": 1,
        "false-positive": 0,
    }
    assert per["u"]["false-positive"] == 1 and per["u"]["untriaged"] == 0


def test_select_second_independent_sets() -> None:
    targets, truth = B._select("cve2")
    assert truth == B.CVE2_TRUTH and len(targets) >= 30
    targets, truth = B._select("realcode2")
    assert truth is None and {t.name for t in targets} == {"warehouse", "netbox", "wagtail"}
    targets, truth = B._select("cve3")
    assert truth == B.CVE3_TRUTH and len(targets) >= 30
    targets, truth = B._select("cve4")
    assert truth == B.CVE4_TRUTH and 10 <= len(targets) <= 15
    targets, truth = B._select("cve5")  # AL-097 で配線
    assert truth == B.CVE5_TRUTH == CVE5_TRUTH and len(targets) == 18
    assert B.CVE5_TARGETS == CVE5_TARGETS
    assert set(B.SET_NAMES) == {
        "dev",
        "heldout",
        "cve",
        "realcode",
        "cve2",
        "realcode2",
        "cve3",
        "cve4",
        "cve5",
    }
    assert "cve3" in B.ADVISORY_SETS and "cve4" in B.ADVISORY_SETS and "cve5" in B.ADVISORY_SETS
    try:
        B._select("nope")
    except ValueError:
        return
    raise AssertionError("unknown set accepted")


def _repos(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {e["url"].rstrip("/").lower() for e in data["targets"] if e["url"] != "self"}


def test_second_sets_are_disjoint_from_all_existing_sets() -> None:
    old = (
        {t.url.lower() for t in B.TARGETS}
        | _repos(B.HELDOUT_TARGETS)
        | _repos(B.CVE_TARGETS)
        | _repos(B.REALCODE_TRIAGE)
    )
    cve2, rc2 = _repos(B.CVE2_TARGETS), _repos(B.REALCODE2_TRIAGE)
    assert not cve2 & old and not rc2 & old and not cve2 & rc2
    old_raw = json.loads(B.CVE_TARGETS.read_text(encoding="utf-8"))
    old_adv = {e["advisory"] for e in old_raw["targets"]}
    old_adv |= {e["advisory"] for e in old_raw["skipped_candidates"]}
    new = json.loads(B.CVE2_TARGETS.read_text(encoding="utf-8"))
    assert not {e["advisory"] for e in new["targets"]} & old_adv
    # 選定窓: 既存セット（公開 2020–2025）と重ならない
    assert all(not ("2020" <= e["published"][:4] <= "2025") for e in new["targets"])


def test_cve2_files_are_well_formed() -> None:
    targets = B.load_targets(B.CVE2_TARGETS)
    by_name = {t.name: t for t in targets}
    assert len(by_name) == len(targets) and 30 <= len(targets) <= 40
    assert len({t.url.lower() for t in targets}) == len(targets)  # 1 リポジトリ 1 対象
    raw = json.loads(B.CVE2_TARGETS.read_text(encoding="utf-8"))["targets"]
    advisories = {e["advisory"]: e for e in raw}
    per_class: dict[str, int] = {}
    for e in raw:
        per_class[e["class"]] = per_class.get(e["class"], 0) + 1
        assert e["license"]
    assert max(per_class.values()) <= 3  # クラスあたり最大 3 件
    for t in targets:
        assert t.include and len(t.commit) == 40 and len(t.fix_commit) == 40
        assert t.commit != t.fix_commit
    data = json.loads(B.CVE2_TRUTH.read_text(encoding="utf-8"))
    for item in data["items"]:
        t = by_name[item["target"]]
        assert item["commit"] == t.commit
        assert advisories[item["advisory"]]["name"] == t.name
        assert advisories[item["advisory"]]["class"] == item["class"]
        assert isinstance(item["detectable"], bool) and item["line"] > 0 and item["note"]
        assert B.target_in_scope(t, item["path"])
    truths = B.load_truth(B.CVE2_TRUTH)
    assert {t.advisory for t in truths} == set(advisories)  # 全アドバイザリに正解がある


def test_realcode2_triage_file_is_well_formed() -> None:
    targets = B.load_targets(B.REALCODE2_TRIAGE)
    by_name = {t.name: t for t in targets}
    assert all(len(t.commit) == 40 and t.include for t in targets)
    items = B.load_triage(B.REALCODE2_TRIAGE)
    keys = [(i.target, i.path, i.line, i.rule_id) for i in items]
    assert items and len(keys) == len(set(keys))  # 1 指摘 1 判定
    for i in items:
        assert B.target_in_scope(by_name[i.target], i.path)
        assert i.reason


def _advisories(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = {e["advisory"] for e in data["targets"]}
    return out | {e["advisory"] for e in data.get("skipped_candidates", [])}


def _skipped_repos(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {f"https://github.com/{e['repo']}".lower() for e in data["skipped_candidates"]}


def test_third_set_is_disjoint_from_all_existing_sets() -> None:
    old = (
        {t.url.lower() for t in B.TARGETS}
        | _repos(B.HELDOUT_TARGETS)
        | _repos(B.CVE_TARGETS)
        | _repos(B.REALCODE_TRIAGE)
        | _repos(B.CVE2_TARGETS)
        | _repos(B.REALCODE2_TRIAGE)
        | _skipped_repos(B.CVE_TARGETS)
        | _skipped_repos(B.CVE2_TARGETS)
        | {"https://github.com/ybori/aegis_loop"}
    )
    assert not _repos(B.CVE3_TARGETS) & old
    assert not _advisories(B.CVE3_TARGETS) & (
        _advisories(B.CVE_TARGETS) | _advisories(B.CVE2_TARGETS)
    )
    # 選定窓: cve2 の窓（2018–2019・2026）と重ならない。cve と同じ 2020–2025 の残りから選ぶ
    raw = json.loads(B.CVE3_TARGETS.read_text(encoding="utf-8"))
    assert all("2020" <= e["published"][:4] <= "2025" for e in raw["targets"])


def test_cve3_files_are_well_formed() -> None:
    targets = B.load_targets(B.CVE3_TARGETS)
    by_name = {t.name: t for t in targets}
    assert len(by_name) == len(targets) and 30 <= len(targets) <= 48
    assert len({t.url.lower() for t in targets}) == len(targets)  # 1 リポジトリ 1 対象
    raw = json.loads(B.CVE3_TARGETS.read_text(encoding="utf-8"))["targets"]
    advisories = {e["advisory"]: e for e in raw}
    per_class: dict[str, int] = {}
    for e in raw:
        per_class[e["class"]] = per_class.get(e["class"], 0) + 1
        assert e["license"] and e["license"] != "TODO"
    assert max(per_class.values()) <= 3  # クラスあたり最大 3 件
    for t in targets:
        assert t.include and len(t.commit) == 40 and len(t.fix_commit) == 40
        assert t.commit != t.fix_commit
    data = json.loads(B.CVE3_TRUTH.read_text(encoding="utf-8"))
    for item in data["items"]:
        t = by_name[item["target"]]
        assert item["commit"] == t.commit
        assert advisories[item["advisory"]]["name"] == t.name
        assert advisories[item["advisory"]]["class"] == item["class"]
        assert isinstance(item["detectable"], bool) and item["line"] > 0 and item["note"]
        assert B.target_in_scope(t, item["path"])
    truths = B.load_truth(B.CVE3_TRUTH)
    assert {t.advisory for t in truths} == set(advisories)  # 全アドバイザリに正解がある


def test_fourth_set_is_disjoint_from_all_existing_sets() -> None:
    old = (
        {t.url.lower() for t in B.TARGETS}
        | _repos(B.HELDOUT_TARGETS)
        | _repos(B.CVE_TARGETS)
        | _repos(B.REALCODE_TRIAGE)
        | _repos(B.CVE2_TARGETS)
        | _repos(B.REALCODE2_TRIAGE)
        | _repos(B.CVE3_TARGETS)
        | _skipped_repos(B.CVE_TARGETS)
        | _skipped_repos(B.CVE2_TARGETS)
        | _skipped_repos(B.CVE3_TARGETS)
        | {"https://github.com/ybori/aegis_loop", "https://github.com/we45/vulnerable-flask-app"}
    )
    assert not _repos(B.CVE4_TARGETS) & old
    # cve4 の除外候補のリポジトリも既存セットと重ならない（候補の段階で除いたため）
    assert not _skipped_repos(B.CVE4_TARGETS) & old
    assert not _advisories(B.CVE4_TARGETS) & (
        _advisories(B.CVE_TARGETS) | _advisories(B.CVE2_TARGETS) | _advisories(B.CVE3_TARGETS)
    )
    raw = json.loads(B.CVE4_TARGETS.read_text(encoding="utf-8"))
    # 選定窓: 公開 2018-01-01〜2026-11-30
    assert all("2018-01-01" <= e["published"] <= "2026-11-30" for e in raw["targets"])


def test_cve4_files_are_well_formed() -> None:
    targets = B.load_targets(B.CVE4_TARGETS)
    by_name = {t.name: t for t in targets}
    assert len(by_name) == len(targets) and 10 <= len(targets) <= 15
    assert len({t.url.lower() for t in targets}) == len(targets)  # 1 リポジトリ 1 対象
    data = json.loads(B.CVE4_TARGETS.read_text(encoding="utf-8"))
    assert data["osv_dump"]["sha256"] == (
        "688ab5ad6f2237be993128d2fb984c692b45caf6b4edb1ba84323cb3d7638649"
    )
    raw = data["targets"]
    advisories = {e["advisory"]: e for e in raw}
    classes = [e["class"] for e in raw]
    assert len(set(classes)) == len(classes)  # 第 1 巡のみ: クラスあたり 1 件
    for e in raw:
        assert e["license"] and e["license"] != "TODO"
        assert 0 < e["py_lines_repo"] <= 20_000  # 規模の上限（選定の前に固定）
    for t in targets:
        assert t.include and len(t.commit) == 40 and len(t.fix_commit) == 40
        assert t.commit != t.fix_commit
    skipped = {e["advisory"] for e in data["skipped_candidates"]}
    assert not skipped & set(advisories)
    truth = json.loads(B.CVE4_TRUTH.read_text(encoding="utf-8"))
    for item in truth["items"]:
        t = by_name[item["target"]]
        assert item["commit"] == t.commit
        assert advisories[item["advisory"]]["name"] == t.name
        assert advisories[item["advisory"]]["class"] == item["class"]
        assert isinstance(item["detectable"], bool) and item["line"] > 0 and item["note"]
        assert B.target_in_scope(t, item["path"])
    truths = B.load_truth(B.CVE4_TRUTH)
    assert {t.advisory for t in truths} == set(advisories)  # 全アドバイザリに正解がある


# cve5（AL-096）は AL-097 で benchmark_oss.py に配線した（B.CVE5_TARGETS・B.CVE5_TRUTH と同じ）。
CVE5_TARGETS = B.ROOT / "config" / "benchmark" / "cve5-targets.json"
CVE5_TRUTH = B.ROOT / "config" / "benchmark" / "ground-truth-cve5.json"


def test_fifth_set_is_disjoint_from_all_existing_sets() -> None:
    old = (
        {t.url.lower() for t in B.TARGETS}
        | _repos(B.HELDOUT_TARGETS)
        | _repos(B.CVE_TARGETS)
        | _repos(B.REALCODE_TRIAGE)
        | _repos(B.CVE2_TARGETS)
        | _repos(B.REALCODE2_TRIAGE)
        | _repos(B.CVE3_TARGETS)
        | _repos(B.CVE4_TARGETS)
        | _skipped_repos(B.CVE_TARGETS)
        | _skipped_repos(B.CVE2_TARGETS)
        | _skipped_repos(B.CVE3_TARGETS)
        | _skipped_repos(B.CVE4_TARGETS)
        | {"https://github.com/ybori/aegis_loop", "https://github.com/we45/vulnerable-flask-app"}
    )
    assert not _repos(CVE5_TARGETS) & old
    assert not _skipped_repos(CVE5_TARGETS) & old  # 候補の段階で除いた
    previous = (
        _advisories(B.CVE_TARGETS)
        | _advisories(B.CVE2_TARGETS)
        | _advisories(B.CVE3_TARGETS)
        | _advisories(B.CVE4_TARGETS)
    )
    assert not _advisories(CVE5_TARGETS) & previous
    raw = json.loads(CVE5_TARGETS.read_text(encoding="utf-8"))
    assert all("2018-01-01" <= e["published"] <= "2026-11-30" for e in raw["targets"])


def test_cve5_files_are_well_formed() -> None:
    targets = B.load_targets(CVE5_TARGETS)
    by_name = {t.name: t for t in targets}
    assert len(by_name) == len(targets) and 15 <= len(targets) <= 20
    assert len({t.url.lower() for t in targets}) == len(targets)  # 1 リポジトリ 1 対象
    data = json.loads(CVE5_TARGETS.read_text(encoding="utf-8"))
    assert data["osv_dump"]["sha256"] == (
        "688ab5ad6f2237be993128d2fb984c692b45caf6b4edb1ba84323cb3d7638649"
    )
    raw = data["targets"]
    advisories = {e["advisory"]: e for e in raw}
    for e in raw:
        assert e["license"] and e["license"] != "TODO"
        assert 0 < e["py_lines_repo"] <= 20_000  # 規模の上限（選定の前に固定）
        assert 0 < e["py_lines_include"] <= e["py_lines_repo"]
        cf = e["cross_file"]
        assert cf["x1_diff"] == (len(cf["x1_counted_files"]) >= 2)
        assert cf["flag"] == (cf["x1_diff"] or cf["x2_flow"])
        assert cf["reason"]
        if cf["x2_flow"]:
            # 入口のファイルも採点範囲に入る
            entry = cf["entry"].split(":")[0]
            assert cf["chain"] and any(entry.startswith(i) for i in e["include"])
        if cf["x1_diff"]:
            assert all(any(f.startswith(i) for i in e["include"]) for f in cf["x1_counted_files"])
    flags = [e["cross_file"]["flag"] for e in raw]
    # 枠（選定の前に固定）: ファイルをまたぐ 12 ＋ またがない 6
    assert sum(flags) == 12 and len(flags) - sum(flags) == 6
    for t in targets:
        assert t.include and len(t.commit) == 40 and len(t.fix_commit) == 40
        assert t.commit != t.fix_commit
    skipped = {e["advisory"] for e in data["skipped_candidates"]}
    assert not skipped & set(advisories)
    truth = json.loads(CVE5_TRUTH.read_text(encoding="utf-8"))
    for item in truth["items"]:
        t = by_name[item["target"]]
        assert item["commit"] == t.commit
        assert advisories[item["advisory"]]["name"] == t.name
        assert advisories[item["advisory"]]["class"] == item["class"]
        assert isinstance(item["detectable"], bool) and item["line"] > 0 and item["note"]
        assert B.target_in_scope(t, item["path"])
    truths = B.load_truth(CVE5_TRUTH)
    assert {t.advisory for t in truths} == set(advisories)  # 全アドバイザリに正解がある
    for e in raw:
        if e["cross_file"]["x2_flow"]:
            # X2: 入口と別のファイルにある正解が少なくとも 1 つある
            entry = e["cross_file"]["entry"].split(":")[0]
            labelled = {t.path for t in truths if t.advisory == e["advisory"]}
            assert labelled - {entry}
