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
