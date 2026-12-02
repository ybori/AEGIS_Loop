"""AL-062: 読む量（行数の予算）の中での切り出しの選び方と、カタログ v2 の追加分。

固定の合成フィクスチャ（fixtures/codemap-cases、``# MARK:<name>`` が行の目印）を ``ast`` で構文解析
するだけ（import・実行しない）。正解データ・ベンチマークの対象は使わない。
"""

from __future__ import annotations

import importlib.util
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from aegis_adapters.audit_review import load_slices_json, slice_from_mapping
from aegis_adapters.codemap import analyzer as A
from aegis_adapters.codemap.budget import (
    KIND_RELEVANT,
    Reader,
    coverage_order,
    identifier_tokens,
    legacy_order,
    relevance_slices,
    security_score,
    security_terms,
    select_within_budget,
)
from aegis_adapters.codemap.model import CodeMap, parse_codemap
from aegis_adapters.codemap.slicer import Slice, SliceConfig, SliceSet, build_slices

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures" / "codemap-cases"


def mark(rel: str, name: str) -> int:
    lines = (FIXTURES / rel).read_text(encoding="utf-8").splitlines()
    hits = [i for i, ln in enumerate(lines, 1) if ln.rstrip().endswith(f"# MARK:{name}")]
    assert len(hits) == 1, (rel, name)
    return hits[0]


@pytest.fixture(scope="module")
def cm() -> CodeMap:
    return parse_codemap(json.dumps(A.analyze(FIXTURES)))


@pytest.fixture(scope="module")
def ss(cm: CodeMap) -> SliceSet:
    return build_slices(cm)


def _sinks(cm: CodeMap) -> set[tuple[str, int, str]]:
    return {(s.path, s.line, s.kind) for s in cm.sinks}


def _union(spans: Sequence[tuple[str, int, int]]) -> int:
    seen: dict[str, set[int]] = {}
    for p, a, b in spans:
        seen.setdefault(p, set()).update(range(a, b + 1))
    return sum(len(v) for v in seen.values())


# --- カタログ v2 -----------------------------------------------------------------------------


def test_catalog_version_bumped_for_new_rules() -> None:
    assert A.CATALOG_VERSION == "codemap-catalog-v2"


def test_fallback_import_alias_still_detects_xml_sink(cm: CodeMap) -> None:
    # 最後の代替 import（一覧に無い古いパッケージ）が束縛を上書きしても、先の別名で判定する
    sinks = _sinks(cm)
    assert ("secapp/xmlparse.py", mark("secapp/xmlparse.py", "xml-fallback"), "xml") in sinks
    # 構文解析でない呼び出し（tostring）は危険な呼び出しにしない
    line = mark("secapp/xmlparse.py", "xml-tostring")
    assert not any(p == "secapp/xmlparse.py" and ln == line for p, ln, _k in sinks)


@pytest.mark.parametrize("name", ["np-randomstate", "py-random-cls", "np-default-rng"])
def test_seeded_prng_constructors_are_insecure_random(cm: CodeMap, name: str) -> None:
    line = mark("secapp/shuffle.py", name)
    assert ("secapp/shuffle.py", line, "insecure-random") in _sinks(cm)


# --- セキュリティ語 ---------------------------------------------------------------------------


def test_identifier_tokens_split_snake_and_camel_case() -> None:
    assert identifier_tokens("check_authToken") == ["check", "auth", "token"]
    assert identifier_tokens("HTTPRedirectHandler.do_GET") == [
        "http",
        "redirect",
        "handler",
        "do",
        "get",
    ]
    assert identifier_tokens("pkg/jwt_utils.py") == ["pkg", "jwt", "utils", "py"]


def test_security_terms_match_token_prefixes_only() -> None:
    assert security_terms("SessionStore.check_auth_token") == {"session", "check", "auth", "token"}
    assert security_terms("is_safe_redirect_url") == {"safe", "redirect", "url"}
    assert security_terms("validateSignature") == {"valid", "sign"}
    assert security_terms("format_title") == frozenset()
    # 語はトークンの先頭にだけ当てる（"monkey" は key に当たらない）
    assert security_terms("monkey_patch") == frozenset()


def test_security_score_weights_name_over_path(cm: CodeMap) -> None:
    fn = next(f for f in cm.functions if f.qual == "verify_signature")
    assert security_score(fn) == 2 * 2  # 名前: verify, sign（各 2 点）。パスに語なし
    # パスの語（secapp/xmlparse.py の xml）は 1 点。名前 tag_of には語なし
    fn2 = next(f for f in cm.functions if f.path == "secapp/xmlparse.py" and f.qual == "tag_of")
    assert security_score(fn2) == 1


# --- セキュリティ語の関数の切り出し -------------------------------------------------------------


def test_relevance_slices_pick_security_named_functions(cm: CodeMap, ss: SliceSet) -> None:
    rel = relevance_slices(cm)
    by_qual = {s.spans[0].qual: s for s in rel if s.spans[0].path == "secapp/logic.py"}
    for qual, name in (
        ("verify_signature", "rel-verify"),
        ("is_safe_redirect_url", "rel-redirect"),
        ("SessionStore.check_auth_token", "rel-token"),
    ):
        s = by_qual[qual]
        assert s.kind == KIND_RELEVANT and s.sink is None and s.entry is None
        assert s.spans[0].start == mark("secapp/logic.py", name)
        assert len(s.spans) == 1 and s.lines == s.spans[0].end - s.spans[0].start + 1
        assert 1 <= s.priority < 10  # 入口だけ（10）より低い
    assert "format_title" not in by_qual
    # 語の多い順（同点は小さい順）
    scores = [s.priority for s in rel]
    assert scores == sorted(scores, reverse=True) or len(set(scores)) == 1
    # id は他のスライス（入口だけを含む）と衝突しない
    assert {s.id for s in rel}.isdisjoint({s.id for s in ss.slices})
    assert len({s.id for s in rel}) == len(rel)


def test_relevance_slices_respect_per_slice_limits(cm: CodeMap) -> None:
    small = relevance_slices(cm, SliceConfig(max_lines=2))
    assert small and all(s.lines <= 2 for s in small)
    assert len(small) < len(relevance_slices(cm))


def test_relevance_slices_are_deterministic(cm: CodeMap) -> None:
    assert [s.id for s in relevance_slices(cm)] == [s.id for s in relevance_slices(cm)]


# --- 並べ方 -------------------------------------------------------------------------------------


def test_legacy_order_is_sink_slices_in_priority_order(ss: SliceSet) -> None:
    from aegis_adapters.codemap.slicer import slice_sort_key

    want = [s for s in sorted(ss.slices, key=slice_sort_key) if s.sink is not None]
    assert legacy_order(ss) == want


def _groups(order: Sequence[Slice]) -> list[str]:
    seen: set[tuple[str, int, str, str]] = set()
    out = []
    for s in order:
        if s.kind == KIND_RELEVANT:
            out.append("relevant")
        elif s.sink is None:
            out.append("entry-only")
        elif s.sink.key in seen:
            out.append("later")
        else:
            seen.add(s.sink.key)
            out.append("first")
    return out


def test_coverage_order_groups(cm: CodeMap, ss: SliceSet) -> None:
    rel = relevance_slices(cm)
    order = coverage_order(ss, rel)
    # 全部をちょうど 1 回ずつ含む
    assert sorted(s.id for s in order) == sorted([*(s.id for s in ss.slices), *(s.id for s in rel)])
    groups = _groups(order)
    rank = {"first": 0, "entry-only": 1, "relevant": 2, "later": 3}
    assert [rank[g] for g in groups] == sorted(rank[g] for g in groups)
    assert {"first", "entry-only", "relevant"} <= set(groups)
    # 危険な呼び出しごとに 1 つ目は、その危険な呼び出しへの最も優先度の高いスライス
    first = [s for s, g in zip(order, groups, strict=True) if g == "first"]
    for s in first:
        assert s.sink is not None
        best = max(x.priority for x in ss.slices if x.sink is not None and x.sink.key == s.sink.key)
        assert s.priority == best


def test_coverage_order_round_robins_sink_kinds(ss: SliceSet) -> None:
    order = coverage_order(ss)
    first = [s for s, g in zip(order, _groups(order), strict=True) if g == "first"]
    seen: dict[str, int] = {}
    nth = []
    for s in first:
        assert s.sink is not None
        nth.append(seen.get(s.sink.kind, 0))
        seen[s.sink.kind] = nth[-1] + 1
    # 各種類の n 番目は、どの種類の n+1 番目よりも前
    assert nth == sorted(nth)
    assert len(seen) > 1 and max(seen.values()) > 1


def test_coverage_order_is_deterministic(cm: CodeMap) -> None:
    a = [s.id for s in coverage_order(build_slices(cm), relevance_slices(cm))]
    b = [s.id for s in coverage_order(build_slices(cm), relevance_slices(cm))]
    assert a == b


# --- 予算 ---------------------------------------------------------------------------------------


def test_reader_counts_union_lines_once() -> None:
    r = Reader(100)
    assert r.take([("a.py", 1, 10), ("a.py", 5, 15)])  # 重なりは 1 回
    assert r.used == 15
    assert r.cost([("a.py", 10, 20), ("b.py", 1, 1)]) == 5 + 1
    assert r.take([("a.py", 1, 15)]) and r.used == 15  # 既に読んだ行は数えない


def test_reader_skips_what_does_not_fit_and_honours_cap() -> None:
    r = Reader(20)
    assert r.take([("a.py", 1, 15)])
    assert not r.take([("b.py", 1, 10)])  # 15 + 10 > 20
    assert r.take([("c.py", 1, 5)])  # 飛ばした後でも収まるものは採る
    assert r.used == 20
    r2 = Reader(100)
    assert not r2.take([("a.py", 1, 30)], cap=20)
    assert r2.take([("a.py", 1, 20)], cap=20) and r2.used == 20


@pytest.mark.parametrize("budget", [0, 30, 120, 400, 2000])
def test_select_within_budget_never_exceeds_budget(cm: CodeMap, ss: SliceSet, budget: int) -> None:
    for order in (coverage_order(ss, relevance_slices(cm)), legacy_order(ss)):
        chosen = select_within_budget(order, Reader(budget))
        spans = [(sp.path, sp.start, sp.end) for s in chosen for sp in s.spans]
        assert _union(spans) <= budget
        assert [s.id for s in chosen] == [s.id for s in order if s in chosen]  # 順を保つ


def test_coverage_reaches_more_distinct_places_than_legacy_at_same_budget(
    cm: CodeMap, ss: SliceSet
) -> None:
    budget = 150
    new = select_within_budget(coverage_order(ss, relevance_slices(cm)), Reader(budget))
    old = select_within_budget(legacy_order(ss), Reader(budget))

    def fids(chosen: list[Slice]) -> set[int]:
        return {sp.fid for s in chosen for sp in s.spans if sp.fid is not None}

    assert len(fids(new)) >= len(fids(old))
    # 危険な呼び出しを持たない論理の確認用の関数も予算の中で読む
    assert any(s.kind == KIND_RELEVANT for s in new)


# --- 書き出し（scripts/codemap_export_slices.py の coverage） -------------------------------------


def _load_export() -> ModuleType:
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location(
        "codemap_export_slices", ROOT / "scripts" / "codemap_export_slices.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _records_union(records: list[dict[str, Any]]) -> int:
    return _union([(p, a, b) for r in records for p, a, b in r["spans"]])


@pytest.mark.parametrize(("budget", "file_budget"), [(80, 0), (300, 0), (300, 400), (2000, 0)])
def test_export_coverage_records_are_valid_review_input(
    cm: CodeMap, budget: int, file_budget: int
) -> None:
    mod = _load_export()
    recs = mod.select_coverage("t", FIXTURES, cm, budget, file_budget)
    assert recs
    slices = load_slices_json({"slices": recs})  # AI レビューの入力として検証を通る
    assert len({s.id for s in slices}) == len(slices)
    assert all(r["id"].startswith("t/") for r in recs)
    first_pass = [r for r in recs if "/file-" not in r["id"]]
    assert _records_union(recs) <= budget + file_budget
    if file_budget == 0:
        assert _records_union(first_pass) <= budget
    labels = {r["sink"]["label"] for r in recs}
    if budget >= 2000:  # 予算が足りれば入口だけ・セキュリティ語の関数も入る
        assert {"entry-only", "security-relevant"} <= labels
    for r in recs:
        if r["sink"]["label"] in ("entry-only", "security-relevant", "file-window"):
            assert r["class_hint"] is None


def test_export_slice_record_for_sinkless_slices(cm: CodeMap, ss: SliceSet) -> None:
    mod = _load_export()
    fstart = {f.fid: f.start for f in cm.functions}
    eo = next(s for s in ss.slices if s.kind == "entry-only")
    rel = relevance_slices(cm)[0]
    for s, label in ((eo, "entry-only"), (rel, "security-relevant")):
        rec = mod.slice_record("t", s, fstart)
        assert rec["sink"] == {"path": s.spans[0].path, "line": s.spans[0].start, "label": label}
        assert rec["class_hint"] is None
        slice_from_mapping(rec)  # 危険な呼び出しの位置がスパンの中（検証を通る）


def test_export_legacy_strategy_is_unchanged(cm: CodeMap) -> None:
    mod = _load_export()
    assert mod.STRATEGIES == ("coverage", "legacy")
    with pytest.raises(ValueError, match="unknown strategy"):
        mod.export_target(None, Path("."), Path("."), 10, 0, "other")


# --- 採点（scripts/codemap_slice_coverage.py） ---------------------------------------------------


def _load_cov() -> ModuleType:
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location(
        "codemap_slice_coverage", ROOT / "scripts" / "codemap_slice_coverage.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_slice_coverage_scorer(tmp_path: Path) -> None:
    cov = _load_cov()
    from benchmark_oss import Truth

    data = {
        "slices": [
            {"id": "a/1", "spans": [["x.py", 10, 20], ["y.py", 1, 5]]},
            {"id": "a/2", "spans": [["x.py", 15, 30]]},
            {"id": "b/1", "spans": [["x.py", 1, 3]]},
        ]
    }
    f = tmp_path / "s.json"
    f.write_text(json.dumps(data), encoding="utf-8")
    truths = [
        Truth("a", "x.py", 25, "xss", True, "", "ADV-1"),
        Truth("a", "x.py", 33, "xss", True, "", "ADV-1"),  # スパンの外（±3 行なら内）
        Truth("a", "z.py", 1, "sqli", False, "", "ADV-2"),
        Truth("b", "x.py", 25, "xss", True, "", "ADV-3"),  # 別の対象の切り出しでは数えない
    ]
    res = cov.score(truths, cov.load_spans(f), ["a", "b"], None, cov.count_slices(f))
    assert res["loci"] == {"n": 4, "in": 1, "in_tol3": 2}
    assert res["advisories"] == {"n": 3, "in": 1, "in_tol3": 1}
    rows = {r["target"]: r for r in res["per_target"]}
    assert rows["a"]["lines_union"] == 21 + 5 and rows["a"]["lines_sum"] == 11 + 5 + 16
    assert rows["a"]["slices"] == 2 and rows["b"]["lines_union"] == 3
    assert res["read"]["lines_union_total"] == 29
