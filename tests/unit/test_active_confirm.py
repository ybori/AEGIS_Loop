"""AI の指摘の能動検査による裏付け（AL-091 / ADR-032）の単体試験。

固定の合成フィクスチャ（tests/fixtures/vulnlab・tests/fixtures/al091）と、試験の中で組み立てる
代役のラボだけを使う。Docker・ネットワーク・AI は使わない。

AL-095: 結び付けと分類は規則 v2（``link_hypotheses_by_branch``・``classify_by_branch``）だけを
試験する。v1（関数の単位の結び付け）を前提にしていた試験は、同じ場面での v2 の挙動の試験に
置き換えた（置き換えの前後の主張は docs/evidence/AL-095-retire-v1.md）。
"""

from __future__ import annotations

import itertools
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from aegis_adapters import active_confirm as AC
from aegis_adapters import active_ranges as AR
from aegis_adapters.active_tester import (
    ACTIVE_CLASSES,
    ActiveFinding,
    ActiveRunResult,
    ProbeSend,
    ProbeSpec,
)
from aegis_adapters.audit_review import HYPOTHESIS_CLASSES
from aegis_adapters.codemap import analyzer as A
from aegis_adapters.codemap.graph import CodeGraph
from aegis_adapters.codemap.model import parse_codemap
from aegis_core.safety import (
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    Reason,
    SafetyContext,
)

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "tests" / "fixtures" / "al091"
VULNLAB = ROOT / "tests" / "fixtures" / "vulnlab"
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


def _load(name: str) -> Any:
    return json.loads((FIX / name).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def graph() -> CodeGraph:
    return CodeGraph(parse_codemap(json.dumps(A.analyze(VULNLAB))))


@pytest.fixture(scope="module")
def sources() -> dict[str, str]:
    """地図を作ったのと同じ合成アプリのソース（入口の範囲を構文木から決めるため）。"""

    return {
        p.name: p.read_text(encoding="utf-8")
        for p in sorted(VULNLAB.iterdir())
        if p.is_file() and p.suffix == ".py"
    }


@pytest.fixture(scope="module")
def t1() -> tuple[tuple[AC.Hypothesis, ...], tuple[AC.RegisteredEntry, ...]]:
    return (
        AC.load_hypotheses(_load("T01-hypotheses.json")),
        AC.load_entries(_load("T01-entries.json")),
    )


@pytest.fixture(scope="module")
def t2() -> tuple[tuple[AC.Hypothesis, ...], tuple[AC.RegisteredEntry, ...]]:
    return (
        AC.load_hypotheses(_load("T02-hypotheses.json")),
        AC.load_entries(_load("T02-entries.json")),
    )


def _make_ctx(boundary: BoundaryStatus, at: datetime) -> SafetyContext:
    return SafetyContext(
        target_registered=True,
        owner_attested=True,
        policy=PolicySnapshot(
            state=PolicyState.VALID,
            allowed_profile="dyn",
            allowed_operations=frozenset(Operation),
            expires_at=NOW + timedelta(days=1),
        ),
        requested_profile="dyn",
        boundaries={BoundaryKind.DYNAMIC_CONTAINER: boundary},
        human_approved=False,
        now=at,
    )


def _clock() -> Callable[[], datetime]:
    return (NOW + timedelta(seconds=i) for i in itertools.count()).__next__


def _sel(items: object) -> bytes:
    return json.dumps({"selections": items}).encode("utf-8")


# --- カタログと対応表（ADR-032 §1） -----------------------------------------------------


def test_catalog_is_the_fixed_tester_catalog() -> None:
    assert AC.CATALOG_VERSION == "active-catalog-v1"
    assert tuple(AC.CATALOG) == ACTIVE_CLASSES
    assert len(AC.catalog_sha256()) == 64
    # 21 クラスは AI レビューのクラスと同じ。対応する項目は 8 クラスだけ
    assert tuple(AC.HYPOTHESIS_CLASSES) == tuple(HYPOTHESIS_CLASSES)
    assert AC.CLASS_TO_PROBE == {
        "xss": "reflected-xss",
        "sql-injection": "sql-injection",
        "open-redirect": "open-redirect",
        "path-traversal": "path-traversal",
        "command-injection": "command-injection",
        "ssti": "ssti",
        "xxe": "xxe",
        "ssrf": "ssrf",
    }
    assert set(AC.CLASS_TO_PROBE.values()) == set(ACTIVE_CLASSES)


def test_limits_are_the_v6_defaults() -> None:
    assert AC.MAX_PAIRS_PER_HYPOTHESIS == 3
    assert AC.MAX_SELECTIONS == 50
    assert AC.MAX_ENTRIES_PER_HYPOTHESIS == 10
    assert AC.MAX_TOTAL_SENDS == 200
    assert AC.SENDS_PER_CHECK == 10


# --- 登録（人が事前に書く。不正なら止める） -------------------------------------------------


def test_fixed_registrations_load(t1: Any, t2: Any) -> None:
    hyps, entries = t1
    assert [h.id for h in hyps] == [f"H{i:03d}" for i in range(1, 25)]
    assert [e.id for e in entries] == [f"E{i:03d}" for i in range(1, 17)]
    assert entries[0].spec("reflected-xss") == ProbeSpec("/xss_vuln", "q", "reflected-xss")
    hyps2, entries2 = t2
    assert len(hyps2) == 13 and len(entries2) == 17


@pytest.mark.parametrize(
    "entry",
    [
        {"id": "E001", "method": "POST", "path": "/x", "param": "q", "function": None},
        {"id": "E001", "method": "GET", "path": "http://evil/x", "param": "q", "function": None},
        {"id": "E001", "method": "GET", "path": "//evil/x", "param": "q", "function": None},
        {"id": "E001", "method": "GET", "path": "/x?y=1", "param": "q", "function": None},
        {"id": "E001", "method": "GET", "path": "/x", "param": "a-b", "function": None},
        {"id": "X1", "method": "GET", "path": "/x", "param": "q", "function": None},
        {"id": "E001", "method": "GET", "path": "/x", "param": "q", "host": "evil"},
        {"id": "E001", "method": "GET", "path": "/x", "param": "q", "function": {"file": 1}},
    ],
)
def test_bad_entry_registration_is_refused(entry: dict[str, Any]) -> None:
    with pytest.raises(AC.RegistrationError):
        AC.load_entries({"format": "aegis-active-entries-v1", "target": "T", "entries": [entry]})


def test_duplicate_entries_are_refused() -> None:
    e = {"id": "E001", "method": "GET", "path": "/x", "param": "q", "function": None}
    e2 = {**e, "id": "E002"}
    with pytest.raises(AC.RegistrationError):
        AC.load_entries({"format": "aegis-active-entries-v1", "target": "T", "entries": [e, e]})
    with pytest.raises(AC.RegistrationError):  # 同じ (path, param) は 1 つだけ
        AC.load_entries({"format": "aegis-active-entries-v1", "target": "T", "entries": [e, e2]})


def test_bad_hypotheses_are_refused() -> None:
    base = {"format": "aegis-al091-hypotheses-v1", "target": "T"}
    for h in (
        {"id": "H001", "class": "rce-magic", "file": "app.py", "line": 1},
        {"id": "H001", "class": "xss", "file": "app.py", "line": 0},
        {"id": "H001", "class": "xss", "file": "app.py", "line": True},
        {"id": "H1", "class": "xss", "file": "app.py", "line": 1},
        {"id": "H001", "class": "xss", "file": "../app.py", "line": 1},
        {"id": "H001", "class": "xss", "file": "app.py", "line": 1, "repro_test": "x"},
    ):
        with pytest.raises(AC.RegistrationError):
            AC.load_hypotheses({**base, "hypotheses": [h]})


# --- 選択の形の検証（ADR-032 §3） -----------------------------------------------------------


def test_valid_selection_is_accepted(t1: Any) -> None:
    hyps, entries = t1
    res = AC.validate_selection(
        _sel([{"hypothesis": "H003", "probe": "reflected-xss", "entry": "E001"}]), hyps, entries
    )
    assert res.rejected is None
    assert res.selections == (AC.Selection("H003", "reflected-xss", "E001"),)
    assert dict(res.dropped) == {}
    assert len(res.input_sha256) == 64


@pytest.mark.parametrize(
    ("item", "reason"),
    [
        ("H003 reflected-xss E001", "not_object"),
        ({"hypothesis": "H003", "probe": "reflected-xss"}, "bad_keys"),
        (
            {"hypothesis": "H003", "probe": "reflected-xss", "entry": "E001", "why": "it is"},
            "bad_keys",
        ),
        (
            {"hypothesis": "H003", "probe": "reflected-xss", "entry": "E001", "url": "http://x"},
            "bad_keys",
        ),
        ({"hypothesis": "H003", "probe": "reflected-xss", "entry": 1}, "bad_type"),
        ({"hypothesis": "H003", "probe": "reflected-xss", "entry": ["E001"]}, "bad_type"),
        ({"hypothesis": "H999", "probe": "reflected-xss", "entry": "E001"}, "unknown_hypothesis"),
        ({"hypothesis": "H003", "probe": "rce", "entry": "E001"}, "unknown_probe"),
        (
            {"hypothesis": "H003", "probe": '"><svg/onload=alert(1)>', "entry": "E001"},
            "unknown_probe",
        ),
        ({"hypothesis": "H003", "probe": "reflected-xss", "entry": "/xss_vuln"}, "unknown_entry"),
        (
            {"hypothesis": "H003", "probe": "reflected-xss", "entry": "http://evil/x"},
            "unknown_entry",
        ),
        ({"hypothesis": "H003", "probe": "reflected-xss", "entry": "E001 "}, "unknown_entry"),
        ({"hypothesis": "H003", "probe": "sql-injection", "entry": "E003"}, "class_mismatch"),
        # カタログに対応する項目の無いクラス（code-eval）は、どの項目とも組めない
        ({"hypothesis": "H016", "probe": "ssti", "entry": "E011"}, "class_mismatch"),
    ],
)
def test_invalid_items_are_dropped_by_reason(t1: Any, item: object, reason: str) -> None:
    hyps, entries = t1
    res = AC.validate_selection(_sel([item]), hyps, entries)
    assert res.rejected is None
    assert res.selections == ()
    assert dict(res.dropped) == {reason: 1}


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"", "not_json"),
        (b"not json", "not_json"),
        (b'{"selections": [], "selections": []}', "not_json"),  # 重複キー
        (b'{"selections": [NaN]}', "not_json"),
        (b"\xff\xfe", "not_utf8"),
        (b"[]", "not_object"),
        (b'{"selections": [], "note": "x"}', "bad_top_keys"),
        (b'{"choices": []}', "bad_top_keys"),
        (b'{"selections": {}}', "selections_not_list"),
        (b'{"selections": []} {"selections": []}', "not_json"),
    ],
)
def test_whole_file_rejections_mean_zero_selections(t1: Any, raw: bytes, reason: str) -> None:
    hyps, entries = t1
    res = AC.validate_selection(raw, hyps, entries)
    assert res.rejected == reason
    assert res.selections == ()


def test_oversized_selection_is_rejected(t1: Any) -> None:
    hyps, entries = t1
    raw = b'{"selections": ["' + b"x" * AC.MAX_SELECTION_BYTES + b'"]}'
    res = AC.validate_selection(raw, hyps, entries)
    assert res.rejected == "too_large" and res.selections == ()


def test_duplicates_and_limits(t1: Any) -> None:
    hyps, entries = t1
    xss = [{"hypothesis": "H003", "probe": "reflected-xss", "entry": f"E{i:03d}"} for i in (1, 2)]
    items: list[object] = [*xss, xss[0]]  # 重複
    # 1 仮説あたり 3 組まで
    items += [
        {"hypothesis": "H006", "probe": "sql-injection", "entry": f"E{i:03d}"} for i in range(1, 6)
    ]
    res = AC.validate_selection(_sel(items), hyps, entries)
    assert dict(res.dropped) == {"duplicate": 1, "per_hypothesis_limit": 2}
    assert len(res.selections) == 5
    # 全体 50 組まで（仮説ごとの上限に触れないよう、項目のある 21 仮説 × 3 組 = 63 を作る）
    many: list[object] = []
    for h in hyps:
        probe = AC.CLASS_TO_PROBE.get(h.cls)
        if probe is None:
            continue
        many += [{"hypothesis": h.id, "probe": probe, "entry": f"E{i:03d}"} for i in (1, 2, 3)]
    res = AC.validate_selection(_sel(many), hyps, entries)
    assert len(res.selections) == AC.MAX_SELECTIONS
    assert dict(res.dropped) == {"total_limit": len(many) - AC.MAX_SELECTIONS}


# --- 入口と仮説の結び付け（規則 v2: 入口の分岐の単位。ADR-032 の追記 AL-093） --------------
#
# AL-095: 製品のパッケージには v2 の結び付け（link_hypotheses_by_branch）だけがある。
# v1（関数の単位）を前提にした試験は、同じ場面での v2 の正しい挙動の試験に置き換えた
# （docs/evidence/AL-095-retire-v1.md）。


def _links(
    hyps: Sequence[AC.Hypothesis],
    entries: Sequence[AC.RegisteredEntry],
    graph: CodeGraph,
    sources: dict[str, str],
) -> dict[str, AC.HypothesisLink]:
    ranges = AR.derive_entry_ranges(entries, graph, sources)
    return AC.link_hypotheses_by_branch(hyps, entries, graph, ranges)


def test_links_follow_the_entry_branch(
    graph: CodeGraph, sources: dict[str, str], t1: Any, t2: Any
) -> None:
    """置き換え（AL-095）: 旧 ``test_links_follow_the_code_graph``（v1 の関数の単位）。"""

    hyps, entries = t1
    ranges = AR.derive_entry_ranges(entries, graph, sources)
    # T01 の振り分け関数は経路の変数を書き換える（修正後の双子の付け替え）: どの入口の範囲も
    # 決められない。関数の単位へ戻さず、どの仮説も結び付けない（v1 は全 16 入口に結び付け、
    # 上限 10 件で切っていた）
    assert {r.reason for r in ranges.values()} == {"dispatch_rebound"}
    links = AC.link_hypotheses_by_branch(hyps, entries, graph, ranges)
    for hid in ("H003", "H005", "H008", "H015"):
        link = links[hid]
        assert link.status == AC.LINK_INCOMPLETE, hid
        assert link.linked == () and link.planned == () and link.truncated is False
    # 呼び出し先（_expand_entities）の中の仮説も結び付けない（v1 は LINKED だった）
    assert links["H002"].status == AC.LINK_INCOMPLETE and links["H002"].linked == ()
    # カタログに対応する項目の無いクラス
    assert links["H001"].status == AC.NOT_IN_CATALOG and links["H001"].planned == ()
    assert links["H016"].status == AC.NOT_IN_CATALOG
    # 入口から呼ばれない関数（free_port）: 地図に解決できない呼び出しがあるため「不明」
    assert links["H024"].status == AC.LINK_INCOMPLETE and links["H024"].planned == ()
    assert not [h for h, link in links.items() if link.status == AC.LINKED]

    hyps2, entries2 = t2
    links2 = _links(hyps2, entries2, graph, sources)
    # _H._route の /search の分岐の仮説は /search の入口だけ（v1 は _H._route の 5 入口すべて）
    assert links2["H001"].linked == ("E001",) and links2["H001"].truncated is False
    # _route_benign の /profile の分岐の仮説は /profile の入口だけ（v1 は 17 入口・上限で切った）
    assert links2["H007"].linked == ("E006",) and links2["H007"].truncated is False
    # 2 つの経路が共有する分岐（/order・/invoice）
    assert links2["H008"].linked == ("E010", "E011")
    # どの結び付きも入口自身の分岐だけ: 上限で切った仮説・範囲の決まらない兄弟は無い
    for link in links2.values():
        assert link.truncated is False and link.partial is False
        assert len(link.linked) <= 2
    assert links2["H002"].status == AC.NOT_IN_CATALOG
    assert links2["H013"].status == AC.LINK_INCOMPLETE  # truth() は入口から呼ばれない


def test_link_none_when_graph_is_complete(tmp_path: Path) -> None:
    """置き換え（AL-095）: 同じ名前の旧試験は v1 で「呼び出し先の仮説が結び付く」と主張していた。"""

    src = (
        'def handler(path, q):\n    if path == "/h":\n        return helper(q)\n    return ""\n'
        "\n\ndef helper(q):\n    return q\n\n\ndef unrelated(q):\n    return q\n"
    )
    app = tmp_path / "svc.py"
    app.write_text(src, encoding="utf-8")
    g = CodeGraph(parse_codemap(json.dumps(A.analyze(tmp_path))))
    entries = AC.load_entries(
        {
            "format": "aegis-active-entries-v1",
            "target": "T",
            "entries": [
                {
                    "id": "E001",
                    "method": "GET",
                    "path": "/h",
                    "param": "q",
                    "function": {"file": "svc.py", "qual": "handler"},
                },
                {"id": "E002", "method": "GET", "path": "/u", "param": "q", "function": None},
            ],
        }
    )
    hyps = AC.load_hypotheses(
        {
            "format": "aegis-al091-hypotheses-v1",
            "target": "T",
            "hypotheses": [
                {"id": "H001", "class": "xss", "file": "svc.py", "line": 3},  # /h の分岐
                {"id": "H002", "class": "xss", "file": "svc.py", "line": 12},  # unrelated
                {"id": "H003", "class": "xss", "file": "svc.py", "line": 9},  # 関数の外
                {"id": "H004", "class": "xss", "file": "svc.py", "line": 8},  # 呼び出し先
            ],
        }
    )
    links = _links(hyps, entries, g, {"svc.py": src})
    assert links["H001"].status == AC.LINKED and links["H001"].linked == ("E001",)
    assert links["H002"].status == AC.NO_LINKED_ENTRY
    assert links["H003"].status == AC.NO_LINKED_ENTRY
    # 呼び出し先の中の仮説は、どの入口の範囲にも入らない（届き得るので「不明」。v1 は LINKED）
    assert links["H004"].status == AC.LINK_INCOMPLETE and links["H004"].linked == ()


def test_unknown_registered_function_is_refused(graph: CodeGraph, sources: dict[str, str]) -> None:
    entries = AC.load_entries(
        {
            "format": "aegis-active-entries-v1",
            "target": "T",
            "entries": [
                {
                    "id": "E001",
                    "method": "GET",
                    "path": "/x",
                    "param": "q",
                    "function": {"file": "app.py", "qual": "nope"},
                }
            ],
        }
    )
    hyps = AC.load_hypotheses(
        {
            "format": "aegis-al091-hypotheses-v1",
            "target": "T",
            "hypotheses": [{"id": "H001", "class": "xss", "file": "app.py", "line": 83}],
        }
    )
    ranges = AR.derive_entry_ranges(entries, graph, sources)
    assert not ranges["E001"].determined
    with pytest.raises(AC.RegistrationError):
        AC.link_hypotheses_by_branch(hyps, entries, graph, ranges)
    bad_line = AC.load_hypotheses(
        {
            "format": "aegis-al091-hypotheses-v1",
            "target": "T",
            "hypotheses": [{"id": "H001", "class": "xss", "file": "app.py", "line": 99999}],
        }
    )
    with pytest.raises(AC.RegistrationError):
        AC.link_hypotheses_by_branch(bad_line, entries[:0], graph, {})


# --- 決定的な展開と順序（案 D / 案 C） -------------------------------------------------------


def test_deterministic_plan(graph: CodeGraph, sources: dict[str, str], t1: Any, t2: Any) -> None:
    """置き換え（AL-095）: 旧試験は v1 の T01 の 80 組（8 項目 × 先頭 10 入口）を主張していた。"""

    hyps, entries = t2
    links = _links(hyps, entries, graph, sources)
    plan = AC.build_plan(links, entries)
    assert plan.config == "D" and plan.ai_pairs == 0
    keys = [(p.entry, p.probe) for p in plan.pairs]
    assert len(keys) == len(set(keys))  # 各組は 1 回だけ
    # 入口の id の順、同じ入口の中はカタログの順
    order = {p: i for i, p in enumerate(ACTIVE_CLASSES)}
    assert keys == sorted(keys, key=lambda k: (k[0], order[k[1]]))
    # 仮説ごとに、自分の分岐の入口 × クラスに対応する項目だけ（12 組）
    assert keys == [
        ("E001", "reflected-xss"),
        ("E002", "sql-injection"),
        ("E003", "open-redirect"),
        ("E004", "path-traversal"),
        ("E005", "command-injection"),
        ("E006", "reflected-xss"),
        ("E010", "sql-injection"),
        ("E011", "sql-injection"),
        ("E012", "open-redirect"),
        ("E013", "path-traversal"),
        ("E014", "ssrf"),
        ("E017", "reflected-xss"),
    ]
    # 送る要求は登録済みの入口 × カタログだけ。組の持ち主は、その入口に結び付いた仮説だけ
    by_id = {e.id: e for e in entries}
    for p in plan.pairs:
        assert p.spec == by_id[p.entry].spec(p.probe)
        assert p.source == "deterministic"
        for hid in p.hypotheses:
            assert p.entry in links[hid].planned and links[hid].probe == p.probe
    # 脆弱な /search の組は H001 だけのもの（v1 では T01 の同じ組を安全な双子 H005 も共有した）
    xss = next(p for p in plan.pairs if p.entry == "E001" and p.probe == "reflected-xss")
    assert xss.hypotheses == ("H001",)
    # 決定的: 同じ入力から同じ計画
    again = AC.build_plan(_links(hyps, entries, graph, sources), entries)
    assert again == plan
    # T01 は範囲が決まらないので、送る組は 0（v1 は 80 組送っていた）
    hyps1, entries1 = t1
    assert AC.build_plan(_links(hyps1, entries1, graph, sources), entries1).pairs == ()


def test_ai_order_only_reorders_the_deterministic_set(
    graph: CodeGraph, sources: dict[str, str], t2: Any
) -> None:
    """置き換え（AL-095）: 旧試験は v1 の T01 で「E011 が先頭 10 件の外」を集合の外の例に
    していた。
    """

    hyps, entries = t2
    links = _links(hyps, entries, graph, sources)
    d = AC.build_plan(links, entries)
    sel = AC.validate_selection(
        _sel(
            [
                # 形は正しいが、H007（/profile の分岐）の集合の外（v1 なら集合の中だった）
                {"hypothesis": "H007", "probe": "reflected-xss", "entry": "E001"},
                {"hypothesis": "H008", "probe": "sql-injection", "entry": "E011"},
                {"hypothesis": "H001", "probe": "reflected-xss", "entry": "E001"},
            ]
        ),
        hyps,
        entries,
    )
    assert len(sel.selections) == 3  # 形の検証はすべて通る
    c = AC.build_plan(links, entries, sel)
    assert c.config == "C"
    assert [(p.entry, p.probe) for p in c.pairs[:2]] == [
        ("E011", "sql-injection"),
        ("E001", "reflected-xss"),
    ]
    assert c.ai_pairs == 2 and c.ignored_outside_set == 1
    assert [p.source for p in c.pairs[:2]] == ["ai", "ai"]
    # 集合は D と同じ（AI が選ばなかった組も送る。集合の外は送らない）
    assert {(p.entry, p.probe) for p in c.pairs} == {(p.entry, p.probe) for p in d.pairs}
    assert len(c.pairs) == len(d.pairs)
    # 形の正しいどの選択でも、集合は D と同じ（AI は順序だけを変える）
    d_keys = [(p.entry, p.probe) for p in d.pairs]
    for h in hyps:
        probe = AC.CLASS_TO_PROBE.get(h.cls)
        if probe is None:
            continue
        for i in range(0, len(entries), AC.MAX_PAIRS_PER_HYPOTHESIS):
            chunk = entries[i : i + AC.MAX_PAIRS_PER_HYPOTHESIS]
            items = [{"hypothesis": h.id, "probe": probe, "entry": e.id} for e in chunk]
            s = AC.validate_selection(_sel(items), hyps, entries)
            assert len(s.selections) == len(chunk)
            plan = AC.build_plan(links, entries, s)
            ai_keys = [(p.entry, p.probe) for p in plan.pairs if p.source == "ai"]
            rest = [(p.entry, p.probe) for p in plan.pairs if p.source == "deterministic"]
            assert sorted(ai_keys + rest) == sorted(d_keys)  # 足さない・減らさない・重ねない
            assert rest == [k for k in d_keys if k not in ai_keys]  # 残りは D の順のまま
            assert plan.ai_pairs + plan.ignored_outside_set == len(chunk)


def test_ai_selection_of_a_shared_pair_is_placed_once(tmp_path: Path) -> None:
    """2 つの仮説が同じ分岐（同じ組）に結び付くとき、AI が両方を選んでも組は 1 回だけ送る。"""

    src = 'def handle(path, q):\n    if path == "/a":\n        q = q.strip()\n        return q\n'
    (tmp_path / "svc.py").write_text(src, encoding="utf-8")
    g = CodeGraph(parse_codemap(json.dumps(A.analyze(tmp_path))))
    entries = AC.load_entries(
        {
            "format": "aegis-active-entries-v1",
            "target": "T",
            "entries": [
                {
                    "id": f"E00{i}",
                    "method": "GET",
                    "path": p,
                    "param": "q",
                    "function": {"file": "svc.py", "qual": "handle"},
                }
                for i, p in ((1, "/a"),)
            ],
        }
    )
    hyps = AC.load_hypotheses(
        {
            "format": "aegis-al091-hypotheses-v1",
            "target": "T",
            "hypotheses": [
                {"id": "H001", "class": "xss", "file": "svc.py", "line": 3},
                {"id": "H002", "class": "xss", "file": "svc.py", "line": 4},
            ],
        }
    )
    links = _links(hyps, entries, g, {"svc.py": src})
    sel = AC.validate_selection(
        _sel(
            [
                {"hypothesis": "H001", "probe": "reflected-xss", "entry": "E001"},
                {"hypothesis": "H002", "probe": "reflected-xss", "entry": "E001"},  # 同じ組
            ]
        ),
        hyps,
        entries,
    )
    c = AC.build_plan(links, entries, sel)
    assert [(p.entry, p.probe, p.hypotheses) for p in c.pairs] == [
        ("E001", "reflected-xss", ("H001", "H002"))
    ]
    assert c.ai_pairs == 1 and c.ignored_outside_set == 0


def test_rejected_selection_falls_back_to_deterministic_order(
    graph: CodeGraph, sources: dict[str, str], t2: Any
) -> None:
    hyps, entries = t2
    links = _links(hyps, entries, graph, sources)
    sel = AC.validate_selection(b"not json", hyps, entries)
    c = AC.build_plan(links, entries, sel)
    d = AC.build_plan(links, entries)
    assert c.config == "C"
    assert [(p.entry, p.probe) for p in c.pairs] == [(p.entry, p.probe) for p in d.pairs]


# --- 実行と分類（代役のラボ） ---------------------------------------------------------------


@dataclass
class ScriptedLab:
    """送った spec を記録し、決めた結果を返す代役のラボ（送信はしない）。"""

    hits: dict[ProbeSpec, str] = field(default_factory=dict)
    unreached: set[ProbeSpec] = field(default_factory=set)
    boundary: Sequence[BoundaryStatus] = (BoundaryStatus.VERIFIED,)
    skip_ssrf: bool = False
    fail_on_batch: int | None = None
    sent: list[ProbeSpec] = field(default_factory=list)
    calls: int = 0
    batches: int = 0

    def boundary_status(self) -> BoundaryStatus:
        s = self.boundary[min(self.calls, len(self.boundary) - 1)]
        self.calls += 1
        return s

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        self.batches += 1
        if self.fail_on_batch == self.batches:
            raise RuntimeError("lab broke")
        sends: list[ProbeSend] = []
        findings: list[ActiveFinding] = []
        for s in specs:
            if self.skip_ssrf and s.cls == "ssrf":
                continue
            if not may_send(s):
                break
            self.sent.append(s)
            reached = s not in self.unreached
            sends.append(ProbeSend(s, reached=reached))
            if reached and s in self.hits:
                findings.append(ActiveFinding(s.path, s.param, s.cls, self.hits[s]))
        return ActiveRunResult(findings=tuple(findings), sends=tuple(sends))


# T02（realistic.py）の入口の要求（v2 で範囲がすべて決まる）
SEARCH_XSS = ProbeSpec("/search", "term", "reflected-xss")
ACCOUNT_SQLI = ProbeSpec("/account", "acct", "sql-injection")
GO_REDIRECT = ProbeSpec("/go", "to", "open-redirect")
DOWNLOAD_PT = ProbeSpec("/download", "file", "path-traversal")
ORDER_SQLI = ProbeSpec("/order", "id", "sql-injection")


def _run(
    hyps: Sequence[AC.Hypothesis],
    entries: Sequence[AC.RegisteredEntry],
    graph: CodeGraph,
    sources: dict[str, str],
    lab: ScriptedLab,
    **kw: Any,
) -> tuple[AC.SendPlan, AC.Execution, dict[str, AC.Outcome]]:
    links = _links(hyps, entries, graph, sources)
    plan = AC.build_plan(links, entries)
    ex = AC.execute_plan(
        lab, plan, make_ctx=_make_ctx, clock=_clock(), unattended_enabled=True, **kw
    )
    return plan, ex, AC.classify_by_branch(hyps, links, plan, ex)


def _no_refuted(out: dict[str, AC.Outcome]) -> bool:
    return not [o for o in out.values() if o.outcome == AC.REFUTED]


def test_classification_confirmed_refuted_unknown(
    graph: CodeGraph, sources: dict[str, str], t2: Any
) -> None:
    """置き換え（AL-095）: 旧試験は v1 の T01 で、おとり H005 の confirmed と、上限で切った
    H008 の refuted を主張していた（同じ場面の v2 は
    ``test_t01_v2_never_confirms_the_safe_twin``）。
    """

    hyps, entries = t2
    lab = ScriptedLab(hits={SEARCH_XSS: "payload reflected unescaped", GO_REDIRECT: "redirect"})
    plan, ex, out = _run(hyps, entries, graph, sources, lab)
    assert ex.completed and ex.lab_error is None
    assert len(ex.sends) == len(plan.pairs) == 12
    # AL-122: 境界は各送信の前に 1 回（束の最初の送信は束の前の測定）+ 最後の停止判定の 1 回
    # （AL-069 までは束の前ごとの 3 回）。
    assert ex.boundary_checks == ("verified",) * 13
    assert [s.batch for s in ex.sends] == list(range(1, 13))
    # confirmed: 判定の成立・結び付き（自分の分岐の入口）・境界 VERIFIED
    assert out["H001"].outcome == AC.CONFIRMED and out["H001"].hit_entries == ("E001",)
    assert out["H001"].first_hit_send == 1
    assert out["H004"].outcome == AC.CONFIRMED and out["H004"].hit_entries == ("E003",)
    # 同じ項目の成立があっても、別の分岐の仮説（/profile・/color の xss、/next の転送）は
    # confirmed にしない。自分の入口に送って成立しなかったので refuted（AL-091 の v1 では
    # H007・H009・H012 が偽の confirmed だった）
    for hid in ("H007", "H012", "H009"):
        assert out[hid].outcome == AC.REFUTED and out[hid].reason is None, hid
    # refuted: 結び付く入口すべてに届き、成立なし（2 入口が共有する分岐も、両方に送った）
    assert out["H008"].outcome == AC.REFUTED and out["H008"].entries_truncated is False
    assert out["H008"].planned_entries == ("E010", "E011")
    # unknown の理由
    assert (out["H002"].outcome, out["H002"].reason) == (AC.UNKNOWN, "not_in_catalog")
    assert (out["H013"].outcome, out["H013"].reason) == (AC.UNKNOWN, "link_incomplete")
    for o in out.values():
        if o.outcome == AC.UNKNOWN:
            assert o.reason in AC.UNKNOWN_REASONS
        else:
            assert o.reason is None
        assert o.entries_truncated is False


def test_t01_v2_never_confirms_the_safe_twin(
    graph: CodeGraph, sources: dict[str, str], t1: Any
) -> None:
    """置き換え（AL-095）: v1 の誤りを固定していた主張の、同じ場面（T01・同じ成立）での v2 の挙動。

    v1: 安全な双子 H005 が confirmed（同じ関数）、上限で切った H008・H003 が refuted。
    v2: T01 は範囲を決められないので結び付けず、送らず、どれも unknown（``link_incomplete``）。
    """

    hyps, entries = t1
    lab = ScriptedLab(
        hits={
            ProbeSpec("/xss_vuln", "q", "reflected-xss"): "payload reflected unescaped",
            ProbeSpec("/sqli_vuln", "id", "sql-injection"): "sql error",
        },
        unreached={ProbeSpec("/sqli_safe", "id", "sql-injection")},
    )
    plan, ex, out = _run(hyps, entries, graph, sources, lab)
    assert plan.pairs == () and lab.sent == [] and ex.sends == ()
    for hid in ("H005", "H008", "H003", "H017", "H004", "H006", "H007"):
        assert (out[hid].outcome, out[hid].reason) == (AC.UNKNOWN, "link_incomplete"), hid
    assert {o.outcome for o in out.values()} == {AC.UNKNOWN}
    assert {o.reason for o in out.values()} == {"link_incomplete", "not_in_catalog"}


def test_hit_unlinked(graph: CodeGraph, sources: dict[str, str], t2: Any, tmp_path: Path) -> None:
    """置き換え（AL-095）: 旧試験は v1 の T01 で ``link_incomplete`` の H023 を ``hit_unlinked`` に
    していた。v2 では、範囲を決められない仮説は別の入口で成立しても ``link_incomplete`` のまま。
    ``hit_unlinked`` は「欠けなしに結び付かない」と言える仮説だけ。
    """

    hyps, entries = t2
    lab = ScriptedLab(hits={DOWNLOAD_PT: "passwd"})
    _plan, _ex, out = _run(hyps, entries, graph, sources, lab)
    # H013（truth()、path-traversal）は範囲を決められず、/download の成立があっても不明のまま
    assert (out["H013"].outcome, out["H013"].reason) == (AC.UNKNOWN, "link_incomplete")
    assert out["H005"].outcome == AC.CONFIRMED  # /download の分岐の仮説
    assert out["H010"].outcome == AC.REFUTED  # /report の分岐（別の入口）は成立なし

    # 地図に欠けが無く、どの入口からも届かない仮説だけが hit_unlinked になる
    src = (
        'def handle(path, q):\n    if path == "/a":\n        return q\n    return ""\n'
        "\n\ndef unrelated(q):\n    return q\n"
    )
    (tmp_path / "svc.py").write_text(src, encoding="utf-8")
    g = CodeGraph(parse_codemap(json.dumps(A.analyze(tmp_path))))
    e = AC.load_entries(
        {
            "format": "aegis-active-entries-v1",
            "target": "T",
            "entries": [
                {
                    "id": "E001",
                    "method": "GET",
                    "path": "/a",
                    "param": "q",
                    "function": {"file": "svc.py", "qual": "handle"},
                }
            ],
        }
    )
    h = AC.load_hypotheses(
        {
            "format": "aegis-al091-hypotheses-v1",
            "target": "T",
            "hypotheses": [
                {"id": "H001", "class": "xss", "file": "svc.py", "line": 3},
                {"id": "H002", "class": "xss", "file": "svc.py", "line": 8},
            ],
        }
    )
    lab2 = ScriptedLab(hits={ProbeSpec("/a", "q", "reflected-xss"): "reflected"})
    _p, _x, out2 = _run(h, e, g, {"svc.py": src}, lab2)
    assert out2["H001"].outcome == AC.CONFIRMED
    assert (out2["H002"].outcome, out2["H002"].reason) == (AC.UNKNOWN, "hit_unlinked")


def test_unreached_is_unknown_not_refuted(
    graph: CodeGraph, sources: dict[str, str], t2: Any
) -> None:
    """置き換え（AL-095）: 旧試験は v1 の T01 で上限で切った H003 を refuted と主張していた。"""

    hyps, entries = t2
    lab = ScriptedLab(unreached={ACCOUNT_SQLI, ORDER_SQLI})
    _plan, ex, out = _run(hyps, entries, graph, sources, lab)
    assert ex.completed
    assert (out["H003"].outcome, out["H003"].reason) == (AC.UNKNOWN, "unreached")
    # 2 入口が共有する分岐: 片方（/order）が届かなければ、/invoice が届いても refuted にしない
    assert (out["H008"].outcome, out["H008"].reason) == (AC.UNKNOWN, "unreached")
    # 届いて成立なしで、切っていない仮説は refuted
    assert out["H001"].outcome == AC.REFUTED and out["H001"].entries_truncated is False


def test_boundary_lost_means_no_refuted(graph: CodeGraph, sources: dict[str, str], t2: Any) -> None:
    hyps, entries = t2
    # 最初の束（10 本）の各送信の前は VERIFIED、2 束目の前に失われた → 送信は止まり、何も refuted
    # にしない。AL-122: 境界は送信ごとに測るので、1 束目の 10 回の測定を VERIFIED にする
    # （AL-069 までは束の前の 1 回だけだった）。
    lab = ScriptedLab(
        boundary=(BoundaryStatus.VERIFIED,) * AC.SENDS_PER_CHECK + (BoundaryStatus.FAILED,),
        hits={SEARCH_XSS: "reflected"},
    )
    _plan, ex, out = _run(hyps, entries, graph, sources, lab)
    assert not ex.completed
    assert Reason.BOUNDARY_NOT_VERIFIED.value in ex.stop_reasons
    assert len(ex.sends) == AC.SENDS_PER_CHECK
    # 境界 VERIFIED の束の中の成立は confirmed のまま
    assert out["H001"].outcome == AC.CONFIRMED
    assert _no_refuted(out)
    # 送った組（1 束目）も、送らなかった組（2 束目の /color）も境界の理由
    assert out["H003"].reason == "boundary_not_verified"
    assert out["H012"].reason == "boundary_not_verified"


def test_boundary_lost_after_last_batch_means_no_refuted(
    graph: CodeGraph, sources: dict[str, str], t2: Any
) -> None:
    hyps, entries = t2
    # AL-122: 12 本の各送信の前は VERIFIED、送り終えた後の測定で失われた。
    lab = ScriptedLab(boundary=(BoundaryStatus.VERIFIED,) * 12 + (BoundaryStatus.FAILED,))
    _plan, ex, out = _run(hyps, entries, graph, sources, lab)
    assert len(ex.sends) == 12
    assert ex.boundary_checks == ("verified",) * 12 + ("failed",)
    assert _no_refuted(out)
    assert out["H001"].reason == "boundary_not_verified"


def test_stopped_by_send_limit_is_unknown(
    graph: CodeGraph, sources: dict[str, str], t2: Any
) -> None:
    hyps, entries = t2
    lab = ScriptedLab()
    _plan, ex, out = _run(hyps, entries, graph, sources, lab, max_total_sends=5)
    assert len(ex.sends) == 5 and not ex.completed
    assert Reason.REQUEST_LIMIT.value in ex.stop_reasons
    assert _no_refuted(out)
    assert {o.reason for o in out.values() if o.outcome == AC.UNKNOWN} >= {"stopped"}
    with pytest.raises(ValueError):
        AC.execute_plan(
            lab,
            _plan,
            make_ctx=_make_ctx,
            clock=_clock(),
            unattended_enabled=True,
            max_total_sends=AC.MAX_TOTAL_SENDS + 1,
        )


def test_cancel_is_stopped(graph: CodeGraph, sources: dict[str, str], t2: Any) -> None:
    hyps, entries = t2
    flag = iter([False] * 5 + [True] * 1000)
    lab = ScriptedLab()
    _plan, ex, out = _run(hyps, entries, graph, sources, lab, cancel=lambda: next(flag))
    assert Reason.CANCEL_REQUESTED.value in ex.stop_reasons
    assert not ex.completed and len(ex.sends) < 12
    assert _no_refuted(out)


def test_lab_error_is_unknown(graph: CodeGraph, sources: dict[str, str], t2: Any) -> None:
    hyps, entries = t2
    lab = ScriptedLab(fail_on_batch=2, hits={SEARCH_XSS: "reflected"})
    _plan, ex, out = _run(hyps, entries, graph, sources, lab)
    assert ex.lab_error == "RuntimeError" and not ex.completed
    assert out["H001"].outcome == AC.CONFIRMED  # 壊れる前の境界 VERIFIED の成立
    assert _no_refuted(out)
    assert "lab_error" in {o.reason for o in out.values()}


class LyingLab(ScriptedLab):
    """許可していない送信（渡していない spec）を報告するラボ。"""

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        out = super().run_probes(specs, may_send=may_send)
        extra = ProbeSpec("/admin", "q", "reflected-xss")
        return ActiveRunResult(
            findings=(*out.findings, ActiveFinding("/admin", "q", "reflected-xss", "x")),
            sends=(*out.sends, ProbeSend(extra, reached=True)),
        )


def test_contract_violation_confirms_nothing(
    graph: CodeGraph, sources: dict[str, str], t2: Any
) -> None:
    hyps, entries = t2
    lab = LyingLab(hits={SEARCH_XSS: "reflected"})
    _plan, ex, out = _run(hyps, entries, graph, sources, lab)
    assert ex.lab_error == "LabContractError" and not ex.completed
    assert {o.outcome for o in out.values()} == {AC.UNKNOWN}
    # 計画に無い送信は記録の送信に載せない
    assert all(s.entry.startswith("E") for s in ex.sends)


def test_ssrf_without_canary(graph: CodeGraph, sources: dict[str, str], t2: Any) -> None:
    hyps, entries = t2
    lab = ScriptedLab(skip_ssrf=True)
    _plan, ex, out = _run(hyps, entries, graph, sources, lab)
    assert ex.completed
    # ssrf の仮説（/lookup の分岐に結び付く H011）
    assert (out["H011"].outcome, out["H011"].reason) == (AC.UNKNOWN, "ssrf_without_canary")


def test_unattended_disabled_sends_nothing(
    graph: CodeGraph, sources: dict[str, str], t2: Any
) -> None:
    hyps, entries = t2
    links = _links(hyps, entries, graph, sources)
    plan = AC.build_plan(links, entries)
    assert plan.pairs
    lab = ScriptedLab()
    ex = AC.execute_plan(lab, plan, make_ctx=_make_ctx, clock=_clock(), unattended_enabled=False)
    assert lab.sent == [] and ex.sends == ()
    out = AC.classify_by_branch(hyps, links, plan, ex)
    assert {o.outcome for o in out.values()} == {AC.UNKNOWN}


def test_lab_must_be_a_lab_object(graph: CodeGraph, sources: dict[str, str], t2: Any) -> None:
    hyps, entries = t2
    plan = AC.build_plan(_links(hyps, entries, graph, sources), entries)
    with pytest.raises(TypeError):
        AC.execute_plan(
            "http://127.0.0.1:1",  # type: ignore[arg-type]
            plan,
            make_ctx=_make_ctx,
            clock=_clock(),
            unattended_enabled=True,
        )


def test_refuted_and_unknown_never_pass(graph: CodeGraph, sources: dict[str, str], t2: Any) -> None:
    """refuted・unknown は合格・安全・誤検出のどれにもしない（分類に状態を変える値が無い）。"""

    hyps, entries = t2
    _plan, _ex, out = _run(hyps, entries, graph, sources, ScriptedLab())
    assert {o.outcome for o in out.values()} == {AC.REFUTED, AC.UNKNOWN}
    for o in out.values():
        rec = AC.outcome_record(o)
        assert set(rec) == {
            "hypothesis",
            "outcome",
            "reason",
            "planned_entries",
            "entries_truncated",
            "hit_entries",
            "first_hit_send",
        }
        assert rec["outcome"] not in {"pass", "passed", "safe", "false_positive", "verified"}


# --- 記録（ADR-032 §6） -------------------------------------------------------------------


def test_record_has_digests_and_no_payloads(
    graph: CodeGraph, sources: dict[str, str], t2: Any
) -> None:
    hyps, entries = t2
    lab = ScriptedLab(hits={SEARCH_XSS: "reflected"})
    links = _links(hyps, entries, graph, sources)
    sel = AC.validate_selection(
        _sel([{"hypothesis": "H006", "probe": "command-injection", "entry": "E005"}]),
        hyps,
        entries,
    )
    plan = AC.build_plan(links, entries, sel)
    ex = AC.execute_plan(lab, plan, make_ctx=_make_ctx, clock=_clock(), unattended_enabled=True)
    out = AC.classify_by_branch(hyps, links, plan, ex)
    rec = AC.build_record(
        target="T02",
        lab_image="python@sha256:" + "0" * 64,
        hypotheses=hyps,
        entries=entries,
        links=links,
        plan=plan,
        selection=sel,
        execution=ex,
        outcomes=out,
        ai_input_sha256="1" * 64,
    )
    for key in (
        "catalog_version",
        "catalog_sha256",
        "entries_sha256",
        "hypotheses_sha256",
        "ai_input_sha256",
        "ai_output_sha256",
    ):
        assert rec[key], key
    assert rec["selection"]["accepted"] == [
        {"hypothesis": "H006", "probe": "command-injection", "entry": "E005"}
    ]
    sends = [dict(s) for s in rec["sends"]]
    for s in sends:
        assert datetime.fromisoformat(s.pop("batch_started_at")) >= NOW
    assert sends[0] == {
        "index": 1,
        "entry": "E005",
        "probe": "command-injection",
        "batch": 1,
        "boundary": "verified",
        "reached": True,
        "hit": False,
        "evidence": None,
        "source": "ai",
    }
    assert sends[1] == {
        "index": 2,
        "entry": "E001",
        "probe": "reflected-xss",
        # AL-122: 2 本目は直前に測り直した 2 回目の測定の下で送った（AL-069 までは束の前の 1 回目）
        "batch": 2,
        "boundary": "verified",
        "reached": True,
        "hit": True,
        "evidence": "reflected",
        "source": "deterministic",
    }
    text = json.dumps(rec)
    # ペイロード・応答の本文・宛先は記録しない
    assert "<svg" not in text and "{{191" not in text and "127.0.0.1" not in text
    assert rec["counts"]["confirmed"] == 1
    assert rec["limits"] == {
        "pairs_per_hypothesis": 3,
        "selections": 50,
        "entries_per_hypothesis": 10,
        "total_sends": 200,
        "sends_per_check": 10,
        "max_iterations": 1,
    }
