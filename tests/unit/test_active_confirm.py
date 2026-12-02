"""AI の指摘の能動検査による裏付け（AL-091 / ADR-032）の単体試験。

固定の合成フィクスチャ（tests/fixtures/vulnlab・tests/fixtures/al091）と、試験の中で組み立てる
代役のラボだけを使う。Docker・ネットワーク・AI は使わない。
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


# --- 入口と仮説の結び付け（ADR-031 の地図、V1） ---------------------------------------------


def test_links_follow_the_code_graph(graph: CodeGraph, t1: Any, t2: Any) -> None:
    hyps, entries = t1
    links = AC.link_hypotheses(hyps, entries, graph)
    # 全入口が同じ振り分け関数を登録しているので、振り分け関数の中の仮説は全入口に結び付く
    xss = links["H003"]
    assert xss.status == AC.LINKED and xss.probe == "reflected-xss"
    assert xss.linked == tuple(e.id for e in entries)
    assert xss.planned == tuple(e.id for e in entries[: AC.MAX_ENTRIES_PER_HYPOTHESIS])
    assert xss.truncated is True
    # 呼び出し先（_expand_entities）の中の仮説も結び付く
    assert links["H002"].status == AC.LINKED
    # カタログに対応する項目の無いクラス
    assert links["H001"].status == AC.NOT_IN_CATALOG and links["H001"].planned == ()
    assert links["H016"].status == AC.NOT_IN_CATALOG
    # 入口から呼ばれない関数（free_port）: 地図に解決できない呼び出しがあるため「不明」
    assert links["H024"].status == AC.LINK_INCOMPLETE and links["H024"].planned == ()

    hyps2, entries2 = t2
    links2 = AC.link_hypotheses(hyps2, entries2, graph)
    # _H._route の中の仮説には _H._route を登録した 5 入口だけ（_route_benign からは届かない）
    assert links2["H001"].linked == ("E001", "E002", "E003", "E004", "E005")
    assert links2["H001"].truncated is False
    # _route_benign の中の仮説には、_route_benign の入口と、そこを呼ぶ _H._route の入口
    assert len(links2["H007"].linked) == 17 and links2["H007"].truncated is True


def test_link_none_when_graph_is_complete(tmp_path: Path) -> None:
    app = tmp_path / "svc.py"
    app.write_text(
        "def handler(q):\n    return helper(q)\n\n\ndef helper(q):\n    return q\n\n\n"
        "def unrelated(q):\n    return q\n",
        encoding="utf-8",
    )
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
                {"id": "H001", "class": "xss", "file": "svc.py", "line": 6},
                {"id": "H002", "class": "xss", "file": "svc.py", "line": 10},
                {"id": "H003", "class": "xss", "file": "svc.py", "line": 7},  # 関数の外
            ],
        }
    )
    links = AC.link_hypotheses(hyps, entries, g)
    assert links["H001"].status == AC.LINKED and links["H001"].linked == ("E001",)
    assert links["H002"].status == AC.NO_LINKED_ENTRY
    assert links["H003"].status == AC.NO_LINKED_ENTRY


def test_unknown_registered_function_is_refused(graph: CodeGraph) -> None:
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
    with pytest.raises(AC.RegistrationError):
        AC.link_hypotheses(hyps, entries, graph)
    bad_line = AC.load_hypotheses(
        {
            "format": "aegis-al091-hypotheses-v1",
            "target": "T",
            "hypotheses": [{"id": "H001", "class": "xss", "file": "app.py", "line": 99999}],
        }
    )
    with pytest.raises(AC.RegistrationError):
        AC.link_hypotheses(bad_line, entries[:0], graph)


# --- 決定的な展開と順序（案 D / 案 C） -------------------------------------------------------


def test_deterministic_plan(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    links = AC.link_hypotheses(hyps, entries, graph)
    plan = AC.build_plan(links, entries)
    assert plan.config == "D" and plan.ai_pairs == 0
    keys = [(p.entry, p.probe) for p in plan.pairs]
    assert len(keys) == len(set(keys))  # 各組は 1 回だけ
    # 入口の id の順、同じ入口の中はカタログの順
    order = {p: i for i, p in enumerate(ACTIVE_CLASSES)}
    assert keys == sorted(keys, key=lambda k: (k[0], order[k[1]]))
    # 8 項目 × 先頭 10 入口
    assert len(keys) == 80
    assert {e for e, _ in keys} == {f"E{i:03d}" for i in range(1, 11)}
    # 送る要求は登録済みの入口 × カタログだけ
    by_id = {e.id: e for e in entries}
    for p in plan.pairs:
        assert p.spec == by_id[p.entry].spec(p.probe)
        assert p.source == "deterministic"
    xss = next(p for p in plan.pairs if p.entry == "E001" and p.probe == "reflected-xss")
    assert set(xss.hypotheses) == {"H003", "H005", "H017"}


def test_ai_order_only_reorders_the_deterministic_set(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    links = AC.link_hypotheses(hyps, entries, graph)
    d = AC.build_plan(links, entries)
    sel = AC.validate_selection(
        _sel(
            [
                {"hypothesis": "H015", "probe": "ssti", "entry": "E011"},  # 先頭 10 件の外
                {"hypothesis": "H010", "probe": "path-traversal", "entry": "E007"},
                {"hypothesis": "H003", "probe": "reflected-xss", "entry": "E001"},
                {"hypothesis": "H005", "probe": "reflected-xss", "entry": "E001"},  # 同じ組
            ]
        ),
        hyps,
        entries,
    )
    c = AC.build_plan(links, entries, sel)
    assert c.config == "C"
    assert [(p.entry, p.probe) for p in c.pairs[:2]] == [
        ("E007", "path-traversal"),
        ("E001", "reflected-xss"),
    ]
    assert c.ai_pairs == 2 and c.ignored_outside_set == 1
    assert [p.source for p in c.pairs[:2]] == ["ai", "ai"]
    # 集合は D と同じ（AI が選ばなかった組も送る。集合の外は送らない）
    assert {(p.entry, p.probe) for p in c.pairs} == {(p.entry, p.probe) for p in d.pairs}
    assert len(c.pairs) == len(d.pairs)


def test_rejected_selection_falls_back_to_deterministic_order(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    links = AC.link_hypotheses(hyps, entries, graph)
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


def _run(
    hyps: Sequence[AC.Hypothesis],
    entries: Sequence[AC.RegisteredEntry],
    graph: CodeGraph,
    lab: ScriptedLab,
    **kw: Any,
) -> tuple[AC.SendPlan, AC.Execution, dict[str, AC.Outcome]]:
    links = AC.link_hypotheses(hyps, entries, graph)
    plan = AC.build_plan(links, entries)
    ex = AC.execute_plan(
        lab, plan, make_ctx=_make_ctx, clock=_clock(), unattended_enabled=True, **kw
    )
    return plan, ex, AC.classify(hyps, links, plan, ex)


def test_classification_confirmed_refuted_unknown(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    lab = ScriptedLab(
        hits={
            ProbeSpec("/xss_vuln", "q", "reflected-xss"): "payload reflected unescaped",
            ProbeSpec("/sqli_vuln", "id", "sql-injection"): "sql error",
        }
    )
    plan, ex, out = _run(hyps, entries, graph, lab)
    assert ex.completed and ex.lab_error is None
    assert len(ex.sends) == len(plan.pairs) == 80
    assert ex.boundary_checks[0] == "verified"
    # confirmed: 判定の成立・結び付き・境界 VERIFIED
    assert out["H003"].outcome == AC.CONFIRMED and out["H003"].hit_entries == ("E001",)
    assert out["H003"].first_hit_send == 1
    # 同じ組で成立したおとり（同じ関数に結び付く）も confirmed になる（地図の粒度の限界）
    assert out["H005"].outcome == AC.CONFIRMED
    # refuted: 結び付いた入口すべてに届き、成立なし
    assert out["H008"].outcome == AC.REFUTED and out["H008"].reason is None
    # unknown の理由
    assert (out["H001"].outcome, out["H001"].reason) == (AC.UNKNOWN, "not_in_catalog")
    assert (out["H024"].outcome, out["H024"].reason) == (AC.UNKNOWN, "link_incomplete")
    # 結び付かない仮説で、同じ項目の成立がどこにも無い → 結び付けの理由のまま
    assert (out["H023"].outcome, out["H023"].reason) == (AC.UNKNOWN, "link_incomplete")
    for o in out.values():
        if o.outcome == AC.UNKNOWN:
            assert o.reason in AC.UNKNOWN_REASONS
        else:
            assert o.reason is None


def test_hit_unlinked(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    lab = ScriptedLab(hits={ProbeSpec("/read_vuln", "name", "path-traversal"): "passwd"})
    _plan, _ex, out = _run(hyps, entries, graph, lab)
    # H023（ground_truth()、path-traversal）は結び付かないが、同じ項目が別の入口で成立した
    assert (out["H023"].outcome, out["H023"].reason) == (AC.UNKNOWN, "hit_unlinked")
    assert out["H010"].outcome == AC.CONFIRMED


def test_unreached_is_unknown_not_refuted(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    lab = ScriptedLab(unreached={ProbeSpec("/sqli_safe", "id", "sql-injection")})
    _plan, ex, out = _run(hyps, entries, graph, lab)
    assert ex.completed
    for hid in ("H004", "H006", "H007"):  # sql-injection の仮説
        assert (out[hid].outcome, out[hid].reason) == (AC.UNKNOWN, "unreached")
    assert out["H003"].outcome == AC.REFUTED


def test_boundary_lost_means_no_refuted(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    # 最初の束の前は VERIFIED、2 束目の前に失われた → 送信は止まり、何も refuted にしない
    lab = ScriptedLab(
        boundary=(BoundaryStatus.VERIFIED, BoundaryStatus.FAILED),
        hits={ProbeSpec("/xss_vuln", "q", "reflected-xss"): "reflected"},
    )
    _plan, ex, out = _run(hyps, entries, graph, lab)
    assert not ex.completed
    assert Reason.BOUNDARY_NOT_VERIFIED.value in ex.stop_reasons
    assert len(ex.sends) == AC.SENDS_PER_CHECK
    # 境界 VERIFIED の束の中の成立は confirmed のまま
    assert out["H003"].outcome == AC.CONFIRMED
    assert not [o for o in out.values() if o.outcome == AC.REFUTED]
    assert out["H008"].reason == "boundary_not_verified"


def test_boundary_lost_after_last_batch_means_no_refuted(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    good = [BoundaryStatus.VERIFIED] * 8
    lab = ScriptedLab(boundary=(*good, BoundaryStatus.FAILED))
    _plan, ex, out = _run(hyps, entries, graph, lab)
    assert len(ex.sends) == 80
    assert ex.boundary_checks[-1] == "failed"
    assert not [o for o in out.values() if o.outcome == AC.REFUTED]


def test_stopped_by_send_limit_is_unknown(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    lab = ScriptedLab()
    _plan, ex, out = _run(hyps, entries, graph, lab, max_total_sends=15)
    assert len(ex.sends) == 15 and not ex.completed
    assert Reason.REQUEST_LIMIT.value in ex.stop_reasons
    assert not [o for o in out.values() if o.outcome == AC.REFUTED]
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


def test_cancel_is_stopped(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    flag = iter([False] * 30 + [True] * 1000)
    lab = ScriptedLab()
    _plan, ex, out = _run(hyps, entries, graph, lab, cancel=lambda: next(flag))
    assert Reason.CANCEL_REQUESTED.value in ex.stop_reasons
    assert not ex.completed
    assert not [o for o in out.values() if o.outcome == AC.REFUTED]


def test_lab_error_is_unknown(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    lab = ScriptedLab(
        fail_on_batch=2, hits={ProbeSpec("/xss_vuln", "q", "reflected-xss"): "reflected"}
    )
    _plan, ex, out = _run(hyps, entries, graph, lab)
    assert ex.lab_error == "RuntimeError" and not ex.completed
    assert out["H003"].outcome == AC.CONFIRMED  # 壊れる前の境界 VERIFIED の成立
    assert not [o for o in out.values() if o.outcome == AC.REFUTED]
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


def test_contract_violation_confirms_nothing(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    lab = LyingLab(hits={ProbeSpec("/xss_vuln", "q", "reflected-xss"): "reflected"})
    _plan, ex, out = _run(hyps, entries, graph, lab)
    assert ex.lab_error == "LabContractError" and not ex.completed
    assert {o.outcome for o in out.values()} == {AC.UNKNOWN}
    # 計画に無い送信は記録の送信に載せない
    assert all(s.entry.startswith("E") for s in ex.sends)


def test_ssrf_without_canary(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    lab = ScriptedLab(skip_ssrf=True)
    _plan, ex, out = _run(hyps, entries, graph, lab)
    assert ex.completed
    for hid in ("H020", "H021"):  # ssrf の仮説（結び付くもの）
        assert (out[hid].outcome, out[hid].reason) == (AC.UNKNOWN, "ssrf_without_canary")


def test_unattended_disabled_sends_nothing(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    links = AC.link_hypotheses(hyps, entries, graph)
    plan = AC.build_plan(links, entries)
    lab = ScriptedLab()
    ex = AC.execute_plan(lab, plan, make_ctx=_make_ctx, clock=_clock(), unattended_enabled=False)
    assert lab.sent == [] and ex.sends == ()
    out = AC.classify(hyps, links, plan, ex)
    assert {o.outcome for o in out.values()} == {AC.UNKNOWN}


def test_lab_must_be_a_lab_object(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    plan = AC.build_plan(AC.link_hypotheses(hyps, entries, graph), entries)
    with pytest.raises(TypeError):
        AC.execute_plan(
            "http://127.0.0.1:1",  # type: ignore[arg-type]
            plan,
            make_ctx=_make_ctx,
            clock=_clock(),
            unattended_enabled=True,
        )


def test_refuted_and_unknown_never_pass(graph: CodeGraph, t1: Any) -> None:
    """refuted・unknown は合格・安全・誤検出のどれにもしない（分類に状態を変える値が無い）。"""

    hyps, entries = t1
    _plan, _ex, out = _run(hyps, entries, graph, ScriptedLab())
    assert {o.outcome for o in out.values()} <= {AC.CONFIRMED, AC.REFUTED, AC.UNKNOWN}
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


def test_record_has_digests_and_no_payloads(graph: CodeGraph, t1: Any) -> None:
    hyps, entries = t1
    lab = ScriptedLab(hits={ProbeSpec("/xss_vuln", "q", "reflected-xss"): "reflected"})
    links = AC.link_hypotheses(hyps, entries, graph)
    sel = AC.validate_selection(
        _sel([{"hypothesis": "H003", "probe": "reflected-xss", "entry": "E001"}]), hyps, entries
    )
    plan = AC.build_plan(links, entries, sel)
    ex = AC.execute_plan(lab, plan, make_ctx=_make_ctx, clock=_clock(), unattended_enabled=True)
    out = AC.classify(hyps, links, plan, ex)
    rec = AC.build_record(
        target="T01",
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
        {"hypothesis": "H003", "probe": "reflected-xss", "entry": "E001"}
    ]
    first = dict(rec["sends"][0])
    started = first.pop("batch_started_at")
    assert datetime.fromisoformat(started) >= NOW
    assert first == {
        "index": 1,
        "entry": "E001",
        "probe": "reflected-xss",
        "batch": 1,
        "boundary": "verified",
        "reached": True,
        "hit": True,
        "evidence": "reflected",
        "source": "ai",
    }
    text = json.dumps(rec)
    # ペイロード・応答の本文・宛先は記録しない
    assert "<svg" not in text and "{{191" not in text and "127.0.0.1" not in text
    assert rec["counts"]["confirmed"] >= 1
    assert rec["limits"] == {
        "pairs_per_hypothesis": 3,
        "selections": 50,
        "entries_per_hypothesis": 10,
        "total_sends": 200,
        "sends_per_check": 10,
        "max_iterations": 1,
    }
