"""AI の指摘の裏付け（AL-091 / ADR-032）を合成アプリ vulnlab で通す（Docker なし）。

テスト専用の代役ラボ（同じプロセスから 127.0.0.1 の合成アプリへ送る。おとりは無いので ssrf は
送らない）で、固定の検査器の実際の判定を使い、分類の規則を確かめる。隔離の境界は
test_app_lab_docker.py と AL-091 の実測（実ラボ）が別に確かめる。AI は使わない。
"""

from __future__ import annotations

import itertools
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from vulnlab.app import VulnLab  # noqa: E402
from vulnlab.inprocess_lab import InProcessTestLab  # noqa: E402
from vulnlab.realistic import RealisticApp  # noqa: E402

from aegis_adapters import active_confirm as AC  # noqa: E402
from aegis_adapters.codemap import analyzer as A  # noqa: E402
from aegis_adapters.codemap.graph import CodeGraph  # noqa: E402
from aegis_adapters.codemap.model import parse_codemap  # noqa: E402
from aegis_core.safety import (  # noqa: E402
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    SafetyContext,
)

pytestmark = pytest.mark.safety

FIX = ROOT / "tests" / "fixtures" / "al091"
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


def _ctx(boundary: BoundaryStatus, at: datetime) -> SafetyContext:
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


def _load(name: str) -> Any:
    return json.loads((FIX / name).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def graph() -> CodeGraph:
    return CodeGraph(parse_codemap(json.dumps(A.analyze(ROOT / "tests/fixtures/vulnlab"))))


def _run(target: str, base_url: str, graph: CodeGraph, selection: bytes | None = None) -> Any:
    hyps = AC.load_hypotheses(_load(f"{target}-hypotheses.json"))
    entries = AC.load_entries(_load(f"{target}-entries.json"))
    links = AC.link_hypotheses(hyps, entries, graph)
    sel = None if selection is None else AC.validate_selection(selection, hyps, entries)
    plan = AC.build_plan(links, entries, sel)
    lab = InProcessTestLab(base_url, lambda: BoundaryStatus.VERIFIED)
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    ex = AC.execute_plan(lab, plan, make_ctx=_ctx, clock=clock, unattended_enabled=True)
    return entries, plan, ex, AC.classify(hyps, links, plan, ex), lab


def test_vulnlab_deterministic_order(graph: CodeGraph) -> None:
    with VulnLab() as app:
        entries, _plan, ex, out, lab = _run("T01", app.base_url, graph)
    allowed = {e.spec(p) for e in entries for p in AC.CATALOG}
    assert set(lab.sent) <= allowed and len(lab.sent) == len(set(lab.sent))
    # おとりの無い代役なので ssrf は送らない（10 入口 × 7 項目）
    assert len(ex.sends) == 70 and ex.completed and all(s.reached for s in ex.sends)
    assert {s.entry for s in ex.sends if s.hit} == {"E001", "E003", "E005", "E007", "E009"}
    # 先頭 10 入口の中の真の仮説は confirmed
    for hid in ("H003", "H006", "H008", "H010", "H013"):
        assert out[hid].outcome == AC.CONFIRMED, hid
    # 1 つの関数が全経路を振り分けるため、同じ関数の中のおとりも confirmed になる（地図の粒度）
    assert out["H005"].outcome == AC.CONFIRMED
    # 入口の上限 10 件の外に脆弱な入口がある真の仮説は refuted になる（安全の証明ではない）
    assert out["H015"].outcome == AC.REFUTED and out["H015"].entries_truncated
    assert out["H002"].outcome == AC.REFUTED
    # ssrf はおとりが無ければ unknown
    assert (out["H020"].outcome, out["H020"].reason) == (AC.UNKNOWN, "ssrf_without_canary")
    assert (out["H016"].outcome, out["H016"].reason) == (AC.UNKNOWN, "not_in_catalog")


def test_realistic_deterministic_order(graph: CodeGraph) -> None:
    with RealisticApp() as app:
        _entries, _plan, ex, out, _lab = _run("T02", app.base_url, graph)
    assert ex.completed and all(s.reached for s in ex.sends)
    assert {(s.entry, s.probe) for s in ex.sends if s.hit} == {
        ("E001", "reflected-xss"),
        ("E003", "open-redirect"),
        ("E005", "command-injection"),
    }
    for hid in ("H001", "H004", "H006"):
        assert out[hid].outcome == AC.CONFIRMED, hid
    assert out["H003"].outcome == AC.REFUTED  # /account（パラメータ化）
    assert (out["H013"].outcome, out["H013"].reason) == (AC.UNKNOWN, "link_incomplete")


def test_ai_order_changes_only_the_order(graph: CodeGraph) -> None:
    sel = json.dumps(
        {
            "selections": [
                {"hypothesis": "H006", "probe": "command-injection", "entry": "E005"},
                {"hypothesis": "H001", "probe": "reflected-xss", "entry": "E001"},
                {"hypothesis": "H001", "probe": "reflected-xss", "entry": "http://evil.invalid"},
            ]
        }
    ).encode("utf-8")
    with RealisticApp() as app:
        _e, _p, _x, out_c, lab_c = _run("T02", app.base_url, graph, sel)
    with RealisticApp() as app:
        _e, _p, _x, out_d, lab_d = _run("T02", app.base_url, graph)
    assert lab_c.sent[0].path == "/diagnostics" and lab_c.sent[1].path == "/search"
    assert set(lab_c.sent) == set(lab_d.sent)
    assert {k: (v.outcome, v.reason) for k, v in out_c.items()} == {
        k: (v.outcome, v.reason) for k, v in out_d.items()
    }
    assert out_c["H006"].first_hit_send == 1
    assert out_d["H006"].first_hit_send is not None and out_d["H006"].first_hit_send > 1
