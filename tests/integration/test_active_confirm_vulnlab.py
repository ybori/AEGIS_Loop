"""AI の指摘の裏付け（AL-091 / ADR-032）を合成アプリ vulnlab で通す（Docker なし）。

テスト専用の代役ラボ（同じプロセスから 127.0.0.1 の合成アプリへ送る。おとりは無いので ssrf は
送らない）で、固定の検査器の実際の判定を使い、分類の規則を確かめる。隔離の境界は
test_app_lab_docker.py と AL-091 の実測（実ラボ）が別に確かめる。AI は使わない。

AL-095: 結び付けと分類は規則 v2（入口の分岐の単位、上限で切れば unknown）だけ。v1 の関数の単位の
結び付けを前提にしていた主張（T01 の安全な双子 H005 の confirmed、上限で切った H015・H002 の
refuted）は、同じ場面での v2 の挙動の主張に置き換えた（docs/evidence/AL-095-retire-v1.md）。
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
from aegis_adapters import active_ranges as AR  # noqa: E402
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
VULNLAB = ROOT / "tests" / "fixtures" / "vulnlab"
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
    return CodeGraph(parse_codemap(json.dumps(A.analyze(VULNLAB))))


def _sources() -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(VULNLAB.glob("*.py"))}


def _run(target: str, base_url: str, graph: CodeGraph, selection: bytes | None = None) -> Any:
    hyps = AC.load_hypotheses(_load(f"{target}-hypotheses.json"))
    entries = AC.load_entries(_load(f"{target}-entries.json"))
    ranges = AR.derive_entry_ranges(entries, graph, _sources())
    links = AC.link_hypotheses_by_branch(hyps, entries, graph, ranges)
    sel = None if selection is None else AC.validate_selection(selection, hyps, entries)
    plan = AC.build_plan(links, entries, sel)
    lab = InProcessTestLab(base_url, lambda: BoundaryStatus.VERIFIED)
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    ex = AC.execute_plan(lab, plan, make_ctx=_ctx, clock=clock, unattended_enabled=True)
    return entries, plan, ex, AC.classify_by_branch(hyps, links, plan, ex), lab


def test_vulnlab_deterministic_order(graph: CodeGraph) -> None:
    """置き換え（AL-095）: v1 では 70 送信し、おとり H005 が confirmed、上限の外に脆弱な入口がある
    真の仮説 H015・H002 が refuted だった。v2 では T01 の振り分け関数が経路の変数を書き換えるため
    どの入口の範囲も決まらず、結び付けず・送らず・何も言わない（confirmed・refuted とも 0）。
    """

    with VulnLab() as app:
        _entries, plan, ex, out, lab = _run("T01", app.base_url, graph)
    assert plan.pairs == () and lab.sent == [] and ex.sends == ()
    assert ex.completed and ex.lab_error is None
    for hid in ("H005", "H015", "H002", "H003", "H020"):
        assert (out[hid].outcome, out[hid].reason) == (AC.UNKNOWN, "link_incomplete"), hid
    assert (out["H016"].outcome, out["H016"].reason) == (AC.UNKNOWN, "not_in_catalog")
    assert {o.outcome for o in out.values()} == {AC.UNKNOWN}


def test_realistic_deterministic_order(graph: CodeGraph) -> None:
    with RealisticApp() as app:
        entries, _plan, ex, out, lab = _run("T02", app.base_url, graph)
    allowed = {e.spec(p) for e in entries for p in AC.CATALOG}
    assert set(lab.sent) <= allowed and len(lab.sent) == len(set(lab.sent))
    # おとりの無い代役なので ssrf（/lookup）は送らない: 12 組 - 1
    assert len(ex.sends) == 11 and ex.completed and all(s.reached for s in ex.sends)
    assert {(s.entry, s.probe) for s in ex.sends if s.hit} == {
        ("E001", "reflected-xss"),
        ("E003", "open-redirect"),
        ("E005", "command-injection"),
    }
    for hid in ("H001", "H004", "H006"):
        assert out[hid].outcome == AC.CONFIRMED, hid
    # 偽の仮説は、自分の分岐の入口で成立せず refuted（v1 では H007・H009・H012 が偽の confirmed）
    for hid in ("H003", "H005", "H007", "H008", "H009", "H010", "H012"):
        assert out[hid].outcome == AC.REFUTED, hid
    assert (out["H011"].outcome, out["H011"].reason) == (AC.UNKNOWN, "ssrf_without_canary")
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
