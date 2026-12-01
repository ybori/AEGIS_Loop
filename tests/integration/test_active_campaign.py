"""無人キャンペーン駆動の実測（AL-037 / T28 T17）: 連続実行・境界喪失での即停止。

合成アプリ vulnlab に対し固定検査器を連続実行する。隔離の安全性は test_boundary_docker.py が
別途保証し、ここはループ制御（上限での停止・境界喪失での即停止・確認済みの収集）を確かめる。
"""

from __future__ import annotations

import itertools
import socket
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from vulnlab.app import VulnLab, ground_truth  # noqa: E402

from aegis_adapters.active_campaign import run_active_campaign  # noqa: E402
from aegis_adapters.active_plan import enumerate_specs  # noqa: E402
from aegis_adapters.active_tester import ProbeSpec, run_active_tester  # noqa: E402
from aegis_core.campaign import CampaignLimits  # noqa: E402
from aegis_core.safety import (  # noqa: E402
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    Reason,
    SafetyContext,
)

pytestmark = pytest.mark.safety

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def _make_ctx(boundary: BoundaryStatus, now: datetime) -> SafetyContext:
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
        now=now,
    )


def _specs():  # type: ignore[no-untyped-def]
    import json

    data = json.loads((ROOT / "tests/fixtures/vulnlab/ground_truth.json").read_text("utf-8"))
    eps = [(e["path"], e["param"]) for e in data["vulnerable"] + data["safe_twins"]]
    return enumerate_specs(eps)


def test_campaign_runs_to_iteration_limit_and_collects_findings() -> None:
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    with VulnLab() as lab:
        res = run_active_campaign(
            base_url=lab.base_url,
            specs=_specs(),
            limits=CampaignLimits(max_iterations=3, max_total_requests=10_000),
            unattended_enabled=True,
            boundary_status=lambda: BoundaryStatus.VERIFIED,
            make_ctx=_make_ctx,
            clock=clock,
        )
    assert res.iterations == 3
    assert Reason.ITERATION_LIMIT in res.stop_reasons
    found = {(f.path, f.cls) for f in res.findings}
    # ssrf はおとり（canary）が要るため、canary 無しのこの経路では対象外。
    expected = {(v["path"], v["class"]) for v in ground_truth() if v["class"] != "ssrf"}
    assert expected <= found
    assert not [f for f in res.findings if f.path.endswith("_safe")]


def test_campaign_stops_immediately_when_boundary_lost_midway() -> None:
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    # 最初の 2 回は VERIFIED、その後 FAILED に落とす。
    seq = iter([BoundaryStatus.VERIFIED, BoundaryStatus.VERIFIED])

    def boundary() -> BoundaryStatus:
        return next(seq, BoundaryStatus.FAILED)

    with VulnLab() as lab:
        res = run_active_campaign(
            base_url=lab.base_url,
            specs=_specs(),
            limits=CampaignLimits(max_iterations=100, max_total_requests=10_000),
            unattended_enabled=True,
            boundary_status=boundary,
            make_ctx=_make_ctx,
            clock=clock,
        )
    assert res.iterations == 2  # 3 回目の判定前チェックで停止
    assert Reason.BOUNDARY_NOT_VERIFIED in res.stop_reasons


def test_campaign_refuses_when_unattended_disabled() -> None:
    with VulnLab() as lab:
        res = run_active_campaign(
            base_url=lab.base_url,
            specs=_specs(),
            limits=CampaignLimits(max_iterations=5, max_total_requests=100),
            unattended_enabled=False,
            boundary_status=lambda: BoundaryStatus.VERIFIED,
            make_ctx=_make_ctx,
            clock=lambda: NOW,
        )
    assert res.iterations == 0 and Reason.UNATTENDED_DISABLED in res.stop_reasons


# --- AL-056: 届かなかった送信を「所見なし」と区別して記録する --------------------------------


def _limits() -> CampaignLimits:
    return CampaignLimits(max_iterations=2, max_total_requests=10_000)


def test_campaign_records_unreachable_sends() -> None:
    # 接続を拒否する宛先（bind だけして listen しない）。
    # AL-056 以前は「2 反復・所見 0」としか残らなかった。
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    specs = [
        ProbeSpec("/xss_vuln", "q", "reflected-xss"),
        ProbeSpec("/sqli_vuln", "id", "sql-injection"),
    ]
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    try:
        res = run_active_campaign(
            base_url=f"http://127.0.0.1:{s.getsockname()[1]}",
            specs=specs,
            limits=_limits(),
            unattended_enabled=True,
            boundary_status=lambda: BoundaryStatus.VERIFIED,
            make_ctx=_make_ctx,
            clock=clock,
        )
    finally:
        s.close()
    assert res.iterations == 2 and res.findings == []
    assert res.sends_unreached == 4 and res.sends_reached == 0
    assert res.unreached_specs == tuple(specs)
    assert not res.all_sends_reached


def test_campaign_reports_all_reached_on_live_target() -> None:
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    with VulnLab() as lab:
        res = run_active_campaign(
            base_url=lab.base_url,
            specs=_specs(),
            limits=_limits(),
            unattended_enabled=True,
            boundary_status=lambda: BoundaryStatus.VERIFIED,
            make_ctx=_make_ctx,
            clock=clock,
        )
    assert res.all_sends_reached and res.sends_unreached == 0 and res.unreached_specs == ()
    assert res.sends_reached > 0 and res.findings


def test_campaign_marks_reach_unknown_for_list_only_tester() -> None:
    # 所見のリストだけを返す検査器（到達を報告しない）は「到達不明」。全到達とはみなさない。
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    specs = [ProbeSpec("/xss_vuln", "q", "reflected-xss")]
    with VulnLab() as lab:
        res = run_active_campaign(
            base_url=lab.base_url,
            specs=specs,
            limits=_limits(),
            unattended_enabled=True,
            boundary_status=lambda: BoundaryStatus.VERIFIED,
            make_ctx=_make_ctx,
            clock=clock,
            tester=run_active_tester,
        )
    assert res.findings and res.sends_reach_unknown == 2
    assert not res.all_sends_reached


def test_campaign_result_default_is_not_all_reached() -> None:
    from aegis_adapters.active_campaign import CampaignResult

    assert not CampaignResult().all_sends_reached
