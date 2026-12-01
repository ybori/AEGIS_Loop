"""無人キャンペーン駆動の実測（AL-037 / T28 T17）: 連続実行・境界喪失での即停止。

合成アプリ vulnlab に対し固定検査器を連続実行する。隔離の安全性は test_boundary_docker.py が
別途保証し、ここはループ制御（上限での停止・境界喪失での即停止・確認済みの収集）を確かめる。
"""

from __future__ import annotations

import itertools
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from vulnlab.app import VulnLab, ground_truth  # noqa: E402

from aegis_adapters.active_campaign import run_active_campaign  # noqa: E402
from aegis_adapters.active_plan import enumerate_specs  # noqa: E402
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
