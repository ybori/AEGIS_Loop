"""無人キャンペーン駆動の実測（AL-037 / T28 T17）: 連続実行・境界喪失での即停止。

AL-122: 境界の再測定は送信ごと（以前は束ごと）。境界喪失・停止要求の 2 件は、各送信の前の測定を
確かめる形に強めた。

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
from vulnlab.inprocess_lab import InProcessTestLab  # noqa: E402

from aegis_adapters.active_campaign import run_active_campaign  # noqa: E402
from aegis_adapters.active_plan import enumerate_specs  # noqa: E402
from aegis_adapters.active_tester import ProbeSpec, run_active_tester  # noqa: E402
from aegis_core.campaign import DEFAULT_SENDS_PER_CHECK, CampaignLimits  # noqa: E402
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
            lab=InProcessTestLab(lab.base_url, lambda: BoundaryStatus.VERIFIED),
            specs=_specs(),
            limits=CampaignLimits(max_iterations=3, max_total_requests=10_000),
            unattended_enabled=True,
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

    specs = _specs()
    assert len(specs) > 3 * DEFAULT_SENDS_PER_CHECK  # 1 反復が複数の束になる大きさ
    with VulnLab() as lab:
        tlab = InProcessTestLab(lab.base_url, boundary)
        res = run_active_campaign(
            lab=tlab,
            specs=specs,
            limits=CampaignLimits(max_iterations=100, max_total_requests=10_000),
            unattended_enabled=True,
            make_ctx=_make_ctx,
            clock=clock,
        )
    # AL-058: 境界は送信の束の前ごとに測り、反復の途中でも残りは送らない（以前は反復の前にだけ測り、
    # 1 反復 = 全 spec を送り切っていた）。AL-122: 境界は送信ごとに測る（束の最初の送信は束の前の
    # 測定）。3 回目の測定（3 本目の送信の前）で停止する（AL-058 では 3 束目の前で、2 束を送った）。
    # AL-069: sent・requests_sent は許可した（実際に送った）数。
    # 代役ラボは ssrf を送らない（おとり無し。問い合わせもしない）。
    assert tlab.boundary_calls == 3
    sendable = [s for s in specs if s.cls != "ssrf"][:2]
    assert tlab.sent == sendable
    assert res.requests_sent == len(sendable)
    assert res.iterations == 0
    assert Reason.BOUNDARY_NOT_VERIFIED in res.stop_reasons


def test_campaign_refuses_when_unattended_disabled() -> None:
    with VulnLab() as lab:
        res = run_active_campaign(
            lab=InProcessTestLab(lab.base_url, lambda: BoundaryStatus.VERIFIED),
            specs=_specs(),
            limits=CampaignLimits(max_iterations=5, max_total_requests=100),
            unattended_enabled=False,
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
            lab=InProcessTestLab(f"http://127.0.0.1:{s.getsockname()[1]}"),
            specs=specs,
            limits=_limits(),
            unattended_enabled=True,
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
            lab=InProcessTestLab(lab.base_url, lambda: BoundaryStatus.VERIFIED),
            specs=_specs(),
            limits=_limits(),
            unattended_enabled=True,
            make_ctx=_make_ctx,
            clock=clock,
        )
    assert res.all_sends_reached and res.sends_unreached == 0 and res.unreached_specs == ()
    assert res.sends_reached > 0 and res.findings


def test_campaign_rejects_lab_without_reach_info() -> None:
    # 所見のリストだけを返す（到達を報告しない）ラボは使わせない。AL-056 では「到達不明」として
    # 数えて全到達とはみなさなかったが、AL-058 では送信上限の検査にも送信の記録が要るため
    # TypeError で止める（全到達とみなさない点は同じで、さらに続けて送らない）。
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    specs = [ProbeSpec("/xss_vuln", "q", "reflected-xss")]

    class ListOnlyLab(InProcessTestLab):
        def run_probes(self, specs, *, may_send):  # type: ignore[no-untyped-def,override]
            self.sent.extend(s for s in specs if may_send(s))
            return run_active_tester(self.base_url, specs)

    with VulnLab() as lab:
        tlab = ListOnlyLab(lab.base_url)
        with pytest.raises(TypeError):
            run_active_campaign(
                lab=tlab,
                specs=specs,
                limits=_limits(),
                unattended_enabled=True,
                make_ctx=_make_ctx,
                clock=clock,
            )
    assert len(tlab.sent) == 1  # 1 束目で止まり、2 反復目は送らない


def test_campaign_result_default_is_not_all_reached() -> None:
    from aegis_adapters.active_campaign import CampaignResult

    assert not CampaignResult().all_sends_reached


# --- AL-069: 軽い停止条件は送信ごと（実際の検査器と合成アプリで） --------------------------------


@pytest.mark.parametrize("k", [1, 4, 13])
def test_campaign_cancel_after_k_real_sends_stops_before_next_send(k: int) -> None:
    clock = (NOW + timedelta(seconds=i) for i in itertools.count()).__next__
    specs = [s for s in _specs() if s.cls != "ssrf"]  # 代役ラボは ssrf を送らない（おとり無し）
    assert len(specs) > 2 * DEFAULT_SENDS_PER_CHECK
    with VulnLab() as app:
        tlab = InProcessTestLab(app.base_url, lambda: BoundaryStatus.VERIFIED)
        res = run_active_campaign(
            lab=tlab,
            specs=specs,
            limits=CampaignLimits(max_iterations=100, max_total_requests=10_000),
            unattended_enabled=True,
            make_ctx=_make_ctx,
            clock=clock,
            cancel=lambda: len(tlab.sent) >= k,
        )
    # k 本送った後の次の送信の前に止まる（束の残りは送らない）。届いた送信だけが記録される。
    assert tlab.sent == specs[:k]
    assert res.requests_sent == k == res.sends_reached and res.sends_unreached == 0
    assert res.stop_reasons == (Reason.CANCEL_REQUESTED,)
    assert {(f.path, f.param, f.cls) for f in res.findings} <= {
        (s.path, s.param, s.cls) for s in specs[:k]
    }
    # AL-122: 送った k 本それぞれの直前に 1 回ずつ測る（束の最初の送信は束の前の測定）。k が束の
    # 切れ目なら、次の束の前の測定のあとの判定で止まる（AL-069 では束の前ごとの 1 + (k-1)//10 回）。
    assert tlab.boundary_calls == k + (1 if k % DEFAULT_SENDS_PER_CHECK == 0 else 0)
