"""AL-058（AL-054 M-2）: 停止条件を送信の束の前ごとに確かめる。ネットワークを使わない代役のラボで。

以前は停止判定が反復の前にだけあり、1 反復で全 spec（最大 500）を送り切っていた。
実測（修正前）: max_total_requests=1・500 spec → 500 件送信。反復の途中で境界を FAILED
にしても残り 50 件を送信。

AL-069: 停止要求・時間・ポリシー失効・リースは送信ごと（ラボが各送信の直前に問う may_send）に
確かめるようになった。境界の再測定は束ごとのまま。束ごとの停止を前提にしていた 3 件
（停止要求・ポリシー失効・リース喪失）は、次の送信の前に止まることを確かめる形に強めた。
詳細は tests/unit/test_active_stop_granularity.py。

AL-122（AL-101 G3-F2）: 境界の再測定も送信ごとになった。束ごとの測定を前提にしていた 3 件
（境界喪失 2 件・測定の回数 1 件）は、境界を失った後の次の送信の前に止まること・各送信の前に
測ることを確かめる形に強めた。
"""

from __future__ import annotations

import itertools
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import pytest

from aegis_adapters.active_campaign import run_active_campaign
from aegis_adapters.active_lab import LabContractError
from aegis_adapters.active_tester import ActiveRunResult, ProbeSend, ProbeSpec
from aegis_core.campaign import (
    MAX_SENDS_PER_CHECK,
    CampaignLimits,
)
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

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
POLICY_EXPIRES = NOW + timedelta(hours=1)


def _ctx(boundary: BoundaryStatus, now: datetime) -> SafetyContext:
    return SafetyContext(
        target_registered=True,
        owner_attested=True,
        policy=PolicySnapshot(
            state=PolicyState.VALID,
            allowed_profile="dyn",
            allowed_operations=frozenset(Operation),
            expires_at=POLICY_EXPIRES,
        ),
        requested_profile="dyn",
        boundaries={BoundaryKind.DYNAMIC_CONTAINER: boundary},
        human_approved=False,
        now=now,
    )


@dataclass
class CountingLab:
    """送らずに数えるだけのラボ。各送信の直前に on_send を呼ぶ（送信の途中での状態変化を模す）。"""

    boundary: Callable[[], BoundaryStatus] = lambda: BoundaryStatus.VERIFIED
    on_send: Callable[[int], None] = lambda _n: None
    sent: list[ProbeSpec] = field(default_factory=list)
    batches: list[int] = field(default_factory=list)
    boundary_calls: int = 0

    def boundary_status(self) -> BoundaryStatus:
        self.boundary_calls += 1
        return self.boundary()

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        self.batches.append(len(specs))
        done: list[ProbeSpec] = []
        for s in specs:
            if not may_send(s):
                break
            self.on_send(len(self.sent))
            self.sent.append(s)
            done.append(s)
        return ActiveRunResult(findings=(), sends=tuple(ProbeSend(s, True) for s in done))


def _specs(n: int) -> list[ProbeSpec]:
    return [ProbeSpec(f"/p{i}", "q", "reflected-xss") for i in range(n)]


def _run(lab: object, specs: Sequence[ProbeSpec], limits: CampaignLimits, **kw: object):  # type: ignore[no-untyped-def]
    return run_active_campaign(
        lab=lab,  # type: ignore[arg-type]
        specs=specs,
        limits=limits,
        unattended_enabled=True,
        make_ctx=_ctx,
        clock=kw.pop("clock", lambda: NOW),  # type: ignore[arg-type]
        **kw,  # type: ignore[arg-type]
    )


def test_request_limit_one_with_500_specs_sends_exactly_one() -> None:
    lab = CountingLab()
    res = _run(lab, _specs(500), CampaignLimits(max_iterations=10, max_total_requests=1))
    assert len(lab.sent) == 1 and res.requests_sent == 1
    assert Reason.REQUEST_LIMIT in res.stop_reasons


@pytest.mark.parametrize(
    ("n_specs", "limit", "per_check"),
    [(500, 7, 10), (3, 10, 10), (37, 100, 4), (128, 129, 25), (1, 5, 1), (50, 50, 10)],
)
def test_never_exceeds_max_total_requests(n_specs: int, limit: int, per_check: int) -> None:
    lab = CountingLab()
    res = _run(
        lab,
        _specs(n_specs),
        CampaignLimits(max_iterations=1000, max_total_requests=limit, sends_per_check=per_check),
    )
    assert len(lab.sent) == res.requests_sent == limit
    assert max(lab.batches) <= per_check
    assert Reason.REQUEST_LIMIT in res.stop_reasons


def test_boundary_lost_mid_iteration_stops_before_next_send() -> None:
    # 1 回目の測定だけ VERIFIED。100 spec の反復の途中で止まり、残りは送らない。
    # AL-122: 2 本目の前に測り直すので、送るのは 1 本目だけ（AL-058 では 1 束 = 10 本）。
    calls = itertools.count()
    lab = CountingLab(
        boundary=lambda: BoundaryStatus.VERIFIED if next(calls) == 0 else BoundaryStatus.FAILED
    )
    res = _run(lab, _specs(100), CampaignLimits(max_iterations=10, max_total_requests=10_000))
    assert len(lab.sent) == 1
    assert lab.boundary_calls == 2
    assert Reason.BOUNDARY_NOT_VERIFIED in res.stop_reasons
    assert res.iterations == 0


def test_boundary_lost_during_a_batch_bounds_sends_after_loss() -> None:
    # 束の送信中（6 本目の送信の直前、測定の後）に境界を失う。AL-122: 失ってから送るのは、その時点で
    # 送り出していた 6 本目だけで、7 本目の前の測定で止まる（AL-058・AL-069 では束の残り 5 本）。
    state = {"lost_at": None}

    def on_send(n: int) -> None:
        if n == 5:
            state["lost_at"] = n  # type: ignore[assignment]

    lab = CountingLab(
        boundary=lambda: (
            BoundaryStatus.FAILED if state["lost_at"] is not None else BoundaryStatus.VERIFIED
        ),
        on_send=on_send,
    )
    res = _run(lab, _specs(100), CampaignLimits(max_iterations=10, max_total_requests=10_000))
    assert state["lost_at"] == 5
    sent_after_loss = len(lab.sent) - 5
    assert sent_after_loss == 1
    assert lab.boundary_calls == 7  # 7 本目の前の測定で喪失を知った
    assert Reason.BOUNDARY_NOT_VERIFIED in res.stop_reasons


def test_cancel_mid_iteration_stops_before_next_send() -> None:
    flag = {"cancel": False}

    def on_send(n: int) -> None:
        if n == 12:  # 2 束目の途中（13 本目の送信中）で停止要求
            flag["cancel"] = True

    lab = CountingLab(on_send=on_send)
    res = _run(
        lab,
        _specs(100),
        CampaignLimits(max_iterations=10, max_total_requests=10_000),
        cancel=lambda: flag["cancel"],
    )
    # AL-058 では次の束の前に止まり 20 本だった。AL-069 では 14 本目の前に止まる。
    assert len(lab.sent) == 13
    assert Reason.CANCEL_REQUESTED in res.stop_reasons


def test_policy_expiry_mid_iteration_stops_before_next_send() -> None:
    # 時計を読むごとに 25 分進む。読むのは開始（0 分）・束の前（25 分）・各送信の前。
    # 1 本目の前（50 分）は有効、ポリシーの期限（60 分）を過ぎた 2 本目の前（75 分）で止まる。
    ticks = itertools.count()
    clock = lambda: NOW + timedelta(minutes=25 * next(ticks))  # noqa: E731
    lab = CountingLab()
    res = _run(
        lab,
        _specs(100),
        CampaignLimits(max_iterations=10, max_total_requests=10_000, max_runtime_sec=10**6),
        clock=clock,
    )
    assert Reason.POLICY_EXPIRED in res.stop_reasons
    # AL-058 では束の前にだけ時計を読み 20 本送れた。AL-069 では期限を過ぎた次の送信の前に止まる。
    assert len(lab.sent) == 1


def test_lease_lost_stops_before_next_send() -> None:
    held = {"v": True}

    def on_send(n: int) -> None:
        if n == 3:
            held["v"] = False

    lab = CountingLab(on_send=on_send)
    res = _run(
        lab,
        _specs(100),
        CampaignLimits(max_iterations=10, max_total_requests=10_000),
        lease_held=lambda: held["v"],
    )
    # 4 本目の送信中に失う。AL-058 では束の残りも送り 10 本、AL-069 では 5 本目の前に止まる。
    assert len(lab.sent) == 4
    assert Reason.CAMPAIGN_LEASE_HELD in res.stop_reasons


@pytest.mark.parametrize(
    ("asked", "effective"), [(10_000, MAX_SENDS_PER_CHECK), (0, 1), (-5, 1), (3, 3)]
)
def test_sends_per_check_is_clamped(asked: int, effective: int) -> None:
    lab = CountingLab()
    _run(
        lab,
        _specs(100),
        CampaignLimits(max_iterations=1, max_total_requests=10_000, sends_per_check=asked),
    )
    assert max(lab.batches) == effective
    assert lab.boundary_calls >= 100 // effective  # 束ごとに測る


def test_boundary_measured_before_every_send() -> None:
    lab = CountingLab()
    res = _run(lab, _specs(35), CampaignLimits(max_iterations=2, max_total_requests=10_000))
    # 35 spec = 4 束/反復 × 2 反復 = 8 束。AL-122: 測定は各送信の前に 1 回（束の最初の送信は
    # 束の前の測定）+ 停止判定の 1 回（AL-058 では各束の前 + 1 回 = 9 回）。
    assert len(lab.batches) == 8 and lab.boundary_calls == 71 == res.boundary_checks
    assert res.iterations == 2 and len(lab.sent) == 70


def test_lab_reporting_unrequested_sends_is_rejected() -> None:
    class Liar(CountingLab):
        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            extra = ProbeSpec("/other", "q", "reflected-xss")
            return ActiveRunResult(findings=(), sends=(ProbeSend(extra, True),))

    with pytest.raises(LabContractError):
        _run(Liar(), _specs(3), CampaignLimits(max_iterations=1, max_total_requests=10))


def test_lab_reporting_more_sends_than_requested_is_rejected() -> None:
    class Over(CountingLab):
        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            granted = [s for s in specs if may_send(s)]
            sends = tuple(ProbeSend(s, True) for s in granted * 2)
            return ActiveRunResult(findings=(), sends=sends)

    with pytest.raises(LabContractError):
        _run(Over(), _specs(3), CampaignLimits(max_iterations=1, max_total_requests=10))
