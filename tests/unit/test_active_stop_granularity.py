"""AL-069: 軽い停止条件は送信ごとに確かめる。AL-122: 隔離境界の再測定も送信ごと。

AL-058 の時点では、停止条件（境界の再測定・送信上限・停止要求・時間・ポリシー失効・リース）を
送信の束（既定 10 件）の前ごとにだけ確かめていた。状態が変わってから、その束の残りは送られた
（実測: 13 本目の送信中に停止要求 → 20 本送信。4 本目の送信中にリース喪失 → 10 本送信）。

AL-069 で、コンテナを起動しない軽い判定（送信上限・停止要求・時間・ポリシー失効・リース）を、
ラボが各送信の直前に呼ぶ `may_send(spec)` で行うようにした。境界の再測定は束ごとのままで、境界を
失ってから高々 1 束（既定 10 本）を送れた（AL-101 G3-F2）。AL-122 で境界も送信ごとに測る
（束の最初の送信は束の前の測定、2 本目以降は各送信の直前の測定）。以前の
`test_boundary_remeasured_per_batch_while_cheap_checks_run_per_send` と
`test_boundary_lost_right_after_measurement_bounded_by_batch_size`（喪失後に 9 本送れることを
固定していた）は、送信ごとの測定と喪失後 0 本を確かめる試験に置き換えた。
ここではネットワークを使わない代役のラボで確かめる。
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import pytest

from aegis_adapters.active_campaign import run_active_campaign
from aegis_adapters.active_lab import LabContractError, checked_run
from aegis_adapters.active_tester import ActiveFinding, ActiveRunResult, ProbeSend, ProbeSpec
from aegis_core.campaign import DEFAULT_SENDS_PER_CHECK, CampaignLimits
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

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
POLICY_EXPIRES = NOW + timedelta(hours=1)
BIG = CampaignLimits(max_iterations=10, max_total_requests=10_000, max_runtime_sec=10**6)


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
class GatedLab:
    """送らずに数えるラボ。各送信の直前に may_send(spec) を問い、偽なら残りを送らない。

    after_send(n) は n 本目を送った直後に呼ぶ（送信の途中での状態変化を模す）。
    reach / find で送信ごとの到達と所見を決める（AL-056 の記録の整合を確かめるため）。
    """

    boundary: Callable[[], BoundaryStatus] = lambda: BoundaryStatus.VERIFIED
    after_send: Callable[[int], None] = lambda _n: None
    reach: Callable[[ProbeSpec], bool] = lambda _s: True
    find: Callable[[ProbeSpec], bool] = lambda _s: False
    sent: list[ProbeSpec] = field(default_factory=list)
    batches: list[int] = field(default_factory=list)
    gate_calls: int = 0
    boundary_calls: int = 0
    boundary_calls_at_send: list[int] = field(default_factory=list)

    def boundary_status(self) -> BoundaryStatus:
        self.boundary_calls += 1
        return self.boundary()

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        self.batches.append(len(specs))
        sends: list[ProbeSend] = []
        findings: list[ActiveFinding] = []
        for s in specs:
            self.gate_calls += 1
            if not may_send(s):
                break
            self.sent.append(s)
            self.boundary_calls_at_send.append(self.boundary_calls)
            reached = self.reach(s)
            sends.append(ProbeSend(s, reached))
            if reached and self.find(s):
                findings.append(ActiveFinding(s.path, s.param, s.cls, "fixed-oracle"))
            self.after_send(len(self.sent))
        return ActiveRunResult(findings=tuple(findings), sends=tuple(sends))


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


class _Clock:
    """after_send で進める時計（送信の途中で時間・ポリシーの期限に達するのを模す）。"""

    def __init__(self) -> None:
        self.t = NOW

    def __call__(self) -> datetime:
        return self.t


# --- 停止要求: k 本目を送った直後に要求 → ちょうど k 本 -----------------------------------------


@pytest.mark.parametrize("k", [1, 3, 9, 10, 11, 19, 25, 37])
def test_cancel_after_send_k_sends_exactly_k(k: int) -> None:
    flag = {"cancel": False}

    def after_send(n: int) -> None:
        if n == k:
            flag["cancel"] = True

    lab = GatedLab(after_send=after_send)
    res = _run(lab, _specs(100), BIG, cancel=lambda: flag["cancel"])
    assert len(lab.sent) == k
    assert res.requests_sent == k == res.sends_reached
    assert res.stop_reasons == (Reason.CANCEL_REQUESTED,)
    # 束の途中なら次の送信の前（may_send）で、束の切れ目なら次の束の判定で止まる。
    assert lab.gate_calls == (k if k % DEFAULT_SENDS_PER_CHECK == 0 else k + 1)


def test_lease_lost_mid_batch_stops_before_next_send() -> None:
    held = {"v": True}

    def after_send(n: int) -> None:
        if n == 3:
            held["v"] = False

    lab = GatedLab(after_send=after_send)
    res = _run(lab, _specs(100), BIG, lease_held=lambda: held["v"])
    assert len(lab.sent) == 3 == res.requests_sent
    assert Reason.CAMPAIGN_LEASE_HELD in res.stop_reasons
    # AL-122: 送った 3 本それぞれの直前に 1 回ずつ測った。4 本目の前は軽い判定で止まり、測らない。
    assert lab.boundary_calls == 3


def test_time_limit_mid_batch_stops_before_next_send() -> None:
    # 1 本送るごとに 7 秒進む。時間上限 60 秒 → 9 本送った時点（63 秒）で、10 本目の前に止まる。
    clock = _Clock()

    def after_send(_n: int) -> None:
        clock.t += timedelta(seconds=7)

    lab = GatedLab(after_send=after_send)
    res = _run(
        lab,
        _specs(100),
        CampaignLimits(max_iterations=10, max_total_requests=10_000, max_runtime_sec=60),
        clock=clock,
    )
    assert len(lab.sent) == 9 == res.requests_sent
    assert Reason.TIMEOUT in res.stop_reasons
    # AL-122: 境界は送った 9 本それぞれの直前に 1 回ずつ（束の最初は束の前の測定）。
    assert lab.batches == [DEFAULT_SENDS_PER_CHECK] and lab.boundary_calls == 9


def test_policy_expiry_mid_batch_stops_before_next_send() -> None:
    # 1 本送るごとに 7 分進む。ポリシーの期限 60 分 → 9 本（63 分）で、10 本目の前に止まる。
    clock = _Clock()

    def after_send(_n: int) -> None:
        clock.t += timedelta(minutes=7)

    lab = GatedLab(after_send=after_send)
    res = _run(lab, _specs(100), BIG, clock=clock)
    assert len(lab.sent) == 9 == res.requests_sent
    assert Reason.POLICY_EXPIRED in res.stop_reasons
    assert lab.boundary_calls == 9  # AL-122: 送った 9 本それぞれの直前に 1 回ずつ


# --- 送信上限は厳密（送信ごとの判定でも束の切り方でも） -----------------------------------------


@pytest.mark.parametrize(
    ("n_specs", "limit", "per_check"),
    [(500, 1, 10), (500, 7, 10), (37, 100, 4), (128, 129, 25), (1, 5, 1), (50, 50, 10)],
)
def test_request_limit_is_strict(n_specs: int, limit: int, per_check: int) -> None:
    lab = GatedLab()
    res = _run(
        lab,
        _specs(n_specs),
        CampaignLimits(max_iterations=1000, max_total_requests=limit, sends_per_check=per_check),
    )
    assert len(lab.sent) == res.requests_sent == limit
    assert Reason.REQUEST_LIMIT in res.stop_reasons


def test_lab_cannot_send_more_than_the_batch_by_asking_again() -> None:
    # 渡した束を超えて may_send を問い続けるラボ。束の数を超える許可は出さず、束に無い送信の
    # 問い合わせは契約違反。
    class Greedy(GatedLab):
        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            granted = [s for s in list(specs) * 3 if may_send(s)]
            self.sent.extend(granted)
            return ActiveRunResult(findings=(), sends=tuple(ProbeSend(s, True) for s in granted))

    lab = Greedy()
    with pytest.raises(LabContractError):
        _run(lab, _specs(3), CampaignLimits(max_iterations=1, max_total_requests=2))
    assert len(lab.sent) == 0  # 例外で結果を捨てる前にも、許可は束の数（2）を超えていない


# --- 境界の再測定は送信ごと（AL-122。以前は束ごと） -----------------------------------------


def test_boundary_measured_before_every_send_while_containers_are_batched() -> None:
    lab = GatedLab()
    res = _run(lab, _specs(35), CampaignLimits(max_iterations=2, max_total_requests=10_000))
    # 35 spec = 4 束/反復 × 2 反復 = 8 束（検査器のコンテナは束ごとに 1 つのまま）。
    assert len(lab.batches) == 8 and lab.gate_calls == 70 == len(lab.sent)
    # 測定は各送信の前に 1 回（束の最初の送信は束の前の測定）+ 最後の停止判定の 1 回。
    assert lab.boundary_calls == 71 == res.boundary_checks
    # n 本目の送信の直前までに、ちょうど n 回測っている（2 本の送信の間に必ず測定がある）。
    assert lab.boundary_calls_at_send == list(range(1, 71))


@pytest.mark.parametrize("n", [1, 2, DEFAULT_SENDS_PER_CHECK, DEFAULT_SENDS_PER_CHECK + 1, 37])
def test_boundary_lost_right_after_a_send_stops_before_the_next_send(n: int) -> None:
    # n 本目を送った直後に境界を失う（束の途中・束の切れ目のどちらでも）。以前（AL-069）は束の
    # 前にしか測らず、失ってから高々 1 束（sends_per_check 本）を送れた（AL-101 G3-F2）。
    state = {"lost": False}

    def after_send(k: int) -> None:
        if k == n:
            state["lost"] = True

    lab = GatedLab(
        boundary=lambda: BoundaryStatus.FAILED if state["lost"] else BoundaryStatus.VERIFIED,
        after_send=after_send,
    )
    res = _run(lab, _specs(100), BIG)
    assert len(lab.sent) == n == res.requests_sent  # 失った後は 1 本も送らない
    assert res.stop_reasons == (Reason.BOUNDARY_NOT_VERIFIED,)
    assert lab.boundary_calls == n + 1  # 送った n 本の前に 1 回ずつ + 失ったことを測った 1 回


def test_lying_make_ctx_cannot_override_the_measured_boundary() -> None:
    # AL-101 G3-F1: 呼び出し側の文脈が境界を VERIFIED と書いても、ラボで測った値で判定する。
    # 修正前は make_ctx が測った値を無視すると、FAILED のラボから全件送れた（実測 3/3）。
    def lying_ctx(_boundary: BoundaryStatus, now: datetime) -> SafetyContext:
        return _ctx(BoundaryStatus.VERIFIED, now)

    for measured in (BoundaryStatus.FAILED, BoundaryStatus.UNVERIFIED, BoundaryStatus.UNKNOWN):
        lab = GatedLab(boundary=lambda m=measured: m)  # type: ignore[misc]
        res = run_active_campaign(
            lab=lab,
            specs=_specs(3),
            limits=CampaignLimits(max_iterations=1, max_total_requests=10),
            unattended_enabled=True,
            make_ctx=lying_ctx,
            clock=lambda: NOW,
        )
        assert lab.sent == [] and lab.gate_calls == 0
        assert Reason.BOUNDARY_NOT_VERIFIED in res.stop_reasons


def test_lying_make_ctx_cannot_add_another_verified_boundary_kind() -> None:
    # 文脈に VM の境界（VERIFIED）を足しても、送るラボの測った値（FAILED）で止まる。
    from dataclasses import replace

    def vm_ctx(boundary: BoundaryStatus, now: datetime) -> SafetyContext:
        ctx = _ctx(boundary, now)
        extra = {BoundaryKind.DYNAMIC_VM: BoundaryStatus.VERIFIED}
        return replace(ctx, boundaries={**ctx.boundaries, **extra})

    lab = GatedLab(boundary=lambda: BoundaryStatus.FAILED)
    res = run_active_campaign(
        lab=lab,
        specs=_specs(3),
        limits=CampaignLimits(max_iterations=1, max_total_requests=10),
        unattended_enabled=True,
        make_ctx=vm_ctx,
        clock=lambda: NOW,
    )
    assert lab.sent == [] and Reason.BOUNDARY_NOT_VERIFIED in res.stop_reasons


def test_boundary_lost_mid_batch_with_lying_make_ctx_still_stops() -> None:
    # 束の途中で失い、make_ctx が常に VERIFIED と書いても、次の送信の前に止まる。
    state = {"lost": False}

    def after_send(k: int) -> None:
        if k == 4:
            state["lost"] = True

    def lying_ctx(_boundary: BoundaryStatus, now: datetime) -> SafetyContext:
        return _ctx(BoundaryStatus.VERIFIED, now)

    lab = GatedLab(
        boundary=lambda: BoundaryStatus.FAILED if state["lost"] else BoundaryStatus.VERIFIED,
        after_send=after_send,
    )
    res = run_active_campaign(
        lab=lab,
        specs=_specs(20),
        limits=BIG,
        unattended_enabled=True,
        make_ctx=lying_ctx,
        clock=lambda: NOW,
    )
    assert len(lab.sent) == 4 and Reason.BOUNDARY_NOT_VERIFIED in res.stop_reasons


# --- 途中で止めた束の記録（AL-056 の到達・所見）が正しい ------------------------------------------


def test_records_only_sends_that_happened_when_stopped_mid_batch() -> None:
    specs = _specs(10)
    flag = {"cancel": False}

    def after_send(n: int) -> None:
        if n == 5:
            flag["cancel"] = True

    lab = GatedLab(
        after_send=after_send,
        reach=lambda s: s not in (specs[1], specs[3], specs[7]),  # 届かない送信（7 は送らない）
        find=lambda s: s in (specs[2], specs[8]),  # 所見（8 は送らない）
    )
    res = _run(lab, specs, BIG, cancel=lambda: flag["cancel"])
    assert len(lab.sent) == 5 == res.requests_sent
    assert res.sends_reached + res.sends_unreached == 5
    assert res.sends_unreached == 2 and res.unreached_specs == (specs[1], specs[3])
    assert [(f.path, f.cls) for f in res.findings] == [(specs[2].path, specs[2].cls)]
    assert not res.all_sends_reached
    assert res.iterations == 0  # 反復の途中で止まった


# --- ラボの契約（checked_run）: 許可していない送信は受け付けない ---------------------------------


def test_lab_ignoring_the_gate_is_rejected() -> None:
    class IgnoresGate(GatedLab):
        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            self.sent.extend(specs)  # 問わずに全部送る
            return ActiveRunResult(findings=(), sends=tuple(ProbeSend(s, True) for s in specs))

    with pytest.raises(LabContractError):
        _run(IgnoresGate(), _specs(3), CampaignLimits(max_iterations=1, max_total_requests=10))


def test_lab_asking_for_spec_outside_the_batch_is_rejected() -> None:
    class Outsider(GatedLab):
        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            may_send(ProbeSpec("/elsewhere", "q", "reflected-xss"))
            raise AssertionError("must not get here")

    with pytest.raises(LabContractError):
        _run(Outsider(), _specs(3), CampaignLimits(max_iterations=1, max_total_requests=10))


def test_lab_reporting_a_denied_send_is_rejected() -> None:
    # 拒否された送信を「送った」と報告するラボ（拒否を無視して送った）。
    class SendsAfterDenial(GatedLab):
        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            sends = [ProbeSend(s, True) for s in specs if may_send(s) or True]
            return ActiveRunResult(findings=(), sends=tuple(sends))

    flag = {"n": 0}

    def cancel() -> bool:
        flag["n"] += 1
        return flag["n"] > 3  # 開始・束の判定・1 本目の判定の後は停止要求

    with pytest.raises(LabContractError):
        _run(SendsAfterDenial(), _specs(5), BIG, cancel=cancel)


def test_gate_stays_closed_after_a_denial() -> None:
    answers: list[bool] = []
    flips = iter([True, False, True, True])

    class AsksAfterDenial(GatedLab):
        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            answers.extend(may_send(s) for s in specs)
            return ActiveRunResult(findings=(), sends=(ProbeSend(specs[0], True),))

    checked_run(AsksAfterDenial(), _specs(4), lambda _s: next(flips))
    # 2 本目で一度拒否したら、上流がまた許しても以後は許可しない。
    assert answers == [True, False, False, False]


def test_checked_run_without_upstream_gate_still_bounds_sends() -> None:
    # 再検証など上流の判定が無い呼び出しでも、許可は渡した spec の範囲に限る。
    class Twice(GatedLab):
        def run_probes(
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            ok = [s for s in specs if may_send(s)]
            again = [s for s in specs if may_send(s)]
            return ActiveRunResult(findings=(), sends=tuple(ProbeSend(s, True) for s in ok + again))

    with pytest.raises(LabContractError):
        checked_run(Twice(), _specs(2))
