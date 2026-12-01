"""無人キャンペーンの可否判定とリース（AL-037 / T28, T17）。Docker 非依存・純粋。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from aegis_core.campaign import (
    CampaignLimits,
    CampaignProgress,
    CampaignVerdict,
    LeaseError,
    acquire_lease,
    campaign_step,
    release_lease,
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


def _policy() -> PolicySnapshot:
    return PolicySnapshot(
        state=PolicyState.VALID,
        allowed_profile="fastapi-dynamic-v1",
        allowed_operations=frozenset(Operation),
        expires_at=NOW + timedelta(days=1),
    )


def _ctx(boundary: BoundaryStatus = BoundaryStatus.VERIFIED, **kw: object) -> SafetyContext:
    base: dict[str, object] = {
        "target_registered": True,
        "owner_attested": True,
        "policy": _policy(),
        "requested_profile": "fastapi-dynamic-v1",
        "boundaries": {BoundaryKind.DYNAMIC_CONTAINER: boundary},
        "human_approved": False,  # 無人: 承認ゲートに依らない
        "now": NOW,
    }
    base.update(kw)
    return SafetyContext(**base)  # type: ignore[arg-type]


def _progress(**kw: object) -> CampaignProgress:
    base: dict[str, object] = {
        "started_at": NOW,
        "iterations_done": 0,
        "requests_sent": 0,
        "log_bytes": 0,
        "cancel_requested": False,
    }
    base.update(kw)
    return CampaignProgress(**base)  # type: ignore[arg-type]


LIMITS = CampaignLimits(max_iterations=100, max_total_requests=1000)


def test_continues_when_enabled_bounded_and_boundary_verified() -> None:
    d = campaign_step(_progress(), _ctx(), LIMITS, unattended_enabled=True)
    assert d.verdict is CampaignVerdict.CONTINUE and d.reasons == ()


def test_stops_when_unattended_disabled() -> None:
    d = campaign_step(_progress(), _ctx(), LIMITS, unattended_enabled=False)
    assert d.verdict is CampaignVerdict.STOP
    assert Reason.UNATTENDED_DISABLED in d.reasons


@pytest.mark.parametrize("status", [s for s in BoundaryStatus if s is not BoundaryStatus.VERIFIED])
def test_stops_when_boundary_lost(status: BoundaryStatus) -> None:
    # 実行中に隔離境界が失われたら即停止（設定で無効化できない常時強制）。
    d = campaign_step(
        _progress(iterations_done=3), _ctx(boundary=status), LIMITS, unattended_enabled=True
    )
    assert d.verdict is CampaignVerdict.STOP
    assert Reason.BOUNDARY_NOT_VERIFIED in d.reasons


def test_stops_on_cancel_requested() -> None:
    d = campaign_step(_progress(cancel_requested=True), _ctx(), LIMITS, unattended_enabled=True)
    assert d.verdict is CampaignVerdict.STOP and Reason.CANCEL_REQUESTED in d.reasons


def test_stops_on_iteration_and_request_limits() -> None:
    d1 = campaign_step(_progress(iterations_done=100), _ctx(), LIMITS, unattended_enabled=True)
    assert Reason.ITERATION_LIMIT in d1.reasons
    d2 = campaign_step(_progress(requests_sent=1000), _ctx(), LIMITS, unattended_enabled=True)
    assert Reason.REQUEST_LIMIT in d2.reasons


def test_stops_on_timeout() -> None:
    later = NOW + timedelta(seconds=LIMITS.max_runtime_sec + 1)
    d = campaign_step(_progress(), _ctx(now=later), LIMITS, unattended_enabled=True, now=later)
    assert Reason.TIMEOUT in d.reasons


def test_stops_when_policy_expired() -> None:
    expired = PolicySnapshot(
        state=PolicyState.VALID,
        allowed_profile="fastapi-dynamic-v1",
        allowed_operations=frozenset(Operation),
        expires_at=NOW - timedelta(seconds=1),
    )
    d = campaign_step(_progress(), _ctx(policy=expired), LIMITS, unattended_enabled=True)
    assert d.verdict is CampaignVerdict.STOP and Reason.POLICY_EXPIRED in d.reasons


def test_all_stop_reasons_listed_together() -> None:
    d = campaign_step(
        _progress(iterations_done=100, cancel_requested=True),
        _ctx(boundary=BoundaryStatus.FAILED),
        LIMITS,
        unattended_enabled=False,
    )
    assert {
        Reason.UNATTENDED_DISABLED,
        Reason.ITERATION_LIMIT,
        Reason.CANCEL_REQUESTED,
        Reason.BOUNDARY_NOT_VERIFIED,
    } <= set(d.reasons)


# --- リース（二重実行防止） ---


def test_lease_blocks_second_runner_same_target() -> None:
    active = acquire_lease({}, "proj-A", "run-1")
    assert active == {"proj-A": "run-1"}
    with pytest.raises(LeaseError):
        acquire_lease(active, "proj-A", "run-2")


def test_lease_same_key_is_idempotent_and_other_targets_ok() -> None:
    active = acquire_lease({}, "proj-A", "run-1")
    assert acquire_lease(active, "proj-A", "run-1") == active
    both = acquire_lease(active, "proj-B", "run-9")
    assert both == {"proj-A": "run-1", "proj-B": "run-9"}


def test_release_only_own_lease() -> None:
    active = {"proj-A": "run-1"}
    assert release_lease(active, "proj-A", "run-2") == active  # 別キーは解放しない
    assert release_lease(active, "proj-A", "run-1") == {}
