"""AL-003: 対象外・未許可・境界不明の処理が拒否される（T02, T03 の判定部分）。"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from aegis_core.safety import (
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    Reason,
    RunUsage,
    SafetyContext,
    evaluate,
    stop_reasons,
)

pytestmark = pytest.mark.safety

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
ALL_OPS = frozenset(Operation)


def policy(**kw: object) -> PolicySnapshot:
    base: dict[str, object] = {
        "state": PolicyState.VALID,
        "allowed_profile": "fastapi-static-v1",
        "allowed_operations": frozenset({Operation.START_STATIC_SCAN}),
        "expires_at": NOW + timedelta(days=1),
    }
    base.update(kw)
    return PolicySnapshot(**base)  # type: ignore[arg-type]


def ctx(**kw: object) -> SafetyContext:
    base: dict[str, object] = {
        "target_registered": True,
        "owner_attested": True,
        "policy": policy(),
        "requested_profile": "fastapi-static-v1",
        "boundaries": {BoundaryKind.STATIC_CONTAINER: BoundaryStatus.VERIFIED},
        "human_approved": False,
        "now": NOW,
    }
    base.update(kw)
    return SafetyContext(**base)  # type: ignore[arg-type]


def test_baseline_static_scan_allowed() -> None:
    d = evaluate(Operation.START_STATIC_SCAN, ctx())
    assert d.allowed and d.reasons == ()


@pytest.mark.parametrize(
    ("override", "reason"),
    [
        ({"target_registered": False}, Reason.TARGET_NOT_REGISTERED),
        ({"owner_attested": False}, Reason.OWNER_NOT_ATTESTED),
        ({"policy": None}, Reason.POLICY_MISSING),
        ({"policy": policy(state=PolicyState.REVOKED)}, Reason.POLICY_REVOKED),
        ({"policy": policy(state=PolicyState.UNKNOWN)}, Reason.POLICY_UNKNOWN),
        ({"policy": policy(expires_at=NOW)}, Reason.POLICY_EXPIRED),
        ({"policy": policy(expires_at=NOW - timedelta(seconds=1))}, Reason.POLICY_EXPIRED),
        ({"policy": policy(expires_at=None)}, Reason.POLICY_UNKNOWN),
        ({"policy": policy(expires_at=datetime(2027, 1, 1))}, Reason.POLICY_UNKNOWN),
        ({"policy": policy(allowed_operations=frozenset())}, Reason.OPERATION_NOT_PERMITTED),
        ({"requested_profile": "nextjs-static-v1"}, Reason.PROFILE_MISMATCH),
        ({"requested_profile": None}, Reason.PROFILE_MISMATCH),
        ({"policy": policy(allowed_profile=None)}, Reason.PROFILE_MISMATCH),
        ({"boundaries": {}}, Reason.BOUNDARY_NOT_VERIFIED),
        (
            {"boundaries": {BoundaryKind.STATIC_CONTAINER: BoundaryStatus.UNKNOWN}},
            Reason.BOUNDARY_NOT_VERIFIED,
        ),
        (
            {"boundaries": {BoundaryKind.STATIC_CONTAINER: BoundaryStatus.FAILED}},
            Reason.BOUNDARY_NOT_VERIFIED,
        ),
        ({"now": datetime(2026, 11, 30, 12, 0)}, Reason.CLOCK_NOT_UTC),
        ({"now": NOW.astimezone(timezone(timedelta(hours=9)))}, Reason.CLOCK_NOT_UTC),
    ],
)
def test_t02_static_scan_denied(override: dict[str, object], reason: Reason) -> None:
    d = evaluate(Operation.START_STATIC_SCAN, ctx(**override))
    assert not d.allowed
    assert reason in d.reasons
    # 監査記録へ載せられる形で理由が残る
    assert reason.value in d.as_audit_metadata()["reasons"]  # type: ignore[operator]


def test_unknown_operation_denied() -> None:
    d = evaluate("run_arbitrary_command", ctx())
    assert not d.allowed and d.reasons == (Reason.UNKNOWN_OPERATION,)


def test_all_reasons_are_reported() -> None:
    d = evaluate(Operation.START_STATIC_SCAN, ctx(policy=None, target_registered=False))
    assert {Reason.POLICY_MISSING, Reason.TARGET_NOT_REGISTERED} <= set(d.reasons)


@pytest.mark.parametrize("status", [s for s in BoundaryStatus if s is not BoundaryStatus.VERIFIED])
def test_t03_dynamic_scan_requires_verified_vm(status: BoundaryStatus) -> None:
    c = ctx(
        policy=policy(allowed_operations=ALL_OPS),
        boundaries={
            BoundaryKind.STATIC_CONTAINER: BoundaryStatus.VERIFIED,
            BoundaryKind.DYNAMIC_VM: status,
        },
    )
    d = evaluate(Operation.START_DYNAMIC_SCAN, c)
    assert not d.allowed and Reason.BOUNDARY_NOT_VERIFIED in d.reasons


def test_t03_container_boundary_does_not_satisfy_dynamic() -> None:
    c = ctx(policy=policy(allowed_operations=ALL_OPS))
    assert not evaluate(Operation.START_DYNAMIC_SCAN, c).allowed


def test_t03_dynamic_allowed_only_when_vm_verified() -> None:
    c = ctx(
        policy=policy(allowed_operations=ALL_OPS),
        boundaries={BoundaryKind.DYNAMIC_VM: BoundaryStatus.VERIFIED},
    )
    assert evaluate(Operation.START_DYNAMIC_SCAN, c).allowed


def test_t03_dynamic_allowed_with_verified_container_lab() -> None:
    # ADR-024: コンテナラボが VERIFIED なら VM が無くても動的検査を許可する。
    c = ctx(
        policy=policy(allowed_operations=ALL_OPS),
        boundaries={BoundaryKind.DYNAMIC_CONTAINER: BoundaryStatus.VERIFIED},
    )
    assert evaluate(Operation.START_DYNAMIC_SCAN, c).allowed


@pytest.mark.parametrize("status", [s for s in BoundaryStatus if s is not BoundaryStatus.VERIFIED])
def test_t03_unverified_container_lab_does_not_allow_dynamic(status: BoundaryStatus) -> None:
    # コンテナラボの境界が確認できていなければ（静的コンテナだけ VERIFIED でも）拒否する。
    c = ctx(
        policy=policy(allowed_operations=ALL_OPS),
        boundaries={
            BoundaryKind.STATIC_CONTAINER: BoundaryStatus.VERIFIED,
            BoundaryKind.DYNAMIC_CONTAINER: status,
        },
    )
    d = evaluate(Operation.START_DYNAMIC_SCAN, c)
    assert not d.allowed and Reason.BOUNDARY_NOT_VERIFIED in d.reasons


@pytest.mark.parametrize(
    "op",
    [
        Operation.REQUEST_AI_REPAIR,
        Operation.APPLY_REPAIR,
        Operation.VERIFY_REPAIR,
        Operation.PUBLISH_BRANCH,
    ],
)
def test_human_approval_required(op: Operation) -> None:
    p = policy(allowed_operations=ALL_OPS, ai_enabled=True, ai_budget_remaining=Decimal(1))
    d = evaluate(op, ctx(policy=p))
    assert not d.allowed and Reason.HUMAN_APPROVAL_MISSING in d.reasons
    assert evaluate(op, ctx(policy=p, human_approved=True)).allowed


@pytest.mark.parametrize(
    ("pol", "reason"),
    [
        (policy(allowed_operations=ALL_OPS), Reason.AI_DISABLED),  # NFR05 初期無効
        (policy(allowed_operations=ALL_OPS, ai_enabled=True), Reason.BUDGET_UNKNOWN),
        (
            policy(allowed_operations=ALL_OPS, ai_enabled=True, ai_budget_remaining=Decimal(0)),
            Reason.BUDGET_EXHAUSTED,
        ),
    ],
)
def test_ai_repair_denied_without_enablement_or_budget(pol: PolicySnapshot, reason: Reason) -> None:
    d = evaluate(Operation.REQUEST_AI_REPAIR, ctx(policy=pol, human_approved=True))
    assert not d.allowed and reason in d.reasons


def _usage(**kw: object) -> RunUsage:
    base: dict[str, object] = {
        "started_at": NOW - timedelta(minutes=1),
        "log_bytes": 0,
        "ai_cost_spent": Decimal(0),
        "cancel_requested": False,
    }
    base.update(kw)
    return RunUsage(**base)  # type: ignore[arg-type]


def test_running_job_continues_when_all_ok() -> None:
    assert stop_reasons(_usage(), ctx(), Operation.START_STATIC_SCAN) == ()


@pytest.mark.parametrize(
    ("usage_kw", "ctx_kw", "reason"),
    [
        ({"cancel_requested": True}, {}, Reason.CANCEL_REQUESTED),
        ({"started_at": NOW - timedelta(minutes=30)}, {}, Reason.TIMEOUT),
        ({"log_bytes": 50 * 1024 * 1024}, {}, Reason.LOG_LIMIT_EXCEEDED),
        ({}, {"policy": policy(state=PolicyState.REVOKED)}, Reason.POLICY_REVOKED),
        ({}, {"policy": policy(expires_at=NOW)}, Reason.POLICY_EXPIRED),
        (
            {},
            {"boundaries": {BoundaryKind.STATIC_CONTAINER: BoundaryStatus.FAILED}},
            Reason.BOUNDARY_NOT_VERIFIED,
        ),
    ],
)
def test_t17_stop_conditions(
    usage_kw: dict[str, object], ctx_kw: dict[str, object], reason: Reason
) -> None:
    assert reason in stop_reasons(_usage(**usage_kw), ctx(**ctx_kw), Operation.START_STATIC_SCAN)


def test_ai_cost_reaching_budget_stops() -> None:
    p = policy(allowed_operations=ALL_OPS, ai_enabled=True, ai_budget_remaining=Decimal("1.00"))
    c = replace(ctx(policy=p), human_approved=True)
    u = _usage(ai_cost_spent=Decimal("1.00"))
    assert Reason.BUDGET_EXHAUSTED in stop_reasons(u, c, Operation.REQUEST_AI_REPAIR)


def test_naive_clock_in_running_job_stops() -> None:
    u = _usage(started_at=datetime(2026, 11, 30, 11, 59))
    assert Reason.CLOCK_NOT_UTC in stop_reasons(u, ctx(), Operation.START_STATIC_SCAN)
