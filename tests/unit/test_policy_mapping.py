"""AL-007: DB ポリシー → 安全判定スナップショットの変換と正規ダイジェスト。"""

import json
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from aegis_api.db.models import Policy
from aegis_api.policy import canonical_digest, to_snapshot
from aegis_core.safety import Operation, PolicyState

# AL-067: 失効したポリシー・未知の操作・壊れた操作一覧を許可にしない（既定拒否）ことは安全上の約束。
pytestmark = pytest.mark.safety

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


def _policy(**kw: object) -> Policy:
    base: dict[str, object] = {
        "project_id": uuid.uuid4(),
        "version": 1,
        "allowed_profile": "fastapi-static-v1",
        "allowed_operations": json.dumps(["start_static_scan"]),
        "expires_at": NOW + timedelta(days=1),
        "ai_enabled": False,
        "max_ai_cost_micros": None,
        "max_runtime_sec": 1800,
        "digest": "a" * 64,
        "created_at": NOW,
    }
    base.update(kw)
    return Policy(**base)


def test_none_maps_to_none() -> None:
    assert to_snapshot(None) is None


def test_valid_policy_maps_operations_and_budget() -> None:
    snap = to_snapshot(
        _policy(
            allowed_operations=json.dumps(["start_static_scan", "request_ai_repair"]),
            ai_enabled=True,
            max_ai_cost_micros=2_500_000,
        )
    )
    assert snap is not None
    assert snap.state is PolicyState.VALID
    assert snap.allowed_operations == frozenset(
        {Operation.START_STATIC_SCAN, Operation.REQUEST_AI_REPAIR}
    )
    assert snap.ai_budget_remaining == Decimal("2.5")


def test_revoked_policy_maps_to_revoked() -> None:
    snap = to_snapshot(_policy(revoked_at=NOW))
    assert snap is not None and snap.state is PolicyState.REVOKED


def test_unknown_operation_is_dropped() -> None:
    snap = to_snapshot(_policy(allowed_operations=json.dumps(["start_static_scan", "nope"])))
    assert snap is not None and snap.allowed_operations == frozenset({Operation.START_STATIC_SCAN})


@pytest.mark.parametrize("raw", ["not json", "{}", "123", "null"])
def test_malformed_operations_deny_all(raw: str) -> None:
    snap = to_snapshot(_policy(allowed_operations=raw))
    assert snap is not None and snap.allowed_operations == frozenset()


def test_digest_is_order_independent_but_content_sensitive() -> None:
    kw = {
        "allowed_profile": "p",
        "expires_at": NOW,
        "ai_enabled": False,
        "max_ai_cost_micros": None,
        "max_runtime_sec": 1800,
    }
    d1 = canonical_digest(allowed_operations=["a", "b"], **kw)  # type: ignore[arg-type]
    d2 = canonical_digest(allowed_operations=["b", "a", "a"], **kw)  # type: ignore[arg-type]
    d3 = canonical_digest(allowed_operations=["a"], **kw)  # type: ignore[arg-type]
    assert d1 == d2 != d3 and len(d1) == 64
