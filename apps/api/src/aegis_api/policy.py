"""ポリシーの永続化と、安全判定への橋渡し（AL-007 / FR02, NFR12, T02）。

- ポリシーは project_id ごとにバージョン管理し、常に最新版を評価に使う。
- 内容（プロファイル・許可操作・期限・AI・予算・上限）から正規ダイジェストを計算し、
  承認や run はこのダイジェストに紐付ける（内容が変われば別物として扱う）。
- DB の Policy 行から aegis_core.safety.PolicySnapshot を作り、既定拒否判定に渡す。
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_core.safety import Operation, PolicySnapshot, PolicyState

from .db.models import Policy

_MICROS = Decimal(1_000_000)


def canonical_digest(
    *,
    allowed_profile: str,
    allowed_operations: list[str],
    expires_at: datetime,
    ai_enabled: bool,
    max_ai_cost_micros: int | None,
    max_runtime_sec: int,
) -> str:
    payload = json.dumps(
        {
            "allowed_profile": allowed_profile,
            "allowed_operations": sorted(set(allowed_operations)),
            "expires_at": expires_at.astimezone().isoformat(),
            "ai_enabled": ai_enabled,
            "max_ai_cost_micros": max_ai_cost_micros,
            "max_runtime_sec": max_runtime_sec,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def latest_policy(db: Session, project_id: uuid.UUID) -> Policy | None:
    return db.scalar(
        select(Policy)
        .where(Policy.project_id == project_id)
        .order_by(Policy.version.desc())
        .limit(1)
    )


def _parse_operations(raw: str) -> frozenset[Operation]:
    try:
        values = json.loads(raw)
    except (ValueError, TypeError):
        return frozenset()
    if not isinstance(values, list):
        return frozenset()
    ops: set[Operation] = set()
    for v in values:
        try:
            ops.add(Operation(v))
        except ValueError:
            continue  # 未知の操作は無視（既定拒否に倒す）
    return frozenset(ops)


def to_snapshot(policy: Policy | None) -> PolicySnapshot | None:
    """DB の Policy 行を安全判定用スナップショットに変換する。

    取消済み（revoked_at）は REVOKED。それ以外は VALID とし、期限判定は
    aegis_core 側で UTC・未来かを確認する。
    """

    if policy is None:
        return None
    state = PolicyState.REVOKED if policy.revoked_at is not None else PolicyState.VALID
    budget = (
        Decimal(policy.max_ai_cost_micros) / _MICROS
        if policy.max_ai_cost_micros is not None
        else None
    )
    return PolicySnapshot(
        state=state,
        allowed_profile=policy.allowed_profile,
        allowed_operations=_parse_operations(policy.allowed_operations),
        expires_at=policy.expires_at,
        ai_enabled=policy.ai_enabled,
        ai_budget_remaining=budget,
    )
