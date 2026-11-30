"""監査記録（NFR07）。状態更新と同じセッション・トランザクションで呼ぶ。"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime

from sqlalchemy.orm import Session

from aegis_core.redaction import redact
from aegis_core.states import AuditOutcome

from .models import AuditEvent

Scalar = str | int | bool | None
_MAX_METADATA_BYTES = 8 * 1024


def _check(value: object) -> None:
    if isinstance(value, list):
        for v in value:
            _check(v)
        return
    if not isinstance(value, str | int | bool) and value is not None:
        raise TypeError("audit metadata accepts only scalars and lists of scalars")


def record_audit(
    session: Session,
    *,
    actor: str,
    action: str,
    entity_type: str,
    entity_id: str | None,
    outcome: AuditOutcome,
    at: datetime,
    metadata: Mapping[str, Scalar | list[Scalar]] | None = None,
) -> AuditEvent:
    """監査イベントを追加する（commit は呼び出し側。状態更新と同時に確定させる）。

    metadata は秘密情報を含まないマスク済みの値のみ渡すこと。共通マスク処理は AL-010 で
    ここに組み込む。
    """

    meta = dict(metadata or {})
    for v in meta.values():
        _check(v)
    # AL-010: 監査に載せる前に共通マスクを適用（FR06/NFR06）
    safe = redact(meta)
    encoded = json.dumps(safe, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > _MAX_METADATA_BYTES:
        raise ValueError("audit metadata too large")
    event = AuditEvent(
        actor=actor,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        outcome=outcome.value,
        timestamp=at,
        metadata_redacted=encoded,
    )
    session.add(event)
    return event
