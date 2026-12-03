"""AL-117 / T17（NFR04・NFR12）: 修正の再検証も実行時間の上限・ポリシーの失効で止める。

止めたら判定（Verification）を記録せず、修正は verified にならない。検査中の run は failed、
まだ始めていない run は blocked（completed にしない）。作業ディレクトリは消す。
合成リポジトリと決定的な検査器だけを使う（tests/integration/test_verify_worker.py の部品）。
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters.base import ScanRequest
from aegis_api.db.models import AuditEvent, Policy, Repair, Run, Verification
from aegis_core.scanning import ScannerResult
from tests.integration.test_verify_worker import (
    FIX,
    ContentScanner,
    Ctx,
    _approve,
    _db,
    _setup,
    _verify,
)

pytestmark = pytest.mark.safety


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


@dataclass
class HookScanner(ContentScanner):
    on_scan: Callable[[], None] | None = None

    def scan(self, request: ScanRequest) -> ScannerResult:
        if self.on_scan is not None:
            self.on_scan()
        return super().scan(request)


def _set_policy(c: Ctx, **values: object) -> None:
    engine, db = _db(c)
    with db:
        pol = db.scalars(select(Policy)).one()
        for k, v in values.items():
            setattr(pol, k, v)
        db.commit()
    engine.dispose()


def _stopped(c: Ctx, response: object, reason: str, code: str) -> None:
    assert getattr(response, "status_code", None) == 422, getattr(response, "text", "")
    body = response.json()  # type: ignore[attr-defined]
    assert body["code"] == "verify_stopped" and reason in body["message"]
    engine, db = _db(c)
    with db:
        repair = db.get(Repair, uuid.UUID(c.repair_id))
        assert repair is not None and repair.status == "approved"  # verified にならない
        assert db.scalars(select(Verification)).all() == []
        runs = list(db.scalars(select(Run).where(Run.idempotency_key.like("verify-%"))))
        assert sorted(r.status for r in runs) == ["blocked", "failed"]
        assert {r.error_code for r in runs} == {code}
        audits = [
            json.loads(a.metadata_redacted)
            for a in db.scalars(select(AuditEvent).where(AuditEvent.action == "repair.verify"))
        ]
        assert any(m.get("stopped") and reason in m["reasons"] for m in audits)
    engine.dispose()
    assert not any(c.h.settings.work_dir.glob("verify-*"))


def test_t17_verify_stops_at_max_runtime(ctx: Ctx) -> None:
    _set_policy(ctx, max_runtime_sec=60)
    seen: list[Path] = []
    scanner = HookScanner(seen=seen, on_scan=lambda: ctx.h.clock.advance(seconds=61))
    ctx.h.client.app.state.verify_scanners = [scanner, ContentScanner(name="second")]  # type: ignore[attr-defined]
    _approve(ctx, FIX)
    r = _verify(ctx)
    assert [p.name for p in seen] == ["base"]  # 候補側・2 つ目の検査器は動かさない
    _stopped(ctx, r, "timeout", "max_runtime_exceeded")


def test_t17_verify_stops_when_policy_expires_mid_run(ctx: Ctx) -> None:
    # 時間の上限ではなく失効で止まることを確かめる（失効は 1 時間後、上限は 1 日）
    _set_policy(ctx, expires_at=ctx.h.clock.now + timedelta(hours=1), max_runtime_sec=86400)
    seen: list[Path] = []
    scanner = HookScanner(seen=seen, on_scan=lambda: ctx.h.clock.advance(hours=2))
    ctx.h.client.app.state.verify_scanners = [scanner]  # type: ignore[attr-defined]
    _approve(ctx, FIX)
    r = _verify(ctx)
    assert [p.name for p in seen] == ["base"]
    _stopped(ctx, r, "policy_expired", "stopped_by_policy")


def test_verify_within_limits_still_verifies(ctx: Ctx) -> None:
    """上限の内側なら従来どおり判定する（止める処理が通常の結果を変えない）。"""

    scanner = HookScanner(on_scan=lambda: ctx.h.clock.advance(seconds=1))
    ctx.h.client.app.state.verify_scanners = [scanner]  # type: ignore[attr-defined]
    _approve(ctx, FIX)
    r = _verify(ctx)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "verified"
