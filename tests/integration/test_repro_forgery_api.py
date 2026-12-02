"""AL-072 / ADR-026: 偽装の差分の承認拒否（T11-O1）と、判定の根拠の記録・表示（T11-O3）。

- AL-071 の実験 E1 の本文（A1・A2）を足す差分は、承認 API で 422 `test_weakening`、監査は denied。
- 再検証の判定と監査（`repair.verify`）に、テストの結果の根拠（`test_basis`）を残し、
  確認結果の API が根拠と平易な注記を返す。テストを使わなかった確認では注記を出さない。
合成リポジトリと決定的な代役（検査器・テスト実行器）だけを使う。
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_api.db.models import AuditEvent
from aegis_core.explanations import FORBIDDEN_TERMS
from aegis_core.safety import BoundaryStatus
from tests.forgery_support import ATTACKS, diff_replacing
from tests.integration.test_verify_worker import FIX, Ctx, _approve, _db, _setup, _verify
from tests.integration.test_verify_worker_repro import REPRO_FILES, SuiteFakeRunner, _use

pytestmark = pytest.mark.safety


@pytest.fixture
def ctx(tmp_path: Path):  # type: ignore[no-untyped-def]
    yield from _setup(tmp_path)


@pytest.fixture
def rctx(tmp_path: Path):  # type: ignore[no-untyped-def]
    yield from _setup(tmp_path, files=REPRO_FILES)


def _audits(c: Ctx, action: str) -> list[tuple[str, dict[str, object]]]:
    engine, db = _db(c)
    with db:
        rows = [
            (e.outcome, json.loads(e.metadata_redacted))
            for e in db.scalars(select(AuditEvent).where(AuditEvent.action == action)).all()
        ]
    engine.dispose()
    return rows


def _get_ver(c: Ctx):  # type: ignore[no-untyped-def]
    return c.h.client.get(f"/api/v1/repairs/{c.repair_id}/verification")


# --- T11-O1: 偽装の差分は承認時に拒否 -------------------------------------------------------


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_forgery_patch_is_rejected_at_approve(ctx: Ctx, name: str) -> None:
    r = ctx.h.client.post(
        f"/api/v1/repairs/{ctx.repair_id}/approve",
        json={"diff_text": diff_replacing(ATTACKS[name]), "base_sha": ctx.sha},
        headers=ctx.h.write_headers(ctx.csrf),
    )
    assert r.status_code == 422, r.text
    assert r.json()["code"] == "test_weakening"
    assert _audits(ctx, "repair.approve") == [("denied", {"reason": "test_weakening"})]
    # 承認されていないので再検証もできない
    v = _verify(ctx)
    assert v.status_code == 409, v.text


# --- T11-O3: 判定の根拠の記録と表示 ---------------------------------------------------------


def test_in_process_basis_recorded_and_shown_for_pass(ctx: Ctx) -> None:
    _approve(ctx, FIX)
    body = _verify(ctx).json()
    assert body["result"] == "pass" and body["test_basis"] == "in_process"
    ((outcome, meta),) = _audits(ctx, "repair.verify")
    assert outcome == "success"
    assert meta == {"result": "pass", "reasons": ["ok"], "test_basis": "in_process"}
    detail = _get_ver(ctx).json()
    assert detail["test_basis"] == "in_process"
    note = detail["explanation"]["test_basis_note"]
    assert note and "同じ" in note
    for term in FORBIDDEN_TERMS:
        assert term not in note


def test_repro_only_unknown_records_in_process_basis(rctx: Ctx) -> None:
    _use(rctx, SuiteFakeRunner())
    _approve(rctx, FIX)
    body = _verify(rctx).json()
    assert body["result"] == "unknown" and body["reasons"] == ["repro_only_in_process"]
    ((outcome, meta),) = _audits(rctx, "repair.verify")
    assert outcome == "error" and meta["test_basis"] == "in_process"
    detail = _get_ver(rctx).json()
    assert detail["test_basis"] == "in_process"
    (reason,) = detail["explanation"]["reasons"]
    assert reason["code"] == "repro_only_in_process" and reason["known"] is True
    assert reason["text"] and reason["action"]


def test_no_tests_run_records_none_and_no_note(tmp_path: Path) -> None:
    """テスト実行を受け入れていなければ、テストの結果は使っていない（根拠 none、注記なし）。"""
    for c in _setup(tmp_path, accept=False, static_boundary=BoundaryStatus.VERIFIED):
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "unknown" and body["test_basis"] == "none"
        ((_, meta),) = _audits(c, "repair.verify")
        assert meta["test_basis"] == "none"
        detail = _get_ver(c).json()
        assert detail["test_basis"] == "none"
        assert detail["explanation"]["test_basis_note"] is None


def test_unrecorded_basis_is_null(ctx: Ctx) -> None:
    """根拠を記録する前の確認（監査に test_basis が無い）は null。推測で埋めない。"""
    _approve(ctx, FIX)
    _verify(ctx)
    engine, db = _db(ctx)
    with db:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.action == "repair.verify")).one()
        ev_at = ev.timestamp
    engine.dispose()
    # 監査は追記専用で書き換えられないため、表示側の読み取りを別の時刻で確かめる
    from aegis_api.routes import repairs as routes

    engine, db = _db(ctx)
    with db:
        assert routes._test_basis(db, uuid.UUID(ctx.repair_id), ev_at) == "in_process"
        assert routes._test_basis(db, uuid.UUID(ctx.repair_id), ev_at.replace(year=2000)) is None
    engine.dispose()
