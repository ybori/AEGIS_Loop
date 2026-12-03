"""AL-120（G5-F3）: ポリシーが変わった・期限が過ぎた・無い承認では、適用・確認・公開をしない。

02-design §4「承認は対象コミット、差分ハッシュ、ポリシーバージョンに紐付ける。変更で承認失効。」
承認（approvals）はポリシーのダイジェストと期限を記録していたが、どこも読んでいなかった。
verify-run（隔離した適用と再検査）・手入力の確認（試験専用）・公開の前に、差分の承認が
今のポリシーのダイジェストと一致し、期限内で、承認した差分のダイジェストと一致することを
確かめる。合わなければ 409 `approval_stale` で拒否し、監査に denied と理由を残す。
合成リポジトリだけを使い、外部への接続・実コンテナは使わない。
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_api.db.models import Approval, AuditEvent, Policy, Repair, Verification
from tests.api_support import Harness, make_harness
from tests.integration import test_redteam_api as rt
from tests.integration import test_verify_worker as vw

pytestmark = pytest.mark.safety

VERIFY_OPS = ["start_static_scan", "request_ai_repair", "verify_repair"]


def _project_id(c: vw.Ctx) -> str:
    engine, db = vw._db(c)
    with db:
        pid = db.scalars(select(Policy.project_id)).first()
    engine.dispose()
    assert pid is not None
    return str(pid)


def _put_policy(c: vw.Ctx, *, days: float) -> None:
    r = c.h.client.put(
        f"/api/v1/projects/{_project_id(c)}/policy",
        json={
            "allowed_profile": "python-static-v1",
            "allowed_operations": VERIFY_OPS,
            "expires_at": (c.h.clock.now + timedelta(days=days)).isoformat(),
            "ai_enabled": True,
            "max_ai_cost_micros": 5_000_000,
        },
        headers=c.h.write_headers(c.csrf),
    )
    assert r.status_code == 200, r.text


def _denials(db, action: str) -> list[AuditEvent]:  # type: ignore[no-untyped-def]
    return list(
        db.scalars(
            select(AuditEvent).where(AuditEvent.action == action, AuditEvent.outcome == "denied")
        ).all()
    )


def _assert_refused(c: vw.Ctx, reason: str) -> None:
    r = vw._verify(c)
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "approval_stale"
    engine, db = vw._db(c)
    with db:
        repair = db.get(Repair, uuid.UUID(c.repair_id))
        assert repair is not None and repair.status == "approved"  # 適用・確認へ進まない
        assert db.scalars(select(Verification)).all() == []
        denied = _denials(db, "repair.verify")
        assert denied and reason in denied[-1].metadata_redacted
    engine.dispose()
    assert not any(c.h.settings.work_dir.glob("verify-*"))  # 書き出し・適用をしていない


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[vw.Ctx]:
    yield from vw._setup(tmp_path)


def test_policy_change_invalidates_the_approval_at_verify_run(ctx: vw.Ctx) -> None:
    vw._approve(ctx, vw.FIX)
    _put_policy(ctx, days=2)  # 内容（期限）が変わった新しい版
    _assert_refused(ctx, "approval_policy_changed")


def test_expired_approval_is_refused_at_verify_run(ctx: vw.Ctx) -> None:
    vw._approve(ctx, vw.FIX)
    engine, db = vw._db(ctx)
    with db:
        approval = db.scalars(select(Approval).where(Approval.kind == "patch")).one()
        # 承認はポリシーの期限より長く生きない（承認時に記録する）
        policy = db.scalars(select(Policy)).one()
        assert approval.expires_at == policy.expires_at
        approval.created_at = ctx.h.clock.now - timedelta(hours=2)
        approval.expires_at = ctx.h.clock.now - timedelta(hours=1)
        db.commit()
    engine.dispose()
    _assert_refused(ctx, "approval_expired")


def test_missing_approval_is_refused_at_verify_run(ctx: vw.Ctx) -> None:
    vw._approve(ctx, vw.FIX)
    engine, db = vw._db(ctx)
    with db:
        db.delete(db.scalars(select(Approval).where(Approval.kind == "patch")).one())
        db.commit()
    engine.dispose()
    _assert_refused(ctx, "approval_missing")


def test_approval_for_another_digest_is_refused_at_verify_run(ctx: vw.Ctx) -> None:
    vw._approve(ctx, vw.FIX)
    engine, db = vw._db(ctx)
    with db:
        approval = db.scalars(select(Approval).where(Approval.kind == "patch")).one()
        approval.subject_digest = "f" * 64
        db.commit()
    engine.dispose()
    _assert_refused(ctx, "approval_missing")


def test_same_policy_content_keeps_the_approval(ctx: vw.Ctx) -> None:
    """対照: 同じ内容のポリシーを保存し直しても（ダイジェストが同じ）承認は有効なまま。"""

    vw._approve(ctx, vw.FIX)
    _put_policy(ctx, days=1)  # _setup と同じ内容（時計は進めていない）
    r = vw._verify(ctx)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "verified"


# --- 公開と手入力の確認（試験専用） ------------------------------------------------


@pytest.fixture
def h(tmp_path: Path) -> Iterator[Harness]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    yield from make_harness(
        tmp_path,
        allowed_roots=(allowed,),
        accept_static_container_boundary=True,
        test_only_manual_verify=True,  # ADR-016: 試験専用で手入力検証を有効化
    )


def test_policy_change_invalidates_the_approval_at_publish(h: Harness) -> None:
    flow = rt._verified(h)
    rt._policy(h, flow.csrf, flow.pid, days=2)
    r = rt._publish(h, flow)
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "approval_stale"
    engine, db = rt._db(h)
    with db:
        repair = db.get(Repair, uuid.UUID(flow.rid))
        assert repair is not None and repair.status == "verified"
        assert db.scalars(select(Approval).where(Approval.kind == "publish")).all() == []
        denied = _denials(db, "repair.publish")
        assert denied and "approval_policy_changed" in denied[-1].metadata_redacted
    engine.dispose()


def test_publish_with_unchanged_policy_still_works(h: Harness) -> None:
    """対照: ポリシーが変わらなければ従来どおり公開できる。"""

    flow = rt._verified(h)
    r = rt._publish(h, flow)
    assert r.status_code == 202 and r.json()["status"] == "published", r.text


def test_policy_change_invalidates_the_approval_at_manual_verify(h: Harness) -> None:
    flow = rt._flow(h)
    rt._complete(h, flow.base_run, flow.cand_run)
    rt._policy(h, flow.csrf, flow.pid, days=2)
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/verify",
        json=rt._verify_body(flow),
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "approval_stale"
    engine, db = rt._db(h)
    with db:
        repair = db.get(Repair, uuid.UUID(flow.rid))
        assert repair is not None and repair.status == "approved"
        assert db.scalars(select(Verification)).all() == []
    engine.dispose()
