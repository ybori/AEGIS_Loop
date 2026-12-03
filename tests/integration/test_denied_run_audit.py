"""AL-116（G1-F4, G2-F10）/ T02: 拒否した run の開始・preflight が denied の監査を全理由付きで残す。

T02 は「ジョブ開始前に拒否、監査記録」。従来の試験は 403 や応答本文だけを確かめ、監査の行を
見ていなかった（start_run の拒否分岐から record_audit が消えても全試験が通った）。
"""

import json
import sqlite3
import uuid
from collections.abc import Callable, Iterator
from contextlib import closing
from datetime import timedelta
from pathlib import Path

import pytest

from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Policy, Project
from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

SHA = "a" * 40
PROFILE = "fastapi-static-v1"
OTHER_PROFILE = "nextjs-static-v1"


@pytest.fixture
def allowed(tmp_path: Path) -> Path:
    d = tmp_path / "work"
    d.mkdir()
    return d


@pytest.fixture
def h(tmp_path: Path, allowed: Path) -> Iterator[Harness]:
    yield from make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    )


def _project(h: Harness, allowed: Path, csrf: str) -> str:
    make_repo(allowed / "app")
    r = h.client.post(
        "/api/v1/projects",
        json={"name": "s", "local_root_ref": str(allowed / "app"), "owner_attestation": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


def _put_policy(h: Harness, pid: str, csrf: str, *, hours: float = 24) -> None:
    r = h.client.put(
        f"/api/v1/projects/{pid}/policy",
        json={
            "allowed_profile": PROFILE,
            "allowed_operations": ["start_static_scan"],
            "expires_at": (h.clock.now + timedelta(hours=hours)).isoformat(),
        },
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text


def _revoke_policy(h: Harness, pid: str) -> None:
    """取消の API は無い（G2-F14）。取消済みの状態は DB で作る。"""

    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            pols = db.query(Policy).filter(Policy.project_id == uuid.UUID(pid)).all()
            assert pols
            for p in pols:
                p.revoked_at = h.clock.now
            db.commit()
    finally:
        engine.dispose()


def _drop_attestation(h: Harness, pid: str) -> None:
    """登録の API は所有確認なしを受け付けない。所有確認の欠落は DB で作る。"""

    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            project = db.get(Project, uuid.UUID(pid))
            assert project is not None
            project.owner_attested_at = None
            db.commit()
    finally:
        engine.dispose()


def _audits(h: Harness, action: str) -> list[tuple[str, str, str | None, str, dict[str, object]]]:
    with closing(sqlite3.connect(h.settings.db_path)) as c:
        rows = c.execute(
            "SELECT actor, entity_type, entity_id, outcome, metadata_redacted "
            "FROM audit_events WHERE action = ? ORDER BY timestamp, rowid",
            (action,),
        ).fetchall()
    return [(a, t, e, o, json.loads(m)) for a, t, e, o, m in rows]


def _run_count(h: Harness) -> int:
    with closing(sqlite3.connect(h.settings.db_path)) as c:
        return int(c.execute("SELECT count(*) FROM runs").fetchone()[0])


# 各状況: (準備, 要求するプロファイル, 期待する理由の全リスト（順序込み）)
Setup = Callable[[Harness, str, str], None]


def _no_policy(h: Harness, pid: str, csrf: str) -> None:
    return None


def _expired(h: Harness, pid: str, csrf: str) -> None:
    _put_policy(h, pid, csrf, hours=1)
    h.clock.advance(hours=2)


def _revoked(h: Harness, pid: str, csrf: str) -> None:
    _put_policy(h, pid, csrf)
    _revoke_policy(h, pid)


def _valid(h: Harness, pid: str, csrf: str) -> None:
    _put_policy(h, pid, csrf)


def _unattested(h: Harness, pid: str, csrf: str) -> None:
    _put_policy(h, pid, csrf)
    _drop_attestation(h, pid)


def _expired_unattested(h: Harness, pid: str, csrf: str) -> None:
    _expired(h, pid, csrf)
    _drop_attestation(h, pid)


CASES: dict[str, tuple[Setup, str, list[str]]] = {
    "no_policy": (_no_policy, PROFILE, ["policy_missing"]),
    "expired": (_expired, PROFILE, ["policy_expired"]),
    "revoked": (_revoked, PROFILE, ["policy_revoked"]),
    "profile_mismatch": (_valid, OTHER_PROFILE, ["profile_mismatch"]),
    "owner_not_attested": (_unattested, PROFILE, ["owner_not_attested"]),
    # 理由は全て列挙される（最初の理由で打ち切らない）
    "several": (
        _expired_unattested,
        OTHER_PROFILE,
        ["owner_not_attested", "policy_expired", "profile_mismatch"],
    ),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_t02_denied_run_start_is_audited_with_all_reasons(
    h: Harness, allowed: Path, case: str
) -> None:
    setup, profile, reasons = CASES[case]
    csrf = h.login()
    pid = _project(h, allowed, csrf)
    setup(h, pid, csrf)
    r = h.client.post(
        f"/api/v1/projects/{pid}/runs",
        json={"commit_sha": SHA, "profile": profile, "idempotency_key": f"idem-{case}"},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 403, r.text
    assert r.json()["code"] == "not_allowed"
    assert r.json()["message"] == "run not permitted: " + ", ".join(reasons)
    assert _run_count(h) == 0
    assert _audits(h, "run.create") == [
        ("local-user", "project", pid, "denied", {"reasons": reasons})
    ]


@pytest.mark.parametrize("case", sorted(CASES))
def test_t02_denied_preflight_is_audited_with_all_reasons(
    h: Harness, allowed: Path, case: str
) -> None:
    """preflight は判定結果を 200 で返す（拒否は allowed=false）。監査は denied で残す。"""

    setup, profile, reasons = CASES[case]
    csrf = h.login()
    pid = _project(h, allowed, csrf)
    setup(h, pid, csrf)
    r = h.client.post(
        f"/api/v1/projects/{pid}/preflight",
        json={"operation": "start_static_scan", "profile": profile},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text
    assert r.json()["allowed"] is False and r.json()["reasons"] == reasons
    assert _audits(h, "run.preflight") == [
        (
            "local-user",
            "project",
            pid,
            "denied",
            {"operation": "start_static_scan", "reasons": reasons},
        )
    ]


def test_allowed_run_start_is_not_audited_as_denied(h: Harness, allowed: Path) -> None:
    """対照: 許可された開始は denied を残さない（上の試験が常に denied を見るだけでないこと）。"""

    csrf = h.login()
    pid = _project(h, allowed, csrf)
    _put_policy(h, pid, csrf)
    r = h.client.post(
        f"/api/v1/projects/{pid}/runs",
        json={"commit_sha": SHA, "profile": PROFILE, "idempotency_key": "idem-allowed"},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 202, r.text
    assert [o for _a, _t, _e, o, _m in _audits(h, "run.create")] == ["success"]
