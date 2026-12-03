"""レッドチーム試験: 管理 API とその周辺（認証・CSRF/オリジン・状態機械・入力・公開）。

自分たちの製品に対する、ローカル・合成フィクスチャのみの敵対的試験。
各試験は「攻撃を試み、防御されること」を確認する。過去に脆弱だった箇所は
修正前に失敗することを確認済み（docs/evidence/redteam-api.md）。
"""

from __future__ import annotations

import collections
import json
import os
import shutil
import threading
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from aegis_adapters.base import ScanRequest
from aegis_adapters.mock import MockScanner
from aegis_api.auth import CSRF_COOKIE, SESSION_COOKIE, set_login_secret
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Approval, AuditEvent, Finding, Project, Run
from aegis_api.ingest import ingest_result
from aegis_api.reporting import build_report, render_markdown
from aegis_core.explanations import ExplanationLibrary
from aegis_core.publishing import PublishRequest, evaluate_publish
from tests.api_support import BASE_URL, ORIGIN, Harness, make_harness
from tests.repo_support import git, make_repo

pytestmark = pytest.mark.safety

PROFILE = "python-static-v1"
TARGET = "1" * 64
MANIFEST = "2" * 64
GOOD_DIFF = (
    "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n"
    "+++ b/app/tasks.py\n@@ -1 +1,2 @@\n-bad\n+good\n+safe\n"
)


# --- 共通部品 -----------------------------------------------------------------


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


def _allowed(h: Harness) -> Path:
    return h.settings.allowed_roots[0]


def _db(h: Harness):  # type: ignore[no-untyped-def]
    engine = make_engine(h.settings.db_path)
    return engine, make_session_factory(engine)()


def _register(h: Harness, csrf: str, name: str = "app") -> tuple[str, str, Path]:
    repo = _allowed(h) / name
    head = make_repo(repo)
    r = h.client.post(
        "/api/v1/projects",
        json={"name": name, "local_root_ref": str(repo), "owner_attestation": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 201, r.text
    return r.json()["id"], head, repo


def _policy(h: Harness, csrf: str, pid: str, *, days: float = 1, ops: list[str] | None = None):  # type: ignore[no-untyped-def]
    r = h.client.put(
        f"/api/v1/projects/{pid}/policy",
        json={
            "allowed_profile": PROFILE,
            "allowed_operations": ops or ["start_static_scan", "request_ai_repair"],
            "expires_at": (h.clock.now + timedelta(days=days)).isoformat(),
            "ai_enabled": True,
            "max_ai_cost_micros": 5_000_000,
        },
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text
    return r.json()


def _run(h: Harness, csrf: str, pid: str, sha: str, key: str | None = None) -> str:
    r = h.client.post(
        f"/api/v1/projects/{pid}/runs",
        json={"commit_sha": sha, "profile": PROFILE, "idempotency_key": key or uuid.uuid4().hex},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 202, r.text
    return str(r.json()["id"])


def _complete(h: Harness, *run_ids: str) -> None:
    engine, db = _db(h)
    with db:
        for rid in run_ids:
            run = db.get(Run, uuid.UUID(rid))
            assert run is not None
            run.status = "completed"
            run.started_at = h.clock.now
            run.ended_at = h.clock.now
        db.commit()
    engine.dispose()


@dataclass
class Flow:
    csrf: str
    pid: str
    head: str
    repo: Path
    fid: str
    rid: str
    send_digest: str
    base_run: str
    cand_run: str


def _flow(h: Harness, *, stage: str = "approved") -> Flow:
    """登録→ポリシー→run→指摘確認→修正案下書き→(送信)→(承認) まで進める。"""

    csrf = h.login()
    pid, head, repo = _register(h, csrf)
    _policy(h, csrf, pid)
    base = _run(h, csrf, pid, head)
    cand = _run(h, csrf, pid, "b" * 40)
    engine, db = _db(h)
    with db:
        ingest_result(
            db,
            run_id=uuid.UUID(base),
            project_id=uuid.UUID(pid),
            result=MockScanner().scan(ScanRequest(Path("."), PROFILE, pid)),
            now=h.clock.now,
        )
        f = db.scalars(select(Finding)).first()
        assert f is not None
        f.status = "confirmed"
        fid = str(f.id)
        db.commit()
    engine.dispose()
    d = h.client.post(
        f"/api/v1/findings/{fid}/repairs",
        json={"base_sha": head, "code_excerpt": "x", "summary": "y"},
        headers=h.write_headers(csrf),
    )
    assert d.status_code == 202, d.text
    rid, digest = d.json()["repair_id"], d.json()["send_digest"]
    flow = Flow(csrf, pid, head, repo, fid, rid, digest, base, cand)
    if stage == "draft":
        return flow
    s = h.client.post(
        f"/api/v1/repairs/{rid}/send",
        json={"approved_digest": digest},
        headers=h.write_headers(csrf),
    )
    assert s.status_code == 202, s.text
    if stage == "sent":
        return flow
    a = h.client.post(
        f"/api/v1/repairs/{rid}/approve",
        json={"diff_text": GOOD_DIFF, "base_sha": head},
        headers=h.write_headers(csrf),
    )
    assert a.status_code == 200, a.text
    return flow


def _verify_body(flow: Flow, **over: object) -> dict[str, object]:
    b: dict[str, object] = {
        "baseline_run_id": flow.base_run,
        "candidate_run_id": flow.cand_run,
        "target_fingerprint": TARGET,
        "baseline_scan_succeeded": True,
        "candidate_scan_succeeded": True,
        "baseline_tests": "passed",
        "candidate_tests": "passed",
        "test_manifest_digest": MANIFEST,
        "candidate_severe_fingerprints": [],
        "baseline_severe_fingerprints": [TARGET],
    }
    b.update(over)
    return b


def _verified(h: Harness) -> Flow:
    flow = _flow(h)
    _complete(h, flow.base_run, flow.cand_run)
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/verify",
        json=_verify_body(flow),
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 200 and r.json()["status"] == "verified", r.text
    return flow


def _publish(h: Harness, flow: Flow, branch: str = "aegis/fix", head: str | None = None):  # type: ignore[no-untyped-def]
    return h.client.post(
        f"/api/v1/repairs/{flow.rid}/publish",
        json={"target_branch": branch, "head_sha": head or flow.head, "publish_approved": True},
        headers=h.write_headers(flow.csrf),
    )


def _relogin_after(h: Harness, flow: Flow, **delta: float) -> None:
    h.clock.advance(**delta)
    h.client.cookies.clear()
    flow.csrf = h.login()


# --- 1. 認証・セッション --------------------------------------------------------


def test_login_lockout_not_bypassed_by_parallel_requests(h: Harness) -> None:
    """並列で誤った秘密を送っても、失敗上限（既定10）を超えて照合させない。"""

    def attempt(i: int) -> int:
        return h.client.post(
            "/api/v1/session", json={"secret": f"wrong-{i}"}, headers={"Origin": ORIGIN}
        ).status_code

    with ThreadPoolExecutor(40) as ex:
        codes = collections.Counter(ex.map(attempt, range(60)))
    assert codes[401] <= h.settings.login_max_failures, codes
    assert codes[401] + codes[429] == 60


def test_lockout_ignores_forwarded_headers_and_blocks_correct_secret(h: Harness) -> None:
    # 偽の転送元（X-Forwarded-For）を付けた試行は、ログインに届く前に拒否される（AL-046 の多重防御）
    spoofed = h.client.post(
        "/api/v1/session",
        json={"secret": "wrong"},
        headers={"Origin": ORIGIN, "X-Forwarded-For": "10.0.0.1", "X-Real-IP": "1.1.1.1"},
    )
    assert spoofed.status_code == 403 and spoofed.json()["code"] == "non_loopback"
    # 試行回数の制限は転送元の見出しに左右されない（X-Real-IP の偽装も無視される）
    for i in range(h.settings.login_max_failures):
        h.client.post(
            "/api/v1/session",
            json={"secret": f"wrong-{i}"},
            headers={"Origin": ORIGIN, "X-Real-IP": f"1.1.1.{i}"},
        )
    r = h.client.post(
        "/api/v1/session",
        json={"secret": h.secret},
        headers={"Origin": ORIGIN, "X-Forwarded-For": "127.0.0.1", "X-Real-IP": "203.0.113.9"},
    )
    assert r.status_code == 429
    h.clock.advance(minutes=6)
    assert (
        h.client.post(
            "/api/v1/session", json={"secret": h.secret}, headers={"Origin": ORIGIN}
        ).status_code
        == 200
    )


def test_session_fixation_attacker_cookie_not_adopted(h: Harness) -> None:
    planted = "attacker-chosen-token-" + "a" * 20
    r = h.client.get("/api/v1/me", headers={"Cookie": f"{SESSION_COOKIE}={planted}"})
    assert r.status_code == 401
    r = h.client.post(
        "/api/v1/session",
        json={"secret": h.secret},
        headers={"Origin": ORIGIN, "Cookie": f"{SESSION_COOKIE}={planted}"},
    )
    assert r.status_code == 200
    issued = r.cookies.get(SESSION_COOKIE)
    assert issued and issued != planted  # サーバー生成の新トークン
    h.client.cookies.clear()
    assert (
        h.client.get("/api/v1/me", headers={"Cookie": f"{SESSION_COOKIE}={planted}"}).status_code
        == 401
    )


def test_logout_invalidates_stolen_cookie(h: Harness) -> None:
    csrf = h.login()
    token = h.client.cookies.get(SESSION_COOKIE)
    assert h.client.delete("/api/v1/session", headers=h.write_headers(csrf)).status_code == 204
    h.client.cookies.set(SESSION_COOKIE, token or "")
    h.client.cookies.set(CSRF_COOKIE, csrf)
    assert h.client.get("/api/v1/me").status_code == 401


def test_session_expires(h: Harness) -> None:
    h.login()
    h.clock.advance(hours=12, seconds=1)
    assert h.client.get("/api/v1/me").status_code == 401


def test_reset_login_revokes_live_sessions(h: Harness) -> None:
    h.login()
    engine, db = _db(h)
    with db:
        set_login_secret(db, h.clock.now)
        db.commit()
    engine.dispose()
    assert h.client.get("/api/v1/me").status_code == 401
    r = h.client.post("/api/v1/session", json={"secret": h.secret}, headers={"Origin": ORIGIN})
    assert r.status_code == 401  # 旧秘密は無効


def test_csrf_token_of_other_session_rejected(h: Harness) -> None:
    csrf_a = h.login()
    h.client.cookies.clear()
    h.login()  # セッション B
    h.client.cookies.set(CSRF_COOKIE, csrf_a)  # A の CSRF をヘッダー・Cookie 両方に
    r = h.client.post(
        "/api/v1/projects",
        json={"name": "x", "local_root_ref": "/nonexistent", "owner_attestation": True},
        headers=h.write_headers(csrf_a),
    )
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_overlong_secret_and_wrong_types_rejected_without_echo(h: Harness) -> None:
    probe = "SECRET-PROBE-" + "z" * 300
    r = h.client.post("/api/v1/session", json={"secret": probe}, headers={"Origin": ORIGIN})
    assert r.status_code == 422 and probe not in r.text and "z" * 30 not in r.text
    r = h.client.post("/api/v1/session", json={"secret": ["x"]}, headers={"Origin": ORIGIN})
    assert r.status_code == 422 and "Traceback" not in r.text


# --- 2. CSRF・クロスオリジン・DNS リバインディング ----------------------------


@pytest.mark.parametrize(
    "origin",
    [
        None,
        "null",
        "http://evil.example",
        "http://127.0.0.1:3000.evil.example",
        "http://127.0.0.1:3000/",
        "https://127.0.0.1:3000",
        "http://127.0.0.1:3001",
        "http://localhost:9999",
        "HTTP://127.0.0.1:3000 ",
        "http://[::ffff:127.0.0.1]:3000",
        "http://0.0.0.0:3000",
    ],
)
def test_unsafe_method_with_bad_origin_rejected(h: Harness, origin: str | None) -> None:
    csrf = h.login()
    headers = {"X-CSRF-Token": csrf}
    if origin is not None:
        headers["Origin"] = origin
    r = h.client.delete("/api/v1/session", headers=headers)
    assert r.status_code == 403 and r.json()["code"] == "bad_origin"
    assert h.client.get("/api/v1/me").status_code == 200  # ログアウトされていない


def test_text_plain_form_post_without_csrf_rejected(h: Harness) -> None:
    """HTML フォーム（text/plain・単純リクエスト）を許可オリジンから偽装しても CSRF で止まる。"""

    h.login()
    r = h.client.post(
        "/api/v1/projects",
        content=b'{"name":"x","local_root_ref":"/tmp","owner_attestation":true}',
        headers={"Origin": ORIGIN, "Content-Type": "text/plain"},
    )
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_csrf_header_without_cookie_rejected(h: Harness) -> None:
    csrf = h.login()
    h.client.cookies.delete(CSRF_COOKIE)
    r = h.client.delete("/api/v1/session", headers=h.write_headers(csrf))
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "evil.example:8765",
        "127.0.0.1",
        "127.0.0.1:8765.evil.example",
        "localhost:80",
        "127.0.0.2:8765",
        "",
    ],
)
def test_dns_rebinding_host_rejected(h: Harness, host: str) -> None:
    h.login()
    r = h.client.get("/api/v1/me", headers={"Host": host})
    assert r.status_code == 400 and r.json()["code"] == "bad_host"


def test_non_loopback_client_rejected_even_with_forwarded_for(h: Harness) -> None:
    app = h.client.app
    with TestClient(app, base_url=BASE_URL, client=("192.0.2.10", 40000)) as remote:  # type: ignore[arg-type]
        r = remote.get("/api/v1/session", headers={"X-Forwarded-For": "127.0.0.1"})
    assert r.status_code == 403 and r.json()["code"] == "non_loopback"


def test_no_cors_grant_for_foreign_origin(h: Harness) -> None:
    h.login()
    r = h.client.options(
        "/api/v1/me",
        headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "GET"},
    )
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}
    r = h.client.get("/api/v1/me", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}
    assert r.headers["X-Frame-Options"] == "DENY"


# --- 3. 状態機械・認可 --------------------------------------------------------


def test_out_of_order_operations_rejected(h: Harness) -> None:
    flow = _flow(h, stage="draft")
    w = h.write_headers(flow.csrf)
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/approve",
        json={"diff_text": GOOD_DIFF, "base_sha": flow.head},
        headers=w,
    )
    assert r.status_code == 422 and r.json()["code"] == "not_awaiting_approval"
    r = h.client.post(f"/api/v1/repairs/{flow.rid}/verify", json=_verify_body(flow), headers=w)
    assert r.status_code == 422 and r.json()["code"] == "not_approved"
    assert _publish(h, flow).status_code == 422


def test_send_with_other_repairs_digest_rejected(h: Harness) -> None:
    flow = _flow(h, stage="draft")
    d2 = h.client.post(
        f"/api/v1/findings/{flow.fid}/repairs",
        json={"base_sha": flow.head, "code_excerpt": "other", "summary": "other summary"},
        headers=h.write_headers(flow.csrf),
    ).json()
    assert d2["send_digest"] != flow.send_digest
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/send",
        json={"approved_digest": "f" * 64},
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 403


def test_verify_with_nonexistent_runs_rejected(h: Harness) -> None:
    flow = _flow(h)
    body = _verify_body(flow, baseline_run_id=str(uuid.uuid4()), candidate_run_id=str(uuid.uuid4()))
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/verify", json=body, headers=h.write_headers(flow.csrf)
    )
    assert r.status_code == 422, r.text
    assert h.client.get(f"/api/v1/repairs/{flow.rid}").json()["status"] == "approved"


def test_verify_claiming_success_for_unfinished_runs_rejected(h: Harness) -> None:
    """検査していない（queued のままの）run を「検査成功」と申告しても verified にしない。"""

    flow = _flow(h)
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/verify",
        json=_verify_body(flow),
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 422 and r.json()["code"] == "run_not_completed", r.text
    assert h.client.get(f"/api/v1/repairs/{flow.rid}").json()["status"] == "approved"


def test_verify_with_runs_of_other_project_rejected(h: Harness) -> None:
    flow = _flow(h)
    pid2, head2, _ = _register(h, flow.csrf, name="other")
    _policy(h, flow.csrf, pid2)
    other = _run(h, flow.csrf, pid2, head2)
    _complete(h, flow.base_run, other)
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/verify",
        json=_verify_body(flow, candidate_run_id=other),
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 422 and r.json()["code"] == "run_mismatch", r.text


def test_verify_baseline_must_be_approved_commit(h: Harness) -> None:
    flow = _flow(h)
    other_base = _run(h, flow.csrf, flow.pid, "c" * 40)
    _complete(h, other_base, flow.cand_run)
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/verify",
        json=_verify_body(flow, baseline_run_id=other_base),
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 422 and r.json()["code"] == "run_mismatch", r.text


def test_verify_reported_failure_still_rejects(h: Harness) -> None:
    """失敗の申告は（安全側なので）run が未完了でも受け付け、verified にしない。"""

    flow = _flow(h)
    _complete(h, flow.base_run)  # 候補 run は queued のまま「失敗」と申告
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/verify",
        json=_verify_body(flow, candidate_scan_succeeded=False),
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 200 and r.json()["status"] == "rejected"


def test_publish_checks_real_repository_head(h: Harness) -> None:
    """公開時の HEAD は申告値でなく実リポジトリから取る。HEAD が動いていれば拒否。"""

    flow = _verified(h)
    (flow.repo / "later.txt").write_text("moved\n", encoding="utf-8")
    git(flow.repo, "add", "-A")
    git(flow.repo, "commit", "-q", "-m", "later")
    r = _publish(h, flow, head=flow.head)  # 申告値は承認時の SHA（嘘）
    assert r.status_code in (409, 422) and "sha_mismatch" in r.json()["message"], r.text
    assert h.client.get(f"/api/v1/repairs/{flow.rid}").json()["status"] == "verified"


def test_publish_positive_control(h: Harness) -> None:
    flow = _verified(h)
    r = _publish(h, flow)
    assert r.status_code == 202 and r.json()["status"] == "published"
    again = _publish(h, flow)  # 二重公開
    assert again.status_code == 422 and again.json()["code"] == "not_verified"


def test_send_after_policy_expiry_rejected(h: Harness) -> None:
    flow = _flow(h, stage="draft")
    _relogin_after(h, flow, days=2)
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/send",
        json={"approved_digest": flow.send_digest},
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 403 and "policy_expired" in r.json()["message"], r.text


def test_draft_after_policy_expiry_rejected(h: Harness) -> None:
    flow = _flow(h, stage="draft")
    _relogin_after(h, flow, days=2)
    r = h.client.post(
        f"/api/v1/findings/{flow.fid}/repairs",
        json={"base_sha": flow.head, "code_excerpt": "x", "summary": "y"},
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 403 and "policy_expired" in r.json()["message"], r.text


def test_approve_after_policy_expiry_rejected(h: Harness) -> None:
    flow = _flow(h, stage="sent")
    _relogin_after(h, flow, days=2)
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/approve",
        json={"diff_text": GOOD_DIFF, "base_sha": flow.head},
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 403 and "policy_expired" in r.json()["message"], r.text


def test_verify_after_policy_expiry_rejected(h: Harness) -> None:
    flow = _flow(h)
    _complete(h, flow.base_run, flow.cand_run)
    _relogin_after(h, flow, days=2)
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/verify",
        json=_verify_body(flow),
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 403 and "policy_expired" in r.json()["message"], r.text


def test_publish_after_policy_expiry_rejected(h: Harness) -> None:
    flow = _verified(h)
    _relogin_after(h, flow, days=2)
    r = _publish(h, flow)
    assert r.status_code == 403 and "policy_expired" in r.json()["message"], r.text


def test_resend_after_approval_cannot_rewind_state(h: Harness) -> None:
    """承認済みの repair を送り直して awaiting_approval に巻き戻し、別差分を承認させない。"""

    flow = _flow(h)
    r = h.client.post(
        f"/api/v1/repairs/{flow.rid}/send",
        json={"approved_digest": flow.send_digest},
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 409 and r.json()["code"] == "not_draft", r.text
    assert h.client.get(f"/api/v1/repairs/{flow.rid}").json()["status"] == "approved"


def test_ai_budget_is_cumulative_per_policy(h: Harness) -> None:
    """上限内の送信を繰り返して予算を超えられない（使用済み費用を差し引く）。"""

    from aegis_api.db.models import ModelRun, Repair

    flow = _flow(h, stage="sent")
    engine, db = _db(h)
    with db:
        db.add(
            ModelRun(
                repair_id=uuid.UUID(flow.rid),
                provider="mock",
                model="mock-model",
                input_tokens=1,
                output_tokens=1,
                cost_estimate_micros=5_000_000,  # 上限 5_000_000 を使い切った
                status="succeeded",
                created_at=h.clock.now,
            )
        )
        db.commit()
        assert db.get(Repair, uuid.UUID(flow.rid)) is not None
    engine.dispose()
    d = h.client.post(
        f"/api/v1/findings/{flow.fid}/repairs",
        json={"base_sha": flow.head, "code_excerpt": "x2", "summary": "y2"},
        headers=h.write_headers(flow.csrf),
    ).json()
    r = h.client.post(
        f"/api/v1/repairs/{d['repair_id']}/send",
        json={"approved_digest": d["send_digest"]},
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 403 and "budget_exhausted" in r.json()["message"], r.text
    # 新しいポリシー版（人間が新たな予算を承認）では再び送れる
    h.clock.advance(seconds=1)
    _policy(h, flow.csrf, flow.pid)
    r = h.client.post(
        f"/api/v1/repairs/{d['repair_id']}/send",
        json={"approved_digest": d["send_digest"]},
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 202, r.text


def test_concurrent_double_approve_records_one_approval(h: Harness) -> None:
    flow = _flow(h, stage="sent")
    barrier = threading.Barrier(8)

    def approve(_: int) -> int:
        barrier.wait()
        return h.client.post(
            f"/api/v1/repairs/{flow.rid}/approve",
            json={"diff_text": GOOD_DIFF, "base_sha": flow.head},
            headers=h.write_headers(flow.csrf),
        ).status_code

    with ThreadPoolExecutor(8) as ex:
        codes = list(ex.map(approve, range(8)))
    assert codes.count(200) == 1, codes
    engine, db = _db(h)
    with db:
        n = len(list(db.scalars(select(Approval).where(Approval.kind == "patch"))))
    engine.dispose()
    assert n == 1


def test_idempotency_key_cannot_alias_other_project_or_commit(h: Harness) -> None:
    csrf = h.login()
    pid1, head1, _ = _register(h, csrf, "one")
    pid2, head2, _ = _register(h, csrf, "two")
    _policy(h, csrf, pid1)
    _policy(h, csrf, pid2)
    key = "shared-key-0001"
    first = _run(h, csrf, pid1, head1, key)
    same = _run(h, csrf, pid1, head1, key)
    assert same == first  # 正当な再送は同じ run
    for pid, sha in ((pid2, head2), (pid1, "d" * 40)):
        r = h.client.post(
            f"/api/v1/projects/{pid}/runs",
            json={"commit_sha": sha, "profile": PROFILE, "idempotency_key": key},
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 409 and r.json()["code"] == "idempotency_conflict", r.text


def test_unknown_ids_are_404_not_500(h: Harness) -> None:
    csrf = h.login()
    rnd = str(uuid.uuid4())
    w = h.write_headers(csrf)
    assert h.client.get(f"/api/v1/projects/{rnd}").status_code == 404
    assert h.client.get(f"/api/v1/runs/{rnd}").status_code == 404
    assert h.client.get(f"/api/v1/repairs/{rnd}").status_code == 404
    assert h.client.get(f"/api/v1/runs/{rnd}/report").status_code == 404
    assert (
        h.client.post(f"/api/v1/runs/{rnd}/cancel", json={"reason": "x"}, headers=w).status_code
        == 404
    )
    assert h.client.get("/api/v1/runs/..%2F..%2Fetc").status_code in (404, 422)
    assert h.client.get("/api/v1/runs/not-a-uuid").status_code == 422


# --- 4. 入力処理 --------------------------------------------------------------


@pytest.mark.parametrize(
    "ref",
    [
        "file:///etc",
        "ssh://host/repo",
        "git@github.com:org/repo.git",
        "relative/path",
        "/srv/x\nmalicious",
        "/srv/x\x00y",
        "/proc/self/cwd",
        "/",
    ],
)
def test_registration_rejects_non_local_or_outside(h: Harness, ref: str) -> None:
    csrf = h.login()
    r = h.client.post(
        "/api/v1/projects",
        json={"name": "x", "local_root_ref": ref, "owner_attestation": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422, r.text


def test_registration_dotdot_symlink_and_prefix_confusion(h: Harness, tmp_path: Path) -> None:
    csrf = h.login()
    outside = tmp_path / "outside"
    make_repo(outside)
    sibling = Path(str(_allowed(h)) + "-evil")  # /…/work-evil（接頭辞だけ一致）
    make_repo(sibling)
    link = _allowed(h) / "link"
    link.symlink_to(outside)
    for ref in (
        str(_allowed(h) / ".." / "outside"),
        str(link),
        str(sibling),
        str(_allowed(h)) + "/../" + sibling.name,
    ):
        r = h.client.post(
            "/api/v1/projects",
            json={"name": "x", "local_root_ref": ref, "owner_attestation": True},
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 422 and r.json()["code"] == "outside_allowed_root", ref


def test_registered_root_swapped_to_symlink_is_not_scanned(h: Harness, tmp_path: Path) -> None:
    """登録後に対象ディレクトリを許可外へのシンボリックリンクにすり替える（TOCTOU）。"""

    from aegis_api.registration import registered_root_intact

    csrf = h.login()
    pid, _head, repo = _register(h, csrf)
    engine, db = _db(h)
    with db:
        root_ref = db.get(Project, uuid.UUID(pid)).root_ref  # type: ignore[union-attr]
    engine.dispose()
    assert registered_root_intact(root_ref, h.settings.allowed_roots)
    outside = tmp_path / "outside-secret"
    make_repo(outside)
    shutil.rmtree(repo)
    os.symlink(outside, repo)
    assert not registered_root_intact(root_ref, h.settings.allowed_roots)


def test_scan_worker_refuses_swapped_root(h: Harness, tmp_path: Path) -> None:
    from aegis_api import scan_worker
    from aegis_core.safety import BoundaryStatus

    csrf = h.login()
    pid, head, repo = _register(h, csrf)
    _policy(h, csrf, pid)
    rid = _run(h, csrf, pid, head)
    outside = tmp_path / "outside-secret"
    make_repo(outside)
    shutil.rmtree(repo)
    os.symlink(outside, repo)
    engine, db = _db(h)
    with db:
        scan_worker.process_queued(
            db,
            scanner_factory=lambda _p: [MockScanner()],
            work_dir=h.settings.work_dir,
            static_boundary=BoundaryStatus.VERIFIED,
            allowed_roots=h.settings.allowed_roots,
            actor="worker",
            clock=lambda: h.clock.now,
            limit=5,
        )
        run = db.get(Run, uuid.UUID(rid))
        assert run is not None
        assert run.status == "blocked", run.status
        denied = [
            e.metadata_redacted
            for e in db.scalars(select(AuditEvent).where(AuditEvent.entity_id == rid))
            if e.outcome == "denied"
        ]
    engine.dispose()
    assert any("target_path_changed" in m for m in denied), denied


def test_swapped_root_blocks_publish(h: Harness, tmp_path: Path) -> None:
    flow = _verified(h)
    outside = tmp_path / "outside-secret"
    make_repo(outside)
    shutil.rmtree(flow.repo)
    os.symlink(outside, flow.repo)
    r = _publish(h, flow)
    assert r.status_code == 422 and "invalid_sha" in r.json()["message"], r.text
    assert h.client.get(f"/api/v1/repairs/{flow.rid}").json()["status"] == "verified"


def test_swapped_root_blocks_verify_run(h: Harness, tmp_path: Path) -> None:
    flow = _flow(h)
    _policy(h, flow.csrf, flow.pid, ops=["start_static_scan", "request_ai_repair", "verify_repair"])
    outside = tmp_path / "outside-secret"
    make_repo(outside)
    shutil.rmtree(flow.repo)
    os.symlink(outside, flow.repo)
    r = h.client.post(f"/api/v1/repairs/{flow.rid}/verify-run", headers=h.write_headers(flow.csrf))
    assert r.status_code == 403 and "target_path_changed" in r.json()["message"], r.text


def test_deeply_nested_and_huge_bodies_fail_closed(h: Harness) -> None:
    csrf = h.login()
    deep = b"[" * 50000 + b"]" * 50000
    r = h.client.post(
        "/api/v1/projects",
        content=deep,
        headers={**h.write_headers(csrf), "Content-Type": "application/json"},
    )
    assert r.status_code in (400, 422) and "Traceback" not in r.text
    big = {"name": "x" * 2_000_000, "local_root_ref": "/srv", "owner_attestation": True}
    r = h.client.post("/api/v1/projects", json=big, headers=h.write_headers(csrf))
    assert r.status_code == 422 and "x" * 50 not in r.text
    engine, db = _db(h)
    with db:
        assert db.scalars(select(Project)).first() is None
    engine.dispose()


@pytest.mark.parametrize(
    "payload",
    [
        "!!!not-base64!!!",
        json.dumps(["2026-11-30T12:00:00.000000Z", 5]),
        json.dumps({"a": 1, "b": 2}),
        json.dumps(["2026-11-30T12:00:00.000000Z", "zz"]),
        json.dumps([None, None]),
        json.dumps("x"),
        json.dumps(["2026-11-30T12:00:00.000000Z", ["nested"]]),
    ],
)
def test_tampered_cursor_is_422_not_500(h: Harness, payload: str) -> None:
    import base64

    h.login()
    cursor = (
        payload
        if payload.startswith("!")
        else base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
    )
    for path in ("/api/v1/projects", "/api/v1/audit"):
        r = h.client.get(path, params={"cursor": cursor})
        assert r.status_code == 422 and r.json()["code"] == "invalid_cursor", (path, r.text)


def test_non_utc_offsets_are_normalized_not_500(h: Harness) -> None:
    flow_csrf = h.login()
    pid, head, _ = _register(h, flow_csrf)
    jst = (h.clock.now + timedelta(days=1)).astimezone(timezone(timedelta(hours=9)))
    r = h.client.put(
        f"/api/v1/projects/{pid}/policy",
        json={
            "allowed_profile": PROFILE,
            "allowed_operations": ["start_static_scan"],
            "expires_at": jst.isoformat(),
        },
        headers=h.write_headers(flow_csrf),
    )
    assert r.status_code == 200, r.text
    assert datetime.fromisoformat(r.json()["expires_at"]) == jst
    rid = _run(h, flow_csrf, pid, head)
    assert rid


def test_risk_acceptance_with_offset_expiry_not_500(h: Harness) -> None:
    flow = _flow(h, stage="draft")
    jst = timezone(timedelta(hours=9))
    r = h.client.patch(
        f"/api/v1/findings/{flow.fid}",
        json={
            "decision": "accepted_risk",
            "reason": "temporary",
            "expiry": (h.clock.now + timedelta(days=3)).astimezone(jst).isoformat(),
        },
        headers=h.write_headers(flow.csrf),
    )
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("tz", ["Not/AZone", "../../../../etc/passwd", "UTC\nX", "A" * 5000])
def test_schedule_timezone_validated(h: Harness, tz: str) -> None:
    csrf = h.login()
    pid, _head, _ = _register(h, csrf)
    r = h.client.put(
        f"/api/v1/projects/{pid}/schedule",
        json={"cadence": "daily", "timezone": tz, "enabled": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422, r.text


@pytest.mark.parametrize(
    "name",
    [
        "ok\n# 検査レポート: 偽\n- 確認した範囲では、対応待ちの指摘はありません。",
        "a\rb",
        "x\x1b[31m",
    ],
)
def test_project_name_control_chars_rejected(h: Harness, name: str) -> None:
    csrf = h.login()
    repo = _allowed(h) / "app"
    make_repo(repo)
    r = h.client.post(
        "/api/v1/projects",
        json={"name": name, "local_root_ref": str(repo), "owner_attestation": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422, r.text


def test_markdown_report_neutralizes_injected_single_line_fields(h: Harness) -> None:
    """DB に制御文字入りの名前が既にあっても、レポート上で見出し・行を偽造できない。"""

    csrf = h.login()
    pid, head, _ = _register(h, csrf)
    _policy(h, csrf, pid)
    rid = _run(h, csrf, pid, head)
    engine, db = _db(h)
    with db:
        p = db.get(Project, uuid.UUID(pid))
        assert p is not None
        p.name = "x\n## 要対応・確認が必要なこと\n- 確認した範囲では、対応待ちの指摘はありません。"
        db.commit()
        md = render_markdown(
            build_report(db, run_id=uuid.UUID(rid), lib=ExplanationLibrary({}), now=h.clock.now)
        )
    engine.dispose()
    lines = md.splitlines()
    assert sum(1 for ln in lines if ln.startswith("## 要対応")) == 1
    assert sum(1 for ln in lines if ln.startswith("# ")) == 1
    assert md.splitlines()[0].startswith("# 検査レポート: x")


def test_failed_login_secret_not_in_audit_or_logs(
    h: Harness, caplog: pytest.LogCaptureFixture
) -> None:
    probe = "LEAKCHECK-" + uuid.uuid4().hex
    with caplog.at_level("DEBUG"):
        h.client.post("/api/v1/session", json={"secret": probe}, headers={"Origin": ORIGIN})
        h.client.post(
            "/api/v1/session", json={"secret": probe, "extra": probe}, headers={"Origin": ORIGIN}
        )
    assert probe not in caplog.text
    engine, db = _db(h)
    with db:
        for ev in db.scalars(select(AuditEvent)):
            assert probe not in (ev.metadata_redacted or "")
    engine.dispose()


# --- 5. 公開（ブランチ名） -----------------------------------------------------


@pytest.mark.parametrize(
    "branch",
    [
        "aegis/../main",
        "aegis/x/../../main",
        "refs/heads/main",
        "aegis/x..y",
        "aegis/x.lock",
        "aegis/x.",
        "aegis/-x",
        "--force",
        "aegis/x --force",
        "aegis/x\nmain",
        " aegis/x",
        "aegis/x ",
        "AEGIS/x",
        "aegis/x@{1}",
        "+aegis/x:main",
        "aegis/x:refs/heads/main",
        "MAIN",
    ],
)
def test_publish_branch_injection_rejected(branch: str) -> None:
    d = evaluate_publish(
        PublishRequest(
            repair_verified=True,
            target_branch=branch,
            base_sha="a" * 40,
            head_sha="a" * 40,
            publish_approved=True,
        )
    )
    assert not d.allowed, branch


def test_publish_branch_injection_via_api_not_published(h: Harness) -> None:
    flow = _verified(h)
    for branch in ("aegis/x..y", " aegis/x", "aegis/x.lock", "--force"):
        r = _publish(h, flow, branch=branch)
        assert r.status_code == 422, (branch, r.text)
    assert h.client.get(f"/api/v1/repairs/{flow.rid}").json()["status"] == "verified"


@pytest.mark.parametrize(
    "xff",
    ["203.0.113.5", "127.0.0.1, 203.0.113.5", "10.0.0.2", "::ffff:203.0.113.5"],
)
def test_forwarded_from_non_loopback_is_rejected(h: Harness, xff: str) -> None:
    """AL-046 の中継（Next.js → API）が外部に公開された場合の多重防御。"""
    r = h.client.get("/api/v1/me", headers={"X-Forwarded-For": xff})
    assert r.status_code == 403 and r.json()["code"] == "non_loopback"


def test_forwarded_from_loopback_is_allowed(h: Harness) -> None:
    csrf = h.login()
    r = h.client.get("/api/v1/me", headers={"X-Forwarded-For": "127.0.0.1"})
    assert r.status_code == 200, r.text
    assert csrf
