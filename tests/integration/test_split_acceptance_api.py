"""AL-075 / ADR-028: 受け入れ設定の分割と取り込みの独自の操作を API で確かめる。

- 「静的境界は受け入れ / テスト実行は受け入れない」構成: 静的検査の事前確認は許可、
  verify-run はテストを実行せず判定は verified にならない。応答と説明で理由を示す（T03-S7）。
- 取り込みは ``import_findings`` で判定し、境界に依らない。検査の開始だけを許可した既存の
  ポリシーでは拒否のまま。新しい版で許可すると取り込める。監査の操作名は import_findings
  （T03-S8, S9）。
- 旧キーで起動しても既存のポリシーの行は書き換わらない（T03-S11）。旧キーは起動時に監査に残る。

合成リポジトリと決定的な代役（検査器・テスト実行器）だけを使う。docker は使わない。
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from aegis_api.auth import CSRF_COOKIE
from aegis_api.cli import cmd_worker
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.migrate import upgrade
from aegis_api.db.models import AuditEvent, Policy
from aegis_api.main import create_app
from aegis_api.settings import load_settings
from aegis_core.safety import BoundaryStatus
from aegis_core.verification import TestOutcome as Outcome
from tests.api_support import BASE_URL, ORIGIN, Harness, make_harness
from tests.integration.test_verify_worker import FIX, Ctx, _approve, _setup, _verify
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

PROFILE = "python-static-v1"
APP_FILES = {"app/main.py": "print('hello')\n"}


@dataclass
class RecordingRunner:
    calls: list[str] = field(default_factory=list)

    def run(self, snapshot_root: Path) -> Outcome:
        self.calls.append(snapshot_root.name)
        return Outcome.PASSED

    def run_repro(self, snapshot_root: Path) -> Outcome:
        self.calls.append("repro:" + snapshot_root.name)
        return Outcome.UNKNOWN


def _pid(c: Ctx) -> str:
    (item,) = c.h.client.get("/api/v1/projects").json()["items"]
    return str(item["id"])


def _preflight(h: Harness, csrf: str, pid: str, op: str) -> dict[str, Any]:
    r = h.client.post(
        f"/api/v1/projects/{pid}/preflight",
        json={"operation": op, "profile": PROFILE},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    return body


# --- 静的境界のみ（テスト実行は受け入れない）: verified にならず、理由を示す（T03-S7） -------


def test_static_only_allows_scan_but_verification_is_not_verified(tmp_path: Path) -> None:
    for c in _setup(tmp_path, accept=False):
        assert c.h.settings.accept_static_container_boundary is True
        assert c.h.settings.accept_target_test_execution is False
        assert c.h.client.app.state.static_boundary is BoundaryStatus.VERIFIED  # type: ignore[attr-defined]
        pid = _pid(c)
        pre = _preflight(c.h, c.csrf, pid, "start_static_scan")
        assert pre["allowed"] is True and pre["reasons"] == []
        runner = RecordingRunner()
        c.h.client.app.state.verify_test_runner = runner  # type: ignore[attr-defined]
        _approve(c, FIX)
        r = _verify(c)
        assert r.status_code == 200, r.text
        body = r.json()
        # 検査の再実行は行われたが、テストは実行していない → unknown（verified にならない）
        assert body["result"] == "unknown" and body["status"] != "verified"
        assert "baseline_tests_not_passed" in body["reasons"]
        assert "candidate_tests_not_passed" in body["reasons"]
        assert body["tests_not_run"] == "tests_not_accepted"
        assert runner.calls == []  # 対象のテストは 1 度も動いていない
        # 画面が表示する説明（固定文）に、テスト実行の受け入れと静的検査だけの構成の説明がある
        detail = c.h.client.get(f"/api/v1/repairs/{c.repair_id}/verification").json()
        actions = {x["code"]: x["action"] for x in detail["explanation"]["reasons"]}
        for code in ("baseline_tests_not_passed", "candidate_tests_not_passed"):
            assert "accept_target_test_execution" in actions[code]
            assert "静的検査だけを受け入れ" in actions[code]


def test_both_acceptances_run_tests_and_can_verify(tmp_path: Path) -> None:
    for c in _setup(tmp_path, accept=True):
        runner = RecordingRunner()
        c.h.client.app.state.verify_test_runner = runner  # type: ignore[attr-defined]
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["tests_not_run"] is None
        assert {"base", "candidate"} <= set(runner.calls)  # 元と候補の両方で実行した


def test_unverified_boundary_blocks_verify_even_with_both_acceptances(tmp_path: Path) -> None:
    for c in _setup(tmp_path, accept=True, static_boundary=BoundaryStatus.FAILED):
        _approve(c, FIX)
        r = _verify(c)
        assert r.status_code == 403 and "boundary" in r.json()["message"]


# --- 取り込み: import_findings で判定、境界に依らない（T03-S8, S9） ----------------------


@pytest.fixture
def h(tmp_path: Path) -> Iterator[Harness]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    # 既定の設定（受け入れはすべて偽・静的境界は測らず UNVERIFIED）
    yield from make_harness(tmp_path, allowed_roots=(allowed,))


def _register(h: Harness, csrf: str, ops: list[str]) -> tuple[str, str]:
    repo = h.settings.allowed_roots[0] / "app"
    head = make_repo(repo, APP_FILES)
    r = h.client.post(
        "/api/v1/projects",
        json={"name": "app", "local_root_ref": str(repo), "owner_attestation": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 201, r.text
    pid = str(r.json()["id"])
    _policy(h, csrf, pid, ops)
    return pid, head


def _policy(h: Harness, csrf: str, pid: str, ops: list[str]) -> None:
    r = h.client.put(
        f"/api/v1/projects/{pid}/policy",
        json={
            "allowed_profile": PROFILE,
            "allowed_operations": ops,
            "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
        },
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text


def _sarif() -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "x"}},
                "results": [
                    {
                        "ruleId": "ext.rule",
                        "level": "error",
                        "message": {"text": "external finding"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/main.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _import(client: TestClient, headers: dict[str, str], pid: str, sha: str) -> Any:
    return client.post(
        f"/api/v1/projects/{pid}/imports/sarif",
        json={"commit_sha": sha, "source_name": "ext-tool", "sarif": _sarif()},
        headers=headers,
    )


def _import_audits(h: Harness) -> list[tuple[str, dict[str, Any]]]:
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            rows = db.scalars(
                select(AuditEvent)
                .where(AuditEvent.action == "run.import")
                .order_by(AuditEvent.timestamp, AuditEvent.id)
            ).all()
            return [(e.outcome, json.loads(e.metadata_redacted)) for e in rows]
    finally:
        engine.dispose()


def _policy_rows(h: Harness) -> list[tuple[object, ...]]:
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            return [
                (
                    p.id,
                    p.project_id,
                    p.version,
                    p.allowed_profile,
                    p.allowed_operations,
                    p.expires_at,
                    p.digest,
                    p.revoked_at,
                )
                for p in db.scalars(select(Policy).order_by(Policy.version))
            ]
    finally:
        engine.dispose()


def test_old_policy_denies_import_until_new_version_allows(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, ["start_static_scan"])
    before = _policy_rows(h)
    r = _import(h.client, h.write_headers(csrf), pid, head)
    assert r.status_code == 403
    assert r.json()["message"] == "import not permitted: operation_not_permitted"
    # 事前確認でも同じ理由。境界は理由に出ない（取り込みは境界を要しない）
    pre = _preflight(h, csrf, pid, "import_findings")
    assert pre["allowed"] is False and pre["reasons"] == ["operation_not_permitted"]
    # 検査の開始は既定の設定では境界が未確認のため拒否（従来どおり）
    pre = _preflight(h, csrf, pid, "start_static_scan")
    assert pre["reasons"] == ["boundary_not_verified"]
    # 新しい版のポリシーで import_findings を明示的に許可すると取り込める
    _policy(h, csrf, pid, ["start_static_scan", "import_findings"])
    pre = _preflight(h, csrf, pid, "import_findings")
    assert pre["allowed"] is True and pre["reasons"] == [] and pre["policy_version"] == 2
    r = _import(h.client, h.write_headers(csrf), pid, head)
    assert r.status_code == 201, r.text
    audits = _import_audits(h)
    assert sorted(o for o, _ in audits) == ["denied", "success"]  # 同じ時刻（固定の時計）
    assert all(m["operation"] == "import_findings" for _, m in audits)
    # 既存のポリシーの行（版 1）は書き換えていない
    after = _policy_rows(h)
    assert after[0] == before[0] and len(after) == 2
    assert json.loads(str(after[0][4])) == ["start_static_scan"]


@pytest.mark.parametrize(
    "status", [BoundaryStatus.UNVERIFIED, BoundaryStatus.FAILED, BoundaryStatus.UNKNOWN]
)
def test_import_does_not_depend_on_boundary(tmp_path: Path, status: BoundaryStatus) -> None:
    allowed = tmp_path / "work"
    allowed.mkdir()
    for hh in make_harness(
        tmp_path,
        static_boundary=status,
        allowed_roots=(allowed,),
        accept_static_container_boundary=True,
        accept_target_test_execution=True,
    ):
        csrf = hh.login()
        pid, head = _register(hh, csrf, ["import_findings"])
        r = _import(hh.client, hh.write_headers(csrf), pid, head)
        assert r.status_code == 201, r.text


def test_import_permission_does_not_permit_scanning(h: Harness) -> None:
    csrf = h.login()
    pid, _head = _register(h, csrf, ["import_findings"])
    pre = _preflight(h, csrf, pid, "start_static_scan")
    assert "operation_not_permitted" in pre["reasons"]


# --- 旧キーでの起動: 監査に残り、既存のポリシーは書き換わらない（T03-S2, S11） -------------


def _settings_audits(db_path: Path) -> list[tuple[str, dict[str, Any]]]:
    engine = make_engine(db_path)
    try:
        with make_session_factory(engine)() as db:
            rows = db.scalars(
                select(AuditEvent).where(AuditEvent.action == "settings.notice")
            ).all()
            return [(e.actor, json.loads(e.metadata_redacted)) for e in rows]
    finally:
        engine.dispose()


def test_default_start_writes_no_settings_audit(h: Harness) -> None:
    assert _settings_audits(h.settings.db_path) == []


def test_legacy_key_start_is_audited_and_keeps_policies(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, ["start_static_scan"])
    before = _policy_rows(h)
    allowed = h.settings.allowed_roots[0]
    (h.settings.data_dir / "config.toml").write_text(
        f"allowed_roots = [{json.dumps(str(allowed))}]\naccept_container_test_boundary = true\n",
        encoding="utf-8",
    )
    settings = load_settings(h.settings.data_dir)
    assert settings.accept_static_container_boundary is True
    assert settings.accept_target_test_execution is False
    # 実測の代わりに VERIFIED を渡す（実測の条件は単体試験で確認）
    app = create_app(settings, clock=h.clock, static_boundary=BoundaryStatus.VERIFIED)
    try:
        ((actor, meta),) = _settings_audits(settings.db_path)
        assert actor == "system"
        assert meta["notices"] == ["legacy_key_alias"]
        assert meta["accept_container_test_boundary"] is True  # 旧キーの値（静的境界として読んだ）
        assert meta["accept_static_container_boundary"] is True
        assert meta["accept_target_test_execution"] is False
        assert _policy_rows(h) == before  # 起動で既存のポリシーの行は変わらない
        with TestClient(app, base_url=BASE_URL, client=("127.0.0.1", 50000)) as client:
            r = client.post(
                "/api/v1/session", json={"secret": h.secret}, headers={"Origin": ORIGIN}
            )
            assert r.status_code == 200, r.text
            headers = {"Origin": ORIGIN, "X-CSRF-Token": client.cookies.get(CSRF_COOKIE) or ""}
            # 旧キー（静的境界の別名）でも取り込みは許可されない（ポリシーの明示が必要）
            r = _import(client, headers, pid, head)
            assert r.status_code == 403 and "operation_not_permitted" in r.json()["message"]
    finally:
        app.state.engine.dispose()
    assert _policy_rows(h) == before


def test_worker_start_audits_legacy_key(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    # 旧キー false: 静的境界は測らない（docker を呼ばない）。注意は監査に残る
    (data / "config.toml").write_text("accept_container_test_boundary = false\n")
    upgrade(data / "aegis.sqlite")
    assert cmd_worker(data, once=True, interval=0, limit=1) == 0
    ((actor, meta),) = _settings_audits(data / "aegis.sqlite")
    assert actor == "worker" and meta["notices"] == ["legacy_key_alias"]
    assert meta["accept_static_container_boundary"] is False


def test_conflicting_keys_refuse_worker_start(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    (data / "config.toml").write_text(
        "accept_container_test_boundary = true\naccept_static_container_boundary = false\n"
    )
    upgrade(data / "aegis.sqlite")
    with pytest.raises(ValueError, match="conflicts"):
        cmd_worker(data, once=True, interval=0, limit=1)
    assert _settings_audits(data / "aegis.sqlite") == []
