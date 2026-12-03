"""AL-119（AL-101 G4-F8〜F11・F14〜F16）: AI への送信の承認と送信先の制限の回帰試験。

- G4-F8/F9: AI エージェント CLI（claude_code_cli / codex_cli）は、了承の設定が無ければ
  設定の読み込みで拒否し、了承があっても隔離が未検証の間は下書き・送信を拒否する（監査に残す）。
- G4-F10: 送信の承認は 1 回だけ使える（失敗のあとの再送は拒否し、下書きからやり直す）。承認の記録は
  サーバーに残り、送る内容（マスク後）と送信先・モデルのダイジェスト・ポリシー版・期限に結び付く。
- G4-F11: 端末外の HTTP 提供元で単価が 0（未設定）なら、設定の読み込みと送信の両方で拒否する。
- G4-F14: 並行して送っても、金額の予算を超えて送らない（書き込みロックを取ったあとに予約する）。
- G4-F15: 承認のダイジェストは接続先の全体（scheme・host・port・path）に結び付く。
- G4-F16: 下書きのあとに AI の許可を取り消すと、送信は拒否され監査に残る。

127.0.0.1 の偽モデルサーバーと偽の CLI 実行ファイルだけを使う
（外部ネットワーク・実 CLI は使わない）。
"""

from __future__ import annotations

import dataclasses
import json
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select, update

from aegis_adapters.model import ModelInput
from aegis_adapters.model_factory import build_model_adapter
from aegis_adapters.model_remote import ModelCallFailed, ModelConfig, ModelConfigError
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import AuditEvent, ModelRun, Policy, Repair, SendApproval
from aegis_api.repairs import SEND_APPROVAL_TTL
from aegis_api.settings import Settings, load_settings
from tests.agent_cli_support import FakeCli, claude_envelope, codex_events, make_fake_cli
from tests.api_support import Harness, make_harness
from tests.integration.test_repairs_send import SHA, _seed
from tests.model_server_support import FakeModelServer, fake_api_key, proposal_json, serve

pytestmark = pytest.mark.safety

KEY_ENV = "AEGIS_TEST_MODEL_KEY"
IMAGE = "sha256:" + "cd" * 32
# 隔離の実測が無いため、試験だけが「検証済み」とみなす（config.toml からは設定できない）
CLI_GATE_OPEN = {"accept_agent_cli_providers": True, "test_only_agent_cli_isolation_verified": True}


@pytest.fixture(autouse=True)
def _fake_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(KEY_ENV, fake_api_key())


def _http_cfg(srv: FakeModelServer, **kw: object) -> ModelConfig:
    return ModelConfig(
        provider="openai_compatible",
        base_url=srv.base_url,
        model="local-coder",
        api_key_env=KEY_ENV,
        **kw,  # type: ignore[arg-type]
    )


def _claude_cfg(fake: FakeCli, **kw: object) -> ModelConfig:
    base: dict[str, object] = {"provider": "claude_code_cli", "binary": str(fake.path), "model": ""}
    base.update(kw)
    return ModelConfig(**base)  # type: ignore[arg-type]


def _codex_cfg(fake: FakeCli, auth: Path) -> ModelConfig:
    return ModelConfig(
        provider="codex_cli",
        container_runtime=str(fake.path),
        container_image=IMAGE,
        codex_auth_file=str(auth),
        model="",
        max_ai_calls=5,
    )


@contextmanager
def _setup(
    tmp_path: Path, cfg: ModelConfig, *, budget: int | None = 5_000_000, **settings_kw: object
) -> Iterator[tuple[Harness, str, str, str]]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    for h in make_harness(
        tmp_path,
        allowed_roots=(allowed,),
        accept_static_container_boundary=True,
        model=cfg,
        **settings_kw,  # type: ignore[arg-type]
    ):
        csrf, pid, fid = _seed(h, allowed, ai=True, budget_micros=budget)
        yield h, csrf, pid, fid


def _draft(h: Harness, csrf: str, fid: str, excerpt: str = "run(x)"):  # type: ignore[no-untyped-def]
    return h.client.post(
        f"/api/v1/findings/{fid}/repairs",
        json={"base_sha": SHA, "code_excerpt": excerpt, "summary": "要約"},
        headers=h.write_headers(csrf),
    )


def _ok_draft(h: Harness, csrf: str, fid: str, excerpt: str = "run(x)") -> dict:  # type: ignore[type-arg]
    r = _draft(h, csrf, fid, excerpt)
    assert r.status_code == 202, r.text
    return r.json()  # type: ignore[no-any-return]


def _send(h: Harness, csrf: str, draft: dict, excerpt: str = "run(x)"):  # type: ignore[no-untyped-def,type-arg]
    return h.client.post(
        f"/api/v1/repairs/{draft['repair_id']}/send",
        json={"approved_digest": draft["send_digest"], "code_excerpt": excerpt, "summary": "要約"},
        headers=h.write_headers(csrf),
    )


def _rows(h: Harness) -> tuple[list[ModelRun], list[AuditEvent], list[SendApproval]]:
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            runs = list(db.scalars(select(ModelRun).order_by(ModelRun.created_at)))
            audits = list(db.scalars(select(AuditEvent).order_by(AuditEvent.timestamp)))
            approvals = list(db.scalars(select(SendApproval)))
            db.expunge_all()
            return runs, audits, approvals
    finally:
        engine.dispose()


def _send_audits(h: Harness) -> list[dict[str, object]]:
    return [
        {"outcome": a.outcome, **json.loads(a.metadata_redacted)}
        for a in _rows(h)[1]
        if a.action == "repair.send"
    ]


# -- G4-F8 / G4-F9: AI エージェント CLI は既定で使えない ----------------------------------


def test_agent_cli_refused_at_configuration_without_acknowledgement(tmp_path: Path) -> None:
    claude = make_fake_cli(tmp_path / "bin", "claude", claude_envelope())
    docker = make_fake_cli(tmp_path / "bin", "docker", codex_events())
    auth = tmp_path / "auth.json"
    auth.write_text("{}", encoding="utf-8")
    data = tmp_path / "data"
    for cfg in (_claude_cfg(claude, max_ai_calls=5), _codex_cfg(docker, auth)):
        with pytest.raises(ValueError, match="accept_agent_cli_providers"):
            Settings(data_dir=data, model=cfg)
    data.mkdir()
    toml = f'[model]\nprovider = "claude_code_cli"\nbinary = "{claude.path}"\nmax_ai_calls = 5\n'
    (data / "config.toml").write_text(toml, encoding="utf-8")
    with pytest.raises(ValueError, match="accept_agent_cli_providers"):
        load_settings(data)
    # 了承は真偽値だけ。隔離の検証済みは config.toml からは設定できない
    (data / "config.toml").write_text("accept_agent_cli_providers = 1\n" + toml, encoding="utf-8")
    with pytest.raises(ValueError, match="accept_agent_cli_providers must be boolean"):
        load_settings(data)
    (data / "config.toml").write_text(
        "accept_agent_cli_providers = true\ntest_only_agent_cli_isolation_verified = true\n" + toml,
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="test_only_agent_cli_isolation_verified"):
        load_settings(data)
    # 了承だけなら起動はするが、隔離は未検証のまま（注意として残す）
    (data / "config.toml").write_text(
        "accept_agent_cli_providers = true\n" + toml, encoding="utf-8"
    )
    s = load_settings(data)
    assert s.accept_agent_cli_providers is True
    assert s.test_only_agent_cli_isolation_verified is False
    assert s.agent_cli_refusal == "agent_cli_unverified"
    assert "agent_cli_unverified" in s.config_notices
    # 既定（mock）や HTTP の提供方式には影響しない
    assert Settings(data_dir=data).agent_cli_refusal is None


def test_agent_cli_adapter_not_built_without_gate(tmp_path: Path) -> None:
    claude = make_fake_cli(tmp_path / "bin", "claude", claude_envelope())
    docker = make_fake_cli(tmp_path / "bin", "docker", codex_events())
    auth = tmp_path / "auth.json"
    auth.write_text("{}", encoding="utf-8")
    for cfg in (_claude_cfg(claude, max_ai_calls=5), _codex_cfg(docker, auth)):
        with pytest.raises(ModelConfigError, match="agent_cli_not_accepted"):
            build_model_adapter(cfg)
        with pytest.raises(ModelConfigError, match="agent_cli_unverified"):
            build_model_adapter(cfg, agent_cli_accepted=True)
        model = build_model_adapter(cfg, agent_cli_accepted=True, agent_cli_isolation_verified=True)
        assert model.name == "cli-default"
    assert claude.calls() == [] and docker.calls() == []


def test_agent_cli_refused_at_draft_and_send_while_isolation_unverified(tmp_path: Path) -> None:
    claude = make_fake_cli(tmp_path / "bin", "claude", claude_envelope())
    cfg = _claude_cfg(claude, max_ai_calls=5)
    with _setup(tmp_path, cfg, **CLI_GATE_OPEN) as (h, csrf, _pid, fid):
        draft = _ok_draft(h, csrf, fid)
        app = h.client.app
        settings = app.state.settings  # type: ignore[attr-defined]
        # 了承はあるが隔離は未検証（製品の既定の状態）
        app.state.settings = dataclasses.replace(  # type: ignore[attr-defined]
            settings, test_only_agent_cli_isolation_verified=False
        )
        r = _send(h, csrf, draft)
        assert r.status_code == 403 and r.json()["code"] == "send_not_allowed"
        assert "agent_cli_unverified" in r.json()["message"]
        r = _draft(h, csrf, fid)
        assert r.status_code == 403 and "agent_cli_unverified" in r.json()["message"]
        assert claude.calls() == []
        runs, _audits, approvals = _rows(h)
        assert runs == [] and approvals == []
        [denied] = _send_audits(h)
        assert denied["outcome"] == "denied"
        assert denied["reason"] == "agent_cli_unverified"
        # 試験で検証済みとみなしたときだけ送れる（既存の経路は変わらない）
        app.state.settings = settings  # type: ignore[attr-defined]
        assert _send(h, csrf, draft).status_code == 202
        assert len(claude.calls()) == 1


# -- G4-F10: 承認は 1 回だけ・サーバーに記録・期限付き -------------------------------------


def test_send_approval_is_recorded_and_single_use_after_failure(tmp_path: Path) -> None:
    srv = FakeModelServer(kind="openai", content="not json at all")
    with serve(srv), _setup(tmp_path, _http_cfg(srv)) as (h, csrf, _pid, fid):
        draft = _ok_draft(h, csrf, fid)
        r = _send(h, csrf, draft)
        assert r.status_code == 502 and r.json()["code"] == "model_call_failed"
        assert len(srv.requests) == 1
        _runs, _audits, [approval] = _rows(h)
        assert str(approval.repair_id) == draft["repair_id"]
        assert approval.subject_digest == draft["send_digest"]
        assert approval.actor
        assert approval.expires_at > approval.created_at
        engine = make_engine(h.settings.db_path)
        with make_session_factory(engine)() as db:
            pol = db.scalars(select(Policy)).one()
            assert approval.policy_digest == pol.digest
        engine.dispose()
        # 同じ承認（同じ下書き・同じダイジェスト）での再送は拒否し、何も送らない
        srv.content = proposal_json()
        r = _send(h, csrf, draft)
        assert r.status_code == 403 and "send_approval_used" in r.json()["message"], r.text
        assert len(srv.requests) == 1
        assert _send_audits(h)[-1] == {
            "outcome": "denied",
            "reason": "send_approval_used",
            "provider": "openai_compatible",
            "host": draft["destination"]["host"],
            "model": "local-coder",
            "data_location": "local",
            "endpoint": f"http://127.0.0.1:{srv.port}/v1",
        }
        # 再送には新しい下書き（新しいプレビューの確認と承認）が要る
        d2 = _ok_draft(h, csrf, fid)
        assert _send(h, csrf, d2).status_code == 202
        assert len(srv.requests) == 2
        assert len(_rows(h)[2]) == 2


def test_send_approval_expires(tmp_path: Path) -> None:
    srv = FakeModelServer(kind="openai", content=proposal_json())
    with serve(srv), _setup(tmp_path, _http_cfg(srv)) as (h, csrf, _pid, fid):
        draft = _ok_draft(h, csrf, fid)
        h.clock.advance(seconds=SEND_APPROVAL_TTL.total_seconds() + 1)
        r = _send(h, csrf, draft)
        assert r.status_code == 403 and "send_approval_expired" in r.json()["message"], r.text
        assert srv.requests == [] and _rows(h)[2] == []
        assert _send_audits(h)[-1]["reason"] == "send_approval_expired"
        d2 = _ok_draft(h, csrf, fid)
        assert _send(h, csrf, d2).status_code == 202


# -- G4-F11: 端末外の提供元で単価 0 は拒否 --------------------------------------------------


def test_external_http_provider_without_prices_refused_at_configuration(tmp_path: Path) -> None:
    ext = {"base_url": "https://model.invalid/v1", "model": "m", "api_key_env": KEY_ENV}
    for prices in ({}, {"input_micros_per_1k": 1}, {"output_micros_per_1k": 1}):
        cfg = ModelConfig(provider="openai_compatible", **ext, **prices)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="without prices"):
            Settings(data_dir=tmp_path, model=cfg)
    priced = ModelConfig(
        provider="anthropic",
        base_url="https://model.invalid/v1",
        model="m",
        api_key_env=KEY_ENV,
        input_micros_per_1k=3,
        output_micros_per_1k=15,
    )
    assert Settings(data_dir=tmp_path, model=priced).model is priced
    # ループバック（この端末内）は単価 0 のままでよい
    local = ModelConfig(provider="openai_compatible", base_url="http://127.0.0.1:1/v1", model="m")
    assert Settings(data_dir=tmp_path, model=local).model is local
    data = tmp_path / "data"
    data.mkdir()
    (data / "config.toml").write_text(
        '[model]\nprovider = "openai_compatible"\nbase_url = "https://model.invalid/v1"\n'
        'model = "m"\ninput_micros_per_1k = 0  # 料金表から設定\noutput_micros_per_1k = 0\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="without prices"):
        load_settings(data)


def test_external_http_provider_without_prices_refused_at_send(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import urllib.request

    def no_network(*a: object, **k: object) -> None:
        raise AssertionError("must refuse before opening a connection")

    # 端末外の宛先（.invalid）へは、退行しても接続しない
    monkeypatch.setattr(urllib.request, "build_opener", no_network)
    ext = ModelConfig(provider="openai_compatible", base_url="https://model.invalid/v1", model="m")
    # 送信の直前（アダプターの最下層）でも、接続する前に拒否する
    with pytest.raises(ModelCallFailed) as e:
        build_model_adapter(ext).propose(_model_input())
    assert e.value.code == "ai_price_unknown" and e.value.sent is False
    srv = FakeModelServer(kind="openai", content=proposal_json())
    with serve(srv), _setup(tmp_path, _http_cfg(srv)) as (h, csrf, _pid, fid):
        app = h.client.app
        settings = app.state.settings  # type: ignore[attr-defined]
        # 設定オブジェクトが検証のあとで書き換えられた場合（多重防御）
        tampered = dataclasses.replace(settings)
        object.__setattr__(tampered, "model", ext)
        app.state.settings = tampered  # type: ignore[attr-defined]
        draft = _ok_draft(h, csrf, fid)
        r = _send(h, csrf, draft)
        assert r.status_code == 403 and "ai_price_unknown" in r.json()["message"], r.text
        assert _rows(h)[0] == [] and _rows(h)[2] == []
        assert _send_audits(h)[-1]["reason"] == "ai_price_unknown"


def _model_input() -> ModelInput:
    return ModelInput("summary", "run(x)", "app/x.py", "rule")


# -- G4-F14: 並行送信で予算を超えない -------------------------------------------------------


def test_concurrent_sends_do_not_overrun_money_budget(tmp_path: Path) -> None:
    srv = FakeModelServer(kind="openai", content=proposal_json(), delay=0.6)
    prices = {"input_micros_per_1k": 1000, "output_micros_per_1k": 1000, "max_output_tokens": 1000}
    # 予算 1,500 micros: 見積もり（約 1,2xx）で 1 回だけ送れる
    with (
        serve(srv),
        _setup(tmp_path, _http_cfg(srv, **prices), budget=1_500) as (
            h,
            csrf,
            _pid,
            fid,
        ),
    ):
        drafts = [_ok_draft(h, csrf, fid, f"run({i})") for i in range(2)]
        barrier = threading.Barrier(2)
        codes: list[int] = []

        def send(i: int) -> None:
            barrier.wait()
            codes.append(_send(h, csrf, drafts[i], f"run({i})").status_code)

        threads = [threading.Thread(target=send, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        assert sorted(codes) == [202, 403], codes
        assert len(srv.requests) == 1
        runs = _rows(h)[0]
        assert [r.status for r in runs] == ["succeeded"]
        assert sum(r.cost_estimate_micros for r in runs) <= 1_500


def test_concurrent_sends_do_not_overrun_call_budget(tmp_path: Path) -> None:
    claude = make_fake_cli(tmp_path / "bin", "claude", claude_envelope(), sleep=0.6)
    cfg = _claude_cfg(claude, max_ai_calls=1)
    with _setup(tmp_path, cfg, **CLI_GATE_OPEN) as (h, csrf, _pid, fid):
        drafts = [_ok_draft(h, csrf, fid, f"run({i})") for i in range(2)]
        barrier = threading.Barrier(2)
        codes: list[int] = []

        def send(i: int) -> None:
            barrier.wait()
            codes.append(_send(h, csrf, drafts[i], f"run({i})").status_code)

        threads = [threading.Thread(target=send, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        assert sorted(codes) == [202, 403], codes
        assert len(claude.calls()) == 1


# -- G4-F15: 接続先の全体に結び付く ---------------------------------------------------------


def test_approval_binds_full_endpoint(tmp_path: Path) -> None:
    srv = FakeModelServer(kind="openai", content=proposal_json())
    with serve(srv), _setup(tmp_path, _http_cfg(srv)) as (h, csrf, _pid, fid):
        draft = _ok_draft(h, csrf, fid)
        preview = json.loads(draft["send_preview"])
        assert preview["destination"]["endpoint"] == f"http://127.0.0.1:{srv.port}/v1"
        app = h.client.app
        settings = app.state.settings  # type: ignore[attr-defined]
        for base_url in (
            f"http://127.0.0.1:{srv.port}/v2",  # パスだけ違う
            f"http://127.0.0.1:{srv.port}/v1/other",
        ):
            changed = dataclasses.replace(settings.model, base_url=base_url)
            app.state.settings = dataclasses.replace(settings, model=changed)  # type: ignore[attr-defined]
            r = _send(h, csrf, draft)
            assert r.status_code == 403 and "send_approval_mismatch" in r.json()["message"]
        assert srv.requests == []
        app.state.settings = settings  # type: ignore[attr-defined]
        assert _send(h, csrf, draft).status_code == 202


# -- G4-F16: 下書きのあとの許可の取り消し ---------------------------------------------------


Revoke = Callable[[Harness, str, str], None]


def _revoke_ai_by_new_policy(h: Harness, csrf: str, pid: str) -> None:
    h.clock.advance(seconds=1)
    r = h.client.put(
        f"/api/v1/projects/{pid}/policy",
        json={
            "allowed_profile": "python-static-v1",
            "allowed_operations": ["start_static_scan", "request_ai_repair"],
            "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
            "ai_enabled": False,
            "max_ai_cost_micros": 5_000_000,
        },
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text


def _revoke_policy(h: Harness, csrf: str, pid: str) -> None:
    engine = make_engine(h.settings.db_path)
    with make_session_factory(engine)() as db:
        db.execute(update(Policy).values(revoked_at=h.clock.now))
        db.commit()
    engine.dispose()


@pytest.mark.parametrize(
    ("revoke", "reason"),
    [(_revoke_ai_by_new_policy, "ai_disabled"), (_revoke_policy, "policy_revoked")],
)
def test_revoking_ai_between_draft_and_send_refuses_http(
    tmp_path: Path, revoke: Revoke, reason: str
) -> None:
    srv = FakeModelServer(kind="openai", content=proposal_json())
    with serve(srv), _setup(tmp_path, _http_cfg(srv)) as (h, csrf, pid, fid):
        draft = _ok_draft(h, csrf, fid)
        revoke(h, csrf, pid)
        r = _send(h, csrf, draft)
        assert r.status_code == 403 and reason in r.json()["message"], r.text
        assert srv.requests == []
        runs, _audits, approvals = _rows(h)
        assert runs == [] and approvals == []
        last = _send_audits(h)[-1]
        assert last["outcome"] == "denied" and reason in str(last["reason"])


@pytest.mark.parametrize(
    ("revoke", "reason"),
    [(_revoke_ai_by_new_policy, "ai_disabled"), (_revoke_policy, "policy_revoked")],
)
def test_revoking_ai_between_draft_and_send_refuses_cli(
    tmp_path: Path, revoke: Revoke, reason: str
) -> None:
    claude = make_fake_cli(tmp_path / "bin", "claude", claude_envelope())
    with _setup(tmp_path, _claude_cfg(claude, max_ai_calls=5), **CLI_GATE_OPEN) as (
        h,
        csrf,
        pid,
        fid,
    ):
        draft = _ok_draft(h, csrf, fid)
        revoke(h, csrf, pid)
        r = _send(h, csrf, draft)
        assert r.status_code == 403 and reason in r.json()["message"], r.text
        assert claude.calls() == []
        runs, _audits, approvals = _rows(h)
        assert runs == [] and approvals == []
        last = _send_audits(h)[-1]
        assert last["outcome"] == "denied" and reason in str(last["reason"])


def test_repair_rows_untouched_by_denials(tmp_path: Path) -> None:
    """拒否（承認の使用済み・期限切れ・取り消し）は下書きの状態を変えない。"""

    srv = FakeModelServer(kind="openai", content=proposal_json())
    with serve(srv), _setup(tmp_path, _http_cfg(srv)) as (h, csrf, pid, fid):
        draft = _ok_draft(h, csrf, fid)
        _revoke_policy(h, csrf, pid)
        assert _send(h, csrf, draft).status_code == 403
        engine = make_engine(h.settings.db_path)
        with make_session_factory(engine)() as db:
            assert [r.status for r in db.scalars(select(Repair))] == ["draft"]
        engine.dispose()
