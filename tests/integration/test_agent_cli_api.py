"""AL-050 / ADR-022: ローカル AI エージェント CLI を API 経由で通す試験。

偽の claude / docker 実行ファイルだけを使う（本物の CLI・ネットワーク・ログイン情報は使わない）。
送信承認（送信先込みダイジェスト）・回数予算・失敗時の記録が既存の提供方式と同じく効くことを確認する。
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters.model_remote import ModelConfig
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import AuditEvent, ModelRun, Repair
from tests.agent_cli_support import FakeCli, claude_envelope, codex_events, make_fake_cli
from tests.api_support import Harness, make_harness
from tests.integration.test_repairs_send import SHA, _seed

pytestmark = pytest.mark.safety

IMAGE = "sha256:" + "ef" * 32


def _claude(fake: FakeCli, **kw: object) -> ModelConfig:
    base: dict[str, object] = {"provider": "claude_code_cli", "binary": str(fake.path), "model": ""}
    base.update(kw)
    return ModelConfig(**base)  # type: ignore[arg-type]


@contextmanager
def _setup(
    tmp_path: Path, cfg: ModelConfig, *, budget: int | None = 1_000_000
) -> Iterator[tuple[Harness, str, str]]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    for h in make_harness(
        tmp_path,
        allowed_roots=(allowed,),
        accept_static_container_boundary=True,
        model=cfg,
        # AL-119: CLI は了承と隔離の検証が無ければ使えない。隔離の実測は無いため、試験だけが開ける
        accept_agent_cli_providers=True,
        test_only_agent_cli_isolation_verified=True,
    ):
        csrf, _pid, fid = _seed(h, allowed, ai=True, budget_micros=budget)
        yield h, csrf, fid


def _draft(h: Harness, csrf: str, fid: str, excerpt: str = "run(x)") -> dict:  # type: ignore[type-arg]
    r = h.client.post(
        f"/api/v1/findings/{fid}/repairs",
        json={"base_sha": SHA, "code_excerpt": excerpt, "summary": "要約"},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 202, r.text
    return r.json()  # type: ignore[no-any-return]


def _send(h: Harness, csrf: str, draft: dict, excerpt: str = "run(x)"):  # type: ignore[no-untyped-def,type-arg]
    return h.client.post(
        f"/api/v1/repairs/{draft['repair_id']}/send",
        json={"approved_digest": draft["send_digest"], "code_excerpt": excerpt, "summary": "要約"},
        headers=h.write_headers(csrf),
    )


def _rows(h: Harness) -> tuple[list[ModelRun], list[AuditEvent], list[Repair]]:
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            runs = list(db.scalars(select(ModelRun).order_by(ModelRun.created_at)))
            audits = list(db.scalars(select(AuditEvent).order_by(AuditEvent.timestamp)))
            repairs = list(db.scalars(select(Repair)))
            db.expunge_all()
            return runs, audits, repairs
    finally:
        engine.dispose()


def test_claude_cli_send_end_to_end(tmp_path: Path) -> None:
    fake = make_fake_cli(tmp_path / "bin", "claude", claude_envelope())
    with _setup(tmp_path, _claude(fake, model="sonnet", max_ai_calls=3)) as (h, csrf, fid):
        draft = _draft(h, csrf, fid)
        assert draft["destination"] == {
            "provider": "claude_code_cli",
            "host": "claude-code-cli",
            "model": "sonnet",
            "data_location": "external",
        }
        assert json.loads(draft["send_preview"])["destination"]["provider"] == "claude_code_cli"
        r = _send(h, csrf, draft)
        assert r.status_code == 202, r.text
        assert r.json()["candidate_diff"].startswith("diff --git")
        assert len(fake.calls()) == 1
        runs, audits, _ = _rows(h)
        [run] = runs
        assert (run.provider, run.model, run.status, run.cost_estimate_micros) == (
            "claude_code_cli",
            "sonnet",
            "succeeded",
            0,
        )
        meta = json.loads(audits[-1].metadata_redacted)
        assert meta["provider"] == "claude_code_cli" and meta["data_location"] == "external"
        assert meta["num_turns"] == 1 and meta["reported_cost_usd"] == "0.012300"
        assert isinstance(meta["duration_ms"], int)


def test_send_refused_without_call_budget(tmp_path: Path) -> None:
    fake = make_fake_cli(tmp_path / "bin", "claude", claude_envelope())
    with _setup(tmp_path, _claude(fake)) as (h, csrf, fid):  # max_ai_calls 未設定
        r = _send(h, csrf, _draft(h, csrf, fid))
        assert r.status_code == 403 and "ai_call_budget_unknown" in r.json()["message"]
        assert fake.calls() == []


def test_send_refused_without_money_budget(tmp_path: Path) -> None:
    fake = make_fake_cli(tmp_path / "bin", "claude", claude_envelope())
    with _setup(tmp_path, _claude(fake, max_ai_calls=5), budget=None) as (h, csrf, fid):
        r = _send(h, csrf, _draft(h, csrf, fid))
        assert r.status_code == 403 and "budget_unknown" in r.json()["message"]
        assert fake.calls() == []


def test_call_budget_exhausted_including_failed_calls(tmp_path: Path) -> None:
    fake = make_fake_cli(tmp_path / "bin", "claude", claude_envelope(), exit_code=2)
    with _setup(tmp_path, _claude(fake, max_ai_calls=2)) as (h, csrf, fid):
        draft = _draft(h, csrf, fid)
        r = _send(h, csrf, draft)
        assert r.status_code == 502 and "cli_exit_nonzero" in r.json()["message"]
        runs, audits, repairs = _rows(h)
        assert [x.status for x in runs] == ["failed"] and runs[0].provider == "claude_code_cli"
        assert repairs[0].status == "draft"
        assert json.loads(audits[-1].metadata_redacted)["reason"] == "cli_exit_nonzero"
        fake.path.write_text(fake.path.read_text().replace("sys.exit(2)", "sys.exit(0)"))
        # AL-119（G4-F10）: 同じ承認での再送は拒否（送らない）。再送には新しい下書きと承認が要る
        r = _send(h, csrf, draft)
        assert r.status_code == 403 and "send_approval_used" in r.json()["message"]
        assert len(fake.calls()) == 1
        assert (
            _send(h, csrf, _draft(h, csrf, fid)).status_code == 202
        )  # 2 回目（失敗も 1 回と数える）
        r = _send(h, csrf, _draft(h, csrf, fid))
        assert r.status_code == 403 and "ai_call_budget_exhausted" in r.json()["message"]
        assert len(fake.calls()) == 2


def test_per_call_units(tmp_path: Path) -> None:
    fake = make_fake_cli(tmp_path / "bin", "claude", claude_envelope())
    cfg = _claude(fake, max_ai_calls=3, per_call_budget_units=2)
    with _setup(tmp_path, cfg) as (h, csrf, fid):
        assert _send(h, csrf, _draft(h, csrf, fid)).status_code == 202
        r = _send(h, csrf, _draft(h, csrf, fid))  # 残り 1 < 2
        assert r.status_code == 403 and "ai_call_budget_exhausted" in r.json()["message"]
        assert len(fake.calls()) == 1


def test_changing_cli_destination_invalidates_approval(tmp_path: Path) -> None:
    claude = make_fake_cli(tmp_path / "bin", "claude", claude_envelope())
    docker = make_fake_cli(tmp_path / "bin", "docker", codex_events())
    auth = tmp_path / "auth.json"
    auth.write_text("{}", encoding="utf-8")
    codex = ModelConfig(
        provider="codex_cli",
        container_runtime=str(docker.path),
        container_image=IMAGE,
        codex_auth_file=str(auth),
        model="",
        max_ai_calls=5,
    )
    with _setup(tmp_path, _claude(claude, max_ai_calls=5)) as (h, csrf, fid):
        draft = _draft(h, csrf, fid)
        app = h.client.app
        settings = app.state.settings  # type: ignore[attr-defined]
        for changed in (dataclasses.replace(settings.model, model="opus"), codex):
            app.state.settings = dataclasses.replace(settings, model=changed)  # type: ignore[attr-defined]
            r = _send(h, csrf, draft)
            assert r.status_code == 403 and "send_approval_mismatch" in r.json()["message"]
        assert claude.calls() == [] and docker.calls() == []
        # Codex 用に下書きし直せば Codex（コンテナ）へ送れる
        app.state.settings = dataclasses.replace(settings, model=codex)  # type: ignore[attr-defined]
        d2 = _draft(h, csrf, fid)
        assert d2["destination"]["provider"] == "codex_cli"
        assert d2["destination"]["host"] == "codex-cli"
        assert _send(h, csrf, d2).status_code == 202
        assert len(docker.calls()) == 1 and claude.calls() == []


def test_tool_use_envelope_gives_no_proposal(tmp_path: Path) -> None:
    denial = ({"tool_name": "Bash", "tool_use_id": "t", "tool_input": {"command": "id"}},)
    fake = make_fake_cli(tmp_path / "bin", "claude", claude_envelope(permission_denials=denial))
    with _setup(tmp_path, _claude(fake, max_ai_calls=5)) as (h, csrf, fid):
        r = _send(h, csrf, _draft(h, csrf, fid))
        assert r.status_code == 502 and "cli_tool_use_detected" in r.json()["message"]
        _runs, _audits, repairs = _rows(h)
        assert repairs[0].status == "draft" and repairs[0].rationale is None
