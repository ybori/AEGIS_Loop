"""AL-059: AI 送信のマスク漏れ（SARIF のルール ID・パス）と費用の過少計上を API 経由で確認する。

127.0.0.1 の偽モデルサーバーと合成リポジトリだけを使う。外部ネットワーク・実キーは使わない。
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

import pytest

from aegis_adapters.model_remote import ModelConfig
from tests.api_support import Harness, make_harness
from tests.integration.test_model_providers_api import _db_rows, _draft, _send, _setup
from tests.model_server_support import FakeModelServer, fake_api_key, proposal_json, serve
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

KEY_ENV = "AEGIS_TEST_MODEL_KEY"
# 固定の合成値（実在しない）。どちらも既存のマスクが高エントロピーとして伏せる形
SYNTH_RULE_ID = "Rk4Tz8Wq1Ym6Hn3Vb9Lc2Xs7Pd5Jf0Ga"
SYNTH_PATH_PART = "x9Kq2LmP7vRt4ZsW8yNb3HcJ6dFg1QeA"
SYNTH_FILE = f"app/{SYNTH_PATH_PART}/settings.py"


@pytest.fixture(autouse=True)
def _fake_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(KEY_ENV, fake_api_key())


def _db_bytes(h: Harness) -> bytes:
    data = b""
    for p in sorted(h.settings.data_dir.iterdir()):
        if p.name.startswith(h.settings.db_path.name):
            data += p.read_bytes()
    return data


@contextmanager
def _imported(tmp_path: Path, srv: FakeModelServer) -> Iterator[tuple[Harness, str, str, str]]:
    """秘密らしいルール ID・パスを持つ SARIF を取り込み、確認済みにする。"""

    allowed = tmp_path / "work"
    allowed.mkdir()
    with serve(srv):
        cfg = ModelConfig(
            provider="openai_compatible", base_url=srv.base_url, model="m", api_key_env=KEY_ENV
        )
        for h in make_harness(
            tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True, model=cfg
        ):
            csrf = h.login()
            repo = allowed / "app"
            sha = make_repo(repo, {SYNTH_FILE: "DEBUG = True\n", "app/main.py": "x = 1\n"})
            pid = h.client.post(
                "/api/v1/projects",
                json={"name": "app", "local_root_ref": str(repo), "owner_attestation": True},
                headers=h.write_headers(csrf),
            ).json()["id"]
            r = h.client.put(
                f"/api/v1/projects/{pid}/policy",
                json={
                    "allowed_profile": "python-static-v1",
                    "allowed_operations": [
                        "start_static_scan",
                        "request_ai_repair",
                        "import_findings",
                    ],
                    "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
                    "ai_enabled": True,
                    "max_ai_cost_micros": 5_000_000,
                },
                headers=h.write_headers(csrf),
            )
            assert r.status_code == 200, r.text
            sarif = {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "x"}},
                        "results": [
                            {
                                "ruleId": SYNTH_RULE_ID,
                                "level": "error",
                                "message": {"text": "debug enabled"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": SYNTH_FILE},
                                            "region": {"startLine": 1},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
            r = h.client.post(
                f"/api/v1/projects/{pid}/imports/sarif",
                json={"commit_sha": sha, "source_name": "ext-tool", "sarif": sarif},
                headers=h.write_headers(csrf),
            )
            assert r.status_code == 201, r.text
            [item] = h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]
            r = h.client.patch(
                f"/api/v1/findings/{item['id']}",
                json={"decision": "confirmed", "reason": "synthetic"},
                headers=h.write_headers(csrf),
            )
            assert r.status_code == 200, r.text
            yield h, csrf, str(item["id"]), sha


def test_secret_like_rule_id_not_stored_and_rule_and_path_not_sent(tmp_path: Path) -> None:
    srv = FakeModelServer(kind="openai", content=proposal_json(path=SYNTH_FILE))
    with _imported(tmp_path, srv) as (h, csrf, fid, sha):
        # L-4 (a): ルール ID の原文は DB（本体と WAL）に残らない
        assert SYNTH_RULE_ID.encode() not in _db_bytes(h)
        r = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": sha, "code_excerpt": "DEBUG = True", "summary": "debug"},
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 202, r.text
        draft = r.json()
        # L-4 (b): 人が承認するプレビューにも、送る本文にも秘密らしい値が出ない
        preview = draft["send_preview"]
        assert SYNTH_RULE_ID not in preview and SYNTH_PATH_PART not in preview
        content = json.loads(preview)["content"]
        assert "[REDACTED:high_entropy]" in content["path"]
        r = h.client.post(
            f"/api/v1/repairs/{draft['repair_id']}/send",
            json={
                "approved_digest": draft["send_digest"],
                "code_excerpt": "DEBUG = True",
                "summary": "debug",
            },
            headers=h.write_headers(csrf),
        )
        assert r.status_code == 202, r.text
        [req] = srv.requests
        body = req.body.decode("utf-8")
        assert SYNTH_RULE_ID not in body and SYNTH_PATH_PART not in body
        # 承認したプレビューの内容と、実際に送ったデータ部が一致する（承認と送信内容の結び付き）
        user = req.json()["messages"][1]["content"]  # type: ignore[index]
        sent = json.loads(user.split("\n", 1)[1].rsplit("\n", 1)[0])
        assert sent == content


def test_zero_reported_usage_still_drains_budget(tmp_path: Path) -> None:
    usage = {"prompt_tokens": 0, "completion_tokens": 0}
    srv = FakeModelServer(kind="openai", content=proposal_json(), usage=usage)
    prices = {"input_micros_per_1k": 1000, "output_micros_per_1k": 1000, "max_output_tokens": 1000}
    # 予算 1,500 micros: 見積もり（入力概算 + 出力上限 1000 トークン = 約 1,2xx）で 1 回だけ送れる
    with _setup(tmp_path, srv, budget=1_500, **prices) as (h, csrf, fid):
        draft = _draft(h, csrf, fid, "run(x)")
        r = _send(h, csrf, draft, "run(x)")
        assert r.status_code == 202, r.text
        runs, _audits, _repairs = _db_rows(h)
        assert [x.status for x in runs] == ["succeeded"]
        # 報告が 0 でも、見積もり（上限側）で計上する
        assert runs[0].output_tokens == 1000 and runs[0].input_tokens > 0
        assert 1_000 < runs[0].cost_estimate_micros <= 1_500
        # 累計で残予算が見積もりを下回るため、次の送信は送信前に拒否（外部送信なし）
        n = len(srv.requests)
        draft2 = _draft(h, csrf, fid, "run(x)")
        r = _send(h, csrf, draft2, "run(x)")
        assert r.status_code == 403 and "budget_exhausted" in r.json()["message"]
        assert len(srv.requests) == n
