"""AL-118（AL-101 G4-F5）: T06 を端から端まで通す。

T06（docs/03-testing.md）: ダミー秘密値を含む合成ファイル → レポート、DB、ログ、AI 入力に
値が存在しない。

Docker を使わない試験の範囲で、次をひと続きに行い、合成の秘密値がどこにも出ないことを確かめる。
- 秘密値を書いた合成ファイルと、名前に秘密らしい値を含むファイルを持つリポジトリを登録する。
- 秘密を報告する決定的な検査器（固定フィクスチャ）で検査し、取り込む（DB の観測・相対パス）。
- 指摘の判断理由に秘密値を書く（G4-F6）。レポート（JSON・Markdown）を取得する（G4-F6）。
- 秘密値を含む抜粋で AI 送信の下書きを作り（プレビュー＝人が承認する AI 入力）、127.0.0.1 の偽モデル
  サーバーへ送る（実際の要求本文）。
- 秘密値を含む差分の承認は拒否され、成果物に書き出されない（G4-F3）。秘密のない差分は承認できる。
- 処理中のログ（例外の traceback を含む。G4-F4）を集める。
最後に、SQLite の本体・WAL・SHM のバイト列、データディレクトリの全ファイル、レポート、ログ、
要求本文、API の応答を調べる。外部ネットワーク・実キーは使わない。
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import string
import uuid
from datetime import timedelta
from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_adapters.model_remote import ModelConfig
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.logging_redaction import install_log_redaction
from aegis_api.scan_worker import execute_run
from aegis_core.safety import BoundaryStatus
from aegis_core.scanning import Category, Observation, ScannerKind, ScannerResult
from aegis_core.states import Confidence, RunStatus, ScannerRunStatus, Severity
from tests.api_support import make_harness
from tests.model_server_support import FakeModelServer, fake_api_key, proposal_json, serve
from tests.repo_support import make_repo
from tests.unit.test_redaction_forms import _probe_forms, _variants

pytestmark = pytest.mark.safety

KEY_ENV = "AEGIS_TEST_MODEL_KEY"
PROFILE = "python-static-v1"
_AD = string.ascii_letters + string.digits
SUMMARY = "possible secret committed in source"


def _det(n: int, step: int, off: int) -> str:
    return "".join(_AD[(i * step + off) % len(_AD)] for i in range(n))


# 名前に秘密らしい値を含むファイル（実在しない合成値）
NAME_TOKEN = "gh" + "p_" + _det(36, 7, 3)
NAME_BLOB = _det(32, 13, 5)
SECRET_FILE = "config/settings.py"  # noqa: S105  (ファイル名)
NAMED_FILES = (f"keys/{NAME_TOKEN}.py", f"app/{NAME_BLOB}/creds.py")
REASON_TOKEN = "gh" + "p_" + _det(36, 11, 9)
EXC_TOKEN = "gh" + "p_" + _det(36, 5, 17)


def _secret_values() -> list[str]:
    return [v for _n, _t, v in _probe_forms() + _variants()]


def _settings_py() -> str:
    lines = [t for _n, t, _v in _probe_forms() + _variants()]
    return "\n".join([*lines, "run(bad())", ""])


class SecretScanner:
    """秘密値を書いた行と、名前に秘密を含むファイルを報告する決定的な検査器（固定フィクスチャ）。

    要約は固定の 1 行（Gitleaks のアダプターと同じ）。根拠はダイジェストだけを持つ。
    """

    name = "synthetic-secrets"

    def capabilities(self) -> frozenset[str]:
        return frozenset({"static"})

    def version(self) -> str:
        return "synthetic-1"

    def scan(self, request: ScanRequest) -> ScannerResult:
        values = _secret_values()
        obs: list[Observation] = []
        for p in sorted(request.snapshot_dir.rglob("*.py")):
            rel = p.relative_to(request.snapshot_dir).as_posix()
            for i, line in enumerate(p.read_text().splitlines(), start=1):
                if any(v in line for v in values) or rel in NAMED_FILES:
                    obs.append(
                        Observation(
                            rule_id="aegis.test.synthetic-secret",
                            relative_path=rel,
                            line=i,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            category=Category.SECRETS,
                            safe_summary=SUMMARY,
                            evidence_digest=hashlib.sha256(line.encode()).hexdigest(),
                        )
                    )
        return ScannerResult(
            scanner=self.name,
            kind=ScannerKind.STATIC,
            version=self.version(),
            rule_namespace="aegis",
            status=ScannerRunStatus.SUCCESS,
            observations=tuple(obs),
            coverage="*.py",
            duration_ms=1,
            rules_digest="d" * 64,
        )


def _all_bytes(root: Path) -> bytes:
    return b"".join(p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file())


def _assert_absent(blob: bytes | str, where: str, values: list[str]) -> None:
    data = blob.encode("utf-8") if isinstance(blob, str) else blob
    for v in values:
        assert v.encode("utf-8") not in data, f"synthetic secret found in {where}"


def test_t06_synthetic_secrets_absent_from_db_reports_logs_and_ai_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    install_log_redaction()
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv(KEY_ENV, fake_api_key())
    log_buf = io.StringIO()
    root_handler = logging.StreamHandler(log_buf)
    root_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
    logging.getLogger().addHandler(root_handler)

    values = _secret_values()
    path_values = [NAME_TOKEN, NAME_BLOB]
    all_values = [*values, *path_values, REASON_TOKEN, EXC_TOKEN]
    allowed = tmp_path / "work"
    allowed.mkdir()
    srv = FakeModelServer(kind="openai", content=proposal_json(path="app/main.py"))
    responses: list[str] = []
    try:
        with serve(srv):
            cfg = ModelConfig(
                provider="openai_compatible", base_url=srv.base_url, model="m", api_key_env=KEY_ENV
            )
            for h in make_harness(
                tmp_path,
                allowed_roots=(allowed,),
                accept_static_container_boundary=True,
                model=cfg,
            ):
                csrf = h.login()
                repo = allowed / "app"
                files = {SECRET_FILE: _settings_py(), "app/main.py": "bad\n"}
                files.update({f: "x = 1\n" for f in NAMED_FILES})
                sha = make_repo(repo, files)
                pid = h.client.post(
                    "/api/v1/projects",
                    json={"name": "t06", "local_root_ref": str(repo), "owner_attestation": True},
                    headers=h.write_headers(csrf),
                ).json()["id"]
                r = h.client.put(
                    f"/api/v1/projects/{pid}/policy",
                    json={
                        "allowed_profile": PROFILE,
                        "allowed_operations": [
                            "start_static_scan",
                            "request_ai_repair",
                            "apply_repair",
                        ],
                        "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
                        "ai_enabled": True,
                        "max_ai_cost_micros": 5_000_000,
                    },
                    headers=h.write_headers(csrf),
                )
                assert r.status_code == 200, r.text
                r = h.client.post(
                    f"/api/v1/projects/{pid}/runs",
                    json={"commit_sha": sha, "profile": PROFILE, "idempotency_key": "t06-run-1"},
                    headers=h.write_headers(csrf),
                )
                assert r.status_code == 202, r.text
                run_id = r.json()["id"]

                # 1) 検査と取り込み（Docker を使わない決定的な検査器）
                engine = make_engine(h.settings.db_path)
                try:
                    with make_session_factory(engine)() as db:
                        run = execute_run(
                            db,
                            run_id=uuid.UUID(run_id),
                            scanners=[SecretScanner()],
                            work_dir=h.settings.work_dir,
                            allowed_roots=h.settings.allowed_roots,
                            static_boundary=BoundaryStatus.VERIFIED,
                            actor="worker",
                            now=h.clock.now,
                        )
                        assert run.status == RunStatus.COMPLETED.value
                finally:
                    engine.dispose()

                items = h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]
                # 指紋は 10 行ごとのまとまりで統合されるため、件数はファイルとまとまりの数
                assert len(items) >= 1 + len(NAMED_FILES)
                responses.append(json.dumps(items))

                # 2) 判断理由（利用者の自由な文）に秘密値を書く
                fid = items[0]["id"]
                r = h.client.patch(
                    f"/api/v1/findings/{fid}",
                    json={"decision": "confirmed", "reason": f"test key {REASON_TOKEN} is fake"},
                    headers=h.write_headers(csrf),
                )
                assert r.status_code == 200, r.text
                responses.append(r.text)
                listed = h.client.get(f"/api/v1/projects/{pid}/findings")
                assert listed.status_code == 200
                responses.append(listed.text)

                # 3) レポート（JSON・Markdown）
                rj = h.client.get(f"/api/v1/runs/{run_id}/report?format=json")
                rm = h.client.get(f"/api/v1/runs/{run_id}/report?format=markdown")
                assert rj.status_code == 200 and rm.status_code == 200
                assert rj.json()["run_id"] == run_id and rj.json()["commit_sha"] == sha
                assert {f["id"] for f in rj.json()["findings"]} >= {fid}
                reports = rj.text + rm.text

                # 4) AI 入力: 人が承認するプレビューと、実際に送られた要求本文
                excerpt = _settings_py()
                r = h.client.post(
                    f"/api/v1/findings/{fid}/repairs",
                    json={"base_sha": sha, "code_excerpt": excerpt, "summary": "secrets"},
                    headers=h.write_headers(csrf),
                )
                assert r.status_code == 202, r.text
                draft = r.json()
                responses.append(r.text)
                r = h.client.post(
                    f"/api/v1/repairs/{draft['repair_id']}/send",
                    json={
                        "approved_digest": draft["send_digest"],
                        "code_excerpt": excerpt,
                        "summary": "secrets",
                    },
                    headers=h.write_headers(csrf),
                )
                assert r.status_code == 202, r.text
                responses.append(r.text)
                candidate = r.json()["candidate_diff"]
                [req] = srv.requests
                ai_request = req.body.decode("utf-8")

                # 5) 秘密値を含む差分は承認しない・保存しない。秘密のない差分は承認できる
                bad_diff = (
                    "diff --git a/app/db.py b/app/db.py\n"
                    "--- a/app/db.py\n+++ b/app/db.py\n"
                    f"@@ -3 +3 @@\n-{_probe_forms()[2][1]}\n"
                    '+DB_PASS = os.environ["DB_PASS"]\n'
                )
                r = h.client.post(
                    f"/api/v1/repairs/{draft['repair_id']}/approve",
                    json={"diff_text": bad_diff, "base_sha": sha},
                    headers=h.write_headers(csrf),
                )
                assert r.status_code == 422 and r.json()["code"] == "diff_contains_secret"
                responses.append(r.text)
                assert not list((h.settings.artifacts_dir / "patches").glob("*.diff"))
                r = h.client.post(
                    f"/api/v1/repairs/{draft['repair_id']}/approve",
                    json={"diff_text": candidate, "base_sha": sha},
                    headers=h.write_headers(csrf),
                )
                assert r.status_code == 200, r.text
                assert len(list((h.settings.artifacts_dir / "patches").glob("*.diff"))) == 1

                # 6) ログ: 秘密値を本文に持つ例外の traceback
                try:
                    raise RuntimeError(f"unexpected token {EXC_TOKEN} password={values[2]}")
                except RuntimeError:
                    logging.getLogger("aegis.test.t06").exception("request failed")

            data_bytes = _all_bytes(tmp_path / "data")
    finally:
        logging.getLogger().removeHandler(root_handler)

    # DB（本体・WAL・SHM）と成果物・作業領域を含むデータディレクトリの全ファイル
    _assert_absent(data_bytes, "data dir (sqlite/WAL/SHM/artifacts/work)", all_values)
    _assert_absent(reports, "report (json/markdown)", all_values)
    _assert_absent(ai_request, "AI request body", all_values)
    _assert_absent("\n".join(responses), "API responses (incl. send preview)", all_values)
    _assert_absent(caplog.text + log_buf.getvalue(), "logs", all_values)
    # 伏せたことが分かる（値が単に消えたのではない）
    assert "[REDACTED:" in ai_request and "[REDACTED:" in log_buf.getvalue()
    # 相対パスは形を保って伏せる（取り込みは保存前の元のパスで突き合わせる）
    assert b"keys/[REDACTED:" in data_bytes
