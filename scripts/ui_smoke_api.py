"""画面の確認用に、合成データ入りの API を 127.0.0.1 で起動する（AL-046 / AL-047、開発専用）。

使い方（リポジトリのルートで）:
    uv run python scripts/ui_smoke_api.py <空の作業ディレクトリ>

- 作業ディレクトリに合成 Git リポジトリ・DB を作り、ログイン秘密を `<dir>/login-secret` に書く。
- 検査器・テスト実行器は決定的な代役（ファイル内容だけを読む。外部通信・コンテナなし）。
- 修正の確認結果を 4 種（塞がった / 塞がっていない / 再現テストだけが根拠 / 再現できない）と
  未確認 1 件、外部の指摘（SARIF 取り込み）を用意してから、API を待ち受ける。後ろの 2 種はどちらも
  「確かめられなかった」（AL-072 / ADR-026 Q2: 再現テストだけでは確認済みにしない）。
- AL-047: 画面から修正の流れを通すプロジェクト「flow-app」（再現テストあり・指摘なし）を用意する。
  送信先は「この端末の中のモデル」（127.0.0.1、実際には接続しない）として表示し、AI の代わりに
  決定的な代役（SmokeModel）が差分を返す。待ち受け後の確認（verify-run）は、ファイル内容だけを読む
  代役の検査器・テスト実行器で行う（外部通信・コンテナなし）。
実データ・実ツールは使わない。製品の起動手順（`aegis serve`）の代わりではない。
"""

from __future__ import annotations

import hashlib
import sys
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

from aegis_adapters.base import ScanRequest, validate_result  # noqa: E402
from aegis_adapters.model import ModelInput, ModelProposal, ModelUsage  # noqa: E402
from aegis_adapters.model_remote import ModelConfig  # noqa: E402
from aegis_api.auth import CSRF_COOKIE, set_login_secret  # noqa: E402
from aegis_api.db.engine import make_engine, make_session_factory  # noqa: E402
from aegis_api.db.migrate import upgrade  # noqa: E402
from aegis_api.db.models import Finding, Policy  # noqa: E402
from aegis_api.ingest import ingest_result  # noqa: E402
from aegis_api.main import create_app  # noqa: E402
from aegis_api.routes import repairs as repair_routes  # noqa: E402
from aegis_api.runs import create_run  # noqa: E402
from aegis_api.settings import Settings  # noqa: E402
from aegis_core.safety import BoundaryStatus  # noqa: E402
from aegis_core.scanning import Category, Observation, ScannerKind, ScannerResult  # noqa: E402
from aegis_core.states import Confidence, RunTrigger, ScannerRunStatus, Severity  # noqa: E402
from aegis_core.verification import TestOutcome  # noqa: E402
from tests.repo_support import make_repo  # noqa: E402

ORIGIN = "http://127.0.0.1:3000"
SOURCE = "import os\nrun(bad())\nend = 1\n"
FILES = {
    "app/tasks.py": SOURCE,
    "tests/test_tasks.py": "import unittest\n\n\nclass T(unittest.TestCase):\n"
    "    def test_ok(self):\n        self.assertTrue(True)\n",
}
REPRO = (
    "import unittest\n\n\nclass Repro(unittest.TestCase):\n"
    "    def test_no_bad_call(self):\n"
    "        with open('app/tasks.py') as f:\n"
    "            self.assertNotIn('bad()', f.read())\n"
)
FIX = (
    "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n+++ b/app/tasks.py\n"
    "@@ -1,3 +1,3 @@\n import os\n-run(bad())\n+run(good())\n end = 1\n"
)
NO_FIX = (
    "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n+++ b/app/tasks.py\n"
    "@@ -1,3 +1,3 @@\n import os\n run(bad())\n-end = 1\n+end = 2\n"
)
RULE = "aegis.python.subprocess-shell-true"


@dataclass
class SyntheticScanner:
    """`bad()` を含む行を、登録済みの説明があるルールとして報告する決定的な代役。"""

    blind: bool = False

    def capabilities(self) -> frozenset[str]:
        return frozenset({"static"})

    def version(self) -> str:
        return "synthetic-1"

    def scan(self, request: ScanRequest) -> ScannerResult:
        text = (request.snapshot_dir / "app" / "tasks.py").read_text()
        obs = tuple(
            Observation(
                rule_id=RULE,
                relative_path="app/tasks.py",
                line=i,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                category=Category.INPUT,
                safe_summary="synthetic finding",
                evidence_digest=hashlib.sha256(line.encode()).hexdigest(),
            )
            for i, line in enumerate(text.splitlines(), start=1)
            if "bad()" in line and not self.blind
        )
        return validate_result(
            ScannerResult(
                scanner="synthetic",
                kind=ScannerKind.STATIC,
                version=self.version(),
                rule_namespace="aegis",
                status=ScannerRunStatus.SUCCESS,
                observations=obs,
                coverage="app/tasks.py",
                duration_ms=1,
                rules_digest="d" * 64,
            )
        )


class SmokeModel:
    """AI の代役（外部通信なし）。app/tasks.py の `bad()` を `good()` に直す差分を返す。"""

    name = "smoke-local-model"

    def estimate_cost_micros(self, model_input: ModelInput) -> int:
        return 0

    def propose(self, model_input: ModelInput) -> ModelProposal:
        diff = FIX if model_input.relative_path == "app/tasks.py" else ""
        return ModelProposal(
            rationale="危ない呼び出し bad() を good() に置き換える案です（代役の出力）。",
            candidate_diff=diff,
            tests_suggested=(),
            usage=ModelUsage(
                provider="openai_compatible",
                model=self.name,
                input_tokens=0,
                output_tokens=0,
                cost_micros=0,
            ),
        ).redacted()


@dataclass
class FileRunner:
    """テストは合格。再現テストは、そのコピーの app/tasks.py に `bad()` が残っていれば不合格。"""

    def run(self, snapshot_root: Path) -> TestOutcome:
        return TestOutcome.PASSED

    def run_repro(self, snapshot_root: Path) -> TestOutcome:
        text = (snapshot_root / "app" / "tasks.py").read_text()
        return TestOutcome.FAILED if "bad()" in text else TestOutcome.PASSED


@dataclass
class FakeRunner:
    tests: TestOutcome = TestOutcome.PASSED
    base_repro: TestOutcome = TestOutcome.FAILED
    cand_repro: TestOutcome = TestOutcome.PASSED

    def run(self, snapshot_root: Path) -> TestOutcome:
        return self.tests

    def run_repro(self, snapshot_root: Path) -> TestOutcome:
        return self.cand_repro if snapshot_root.name == "candidate" else self.base_repro


def main(work: Path) -> None:
    work = work.resolve()
    allowed = work / "repos"
    allowed.mkdir(parents=True)
    settings = Settings(
        data_dir=work / "data",
        allowed_roots=(allowed,),
        accept_static_container_boundary=True,
        accept_target_test_execution=True,
        # 送信先の表示用（この端末の中）。実際の送信は SmokeModel が受け、接続はしない。
        model=ModelConfig(
            provider="openai_compatible",
            base_url="http://127.0.0.1:9/v1",
            model="smoke-local-model",
        ),
    )
    settings.data_dir.mkdir(parents=True)
    upgrade(settings.db_path)
    engine = make_engine(settings.db_path)
    with make_session_factory(engine)() as db:
        secret = set_login_secret(db, datetime.now(UTC))
        db.commit()
    (work / "login-secret").write_text(secret, encoding="utf-8")
    app = create_app(settings, static_boundary=BoundaryStatus.VERIFIED)
    # AI の代役に差し替える（開発用の煙試験だけ。製品の経路は変えない）
    repair_routes.build_model_adapter = lambda config, environ=None, **_kw: SmokeModel()  # type: ignore[assignment]
    factory = make_session_factory(engine)

    with TestClient(app, base_url="http://127.0.0.1:8765", client=("127.0.0.1", 50000)) as c:
        c.post("/api/v1/session", json={"secret": secret}, headers={"Origin": ORIGIN})
        hdr = {"Origin": ORIGIN, "X-CSRF-Token": c.cookies.get(CSRF_COOKIE) or ""}

        def project(name: str, files: dict[str, str]) -> tuple[str, str, Path]:
            repo = allowed / name
            sha = make_repo(repo, files)
            pid = c.post(
                "/api/v1/projects",
                json={"name": name, "local_root_ref": str(repo), "owner_attestation": True},
                headers=hdr,
            ).json()["id"]
            r = c.put(
                f"/api/v1/projects/{pid}/policy",
                json={
                    "allowed_profile": "python-static-v1",
                    "allowed_operations": [
                        "start_static_scan",
                        "request_ai_repair",
                        "verify_repair",
                        "import_findings",
                    ],
                    "expires_at": (datetime.now(UTC) + timedelta(days=7)).isoformat(),
                    "ai_enabled": True,
                    "max_ai_cost_micros": 5_000_000,
                },
                headers=hdr,
            )
            r.raise_for_status()
            return pid, sha, repo

        def seed_finding(pid: str, sha: str, repo: Path, external: str | None = None) -> str:
            with factory() as db:
                policy_id = db.scalars(
                    select(Policy.id).where(Policy.project_id == uuid.UUID(pid))
                ).one()
                run, _ = create_run(
                    db,
                    project_id=uuid.UUID(pid),
                    policy_id=policy_id,
                    commit_sha=sha,
                    trigger=RunTrigger.MANUAL,
                    idempotency_key=f"seed-{pid}",
                    actor="smoke",
                    now=datetime.now(UTC),
                )
                ingest_result(
                    db,
                    run_id=run.id,
                    project_id=uuid.UUID(pid),
                    result=SyntheticScanner().scan(ScanRequest(repo, "python-static-v1", pid)),
                    now=datetime.now(UTC),
                )
                f = db.scalars(select(Finding).where(Finding.project_id == uuid.UUID(pid))).one()
                f.status = "confirmed"
                if external:
                    # 外部の指摘として表示する（取り込み時と同じ形の説明キー）
                    f.explanation_rule_id = f"external:{external}/py.command-injection"
                db.commit()
                return str(f.id)

        def repair(
            fid: str, sha: str, diff: str | None, scanner: SyntheticScanner, runner: FakeRunner
        ) -> None:
            draft = c.post(
                f"/api/v1/findings/{fid}/repairs",
                json={"base_sha": sha, "code_excerpt": "x", "summary": "y"},
                headers=hdr,
            ).json()
            rid = draft["repair_id"]
            c.post(
                f"/api/v1/repairs/{rid}/send",
                json={"approved_digest": draft["send_digest"], "code_excerpt": "x", "summary": "y"},
                headers=hdr,
            ).raise_for_status()
            if diff is None:
                return
            c.post(
                f"/api/v1/repairs/{rid}/approve",
                json={"diff_text": diff, "base_sha": sha},
                headers=hdr,
            )
            app.state.verify_scanners = [scanner]
            app.state.verify_test_runner = runner
            r = c.post(f"/api/v1/repairs/{rid}/verify-run", headers=hdr)
            print(name_of(r.json()), flush=True)

        def name_of(body: dict[str, object]) -> str:
            return f"repair {body.get('id')}: {body.get('result')} {body.get('reasons')}"

        pid1, sha1, repo1 = project("shop-app", FILES)
        fid1 = seed_finding(pid1, sha1, repo1)
        repair(fid1, sha1, None, SyntheticScanner(), FakeRunner())
        repair(fid1, sha1, NO_FIX, SyntheticScanner(), FakeRunner())
        repair(fid1, sha1, FIX, SyntheticScanner(), FakeRunner())
        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "x"}},
                    "results": [
                        {
                            "ruleId": "ext.rule.a",
                            "level": "error",
                            "message": {"text": "external finding"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "app/tasks.py"},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        c.post(
            f"/api/v1/projects/{pid1}/imports/sarif",
            json={"commit_sha": sha1, "source_name": "review-team", "sarif": sarif},
            headers=hdr,
        ).raise_for_status()

        files2 = {**FILES, "security_tests/test_repro.py": REPRO}
        pid2, sha2, repo2 = project("billing-app", files2)
        fid2 = seed_finding(pid2, sha2, repo2, external="pentest-2026")
        blind = SyntheticScanner(blind=True)
        repair(fid2, sha2, FIX, blind, FakeRunner(base_repro=TestOutcome.PASSED))
        repair(fid2, sha2, FIX, blind, FakeRunner())

        # AL-047: 画面から修正の流れを通すためのプロジェクト（指摘は画面で取り込む）
        pid3, _sha3, _repo3 = project("flow-app", files2)

    app.state.verify_scanners = [SyntheticScanner()]
    app.state.verify_test_runner = FileRunner()

    import uvicorn

    print(f"ready: projects {pid1} {pid2} {pid3}", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=settings.api_port, log_level="warning")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
