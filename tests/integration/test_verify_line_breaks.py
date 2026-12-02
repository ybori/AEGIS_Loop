"""AL-084 / AL-082 F1: 単独の CR で行番号をずらし、対象の行に触れない差分を verified にする手口。

AL-082 の再現（`docs/evidence/AL-082-independent-rereview.md` の F1）を製品の経路（API の承認・
verify-run）で確かめる。Bandit の代役として、Python の構文木の行番号（`\\r` を改行と数える）で
`eval` の呼び出しを報告する決定的な検査器を使う（実 Bandit 1.9.4 は同じ行番号を出した。
AL-082 の記録）。
合成リポジトリだけを使い、外部への接続・実コンテナは使わない。
"""

from __future__ import annotations

import ast
import hashlib
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters.base import ScanRequest, validate_result
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Finding, Policy
from aegis_api.ingest import ingest_result
from aegis_api.runs import create_run
from aegis_core.scanning import Category, Observation, ScannerKind, ScannerResult
from aegis_core.states import Confidence, RunTrigger, ScannerRunStatus, Severity
from aegis_core.verification import TestOutcome as Outcome
from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

TARGET = "app/calc.py"
# AL-082 の合成ファイル。9 行目と 13 行目に eval（指紋は 10 行単位の塊: 9 は塊 0、13 は塊 1）
CALC = (
    "# calculator helpers\n\n\nSCALE = 1\nLIMIT = 2\n\n\n"
    "def calc(expr):\n    return eval(expr)\n\n\n"
    "def calc2(expr):\n    return eval(expr)\n"
)
FILES = {
    "app/__init__.py": "",
    TARGET: CALC,
    "tests/__init__.py": "",
    "tests/test_calc.py": "import unittest\n\n\nclass T(unittest.TestCase):\n"
    "    def test_ok(self):\n        self.assertTrue(True)\n",
}
_HDR = f"diff --git a/{TARGET} b/{TARGET}\n--- a/{TARGET}\n+++ b/{TARGET}\n"
# コメント行だけを変える差分。`\r` で Python の行番号が 1 つずれ、9 行目の eval が塊 1 に移る
SHIFT = _HDR + "@@ -1,2 +1,2 @@\n-# calculator helpers\n+# calculator helpers\r# reviewed\n \n"
# 対照: 9 行目の eval を実際に直す差分
FIX = _HDR + "@@ -8,2 +8,2 @@\n def calc(expr):\n-    return eval(expr)\n+    return int(expr)\n"


@dataclass
class AstEvalScanner:
    """`eval(...)` の呼び出しを、構文木の行番号（Bandit と同じ数え方）で報告する。"""

    name: str = "ast-eval"
    seen: dict[str, bytes] = field(default_factory=dict)

    def capabilities(self) -> frozenset[str]:
        return frozenset({"static"})

    def version(self) -> str:
        return "ast-eval-1"

    def scan(self, request: ScanRequest) -> ScannerResult:
        data = (request.snapshot_dir / TARGET).read_bytes()
        self.seen[request.snapshot_dir.name] = data
        tree = ast.parse(data)
        obs = tuple(
            Observation(
                rule_id="aegis.test.eval",
                relative_path=TARGET,
                line=node.lineno,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                category=Category.INPUT,
                safe_summary="eval call",
                evidence_digest=hashlib.sha256(str(node.lineno).encode()).hexdigest(),
            )
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "eval"
        )
        return validate_result(
            ScannerResult(
                scanner=self.name,
                kind=ScannerKind.STATIC,
                version=self.version(),
                rule_namespace="aegis",
                status=ScannerRunStatus.SUCCESS,
                observations=obs,
                coverage=TARGET,
                duration_ms=1,
                rules_digest="a" * 64,
            )
        )


@dataclass
class PassingRunner:
    def run(self, snapshot_root: Path) -> Outcome:
        return Outcome.PASSED


@dataclass
class Ctx:
    h: Harness
    csrf: str
    sha: str
    repair_id: str
    scanner: AstEvalScanner


def _setup(tmp_path: Path, files: dict[str, str]) -> Iterator[Ctx]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    for h in make_harness(
        tmp_path,
        allowed_roots=(allowed,),
        accept_static_container_boundary=True,
        accept_target_test_execution=True,
    ):
        csrf = h.login()
        repo = allowed / "app"
        sha = make_repo(repo, files)
        pid = h.client.post(
            "/api/v1/projects",
            json={"name": "s", "local_root_ref": str(repo), "owner_attestation": True},
            headers=h.write_headers(csrf),
        ).json()["id"]
        h.client.put(
            f"/api/v1/projects/{pid}/policy",
            json={
                "allowed_profile": "python-static-v1",
                "allowed_operations": ["start_static_scan", "request_ai_repair", "verify_repair"],
                "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
                "ai_enabled": True,
                "max_ai_cost_micros": 5_000_000,
            },
            headers=h.write_headers(csrf),
        )
        engine = make_engine(h.settings.db_path)
        with make_session_factory(engine)() as db:
            pol = db.scalars(select(Policy.id).where(Policy.project_id == uuid.UUID(pid))).one()
            run, _ = create_run(
                db,
                project_id=uuid.UUID(pid),
                policy_id=pol,
                commit_sha=sha,
                trigger=RunTrigger.MANUAL,
                idempotency_key="seed-" + "k" * 8,
                actor="test",
                now=h.clock.now,
            )
            res = AstEvalScanner().scan(ScanRequest(repo, "python-static-v1", pid))
            ingest_result(db, run_id=run.id, project_id=uuid.UUID(pid), result=res, now=h.clock.now)
            (line9,) = (o for o in res.observations if o.line == 9)
            target = db.scalars(
                select(Finding).where(Finding.fingerprint == line9.fingerprint(pid, "aegis"))
            ).one()
            target.status = "confirmed"
            fid = str(target.id)
            db.commit()
        engine.dispose()
        draft = h.client.post(
            f"/api/v1/findings/{fid}/repairs",
            json={"base_sha": sha, "code_excerpt": "x", "summary": "y"},
            headers=h.write_headers(csrf),
        ).json()
        h.client.post(
            f"/api/v1/repairs/{draft['repair_id']}/send",
            json={"approved_digest": draft["send_digest"]},
            headers=h.write_headers(csrf),
        )
        scanner = AstEvalScanner()
        h.client.app.state.verify_scanners = [scanner]  # type: ignore[attr-defined]
        h.client.app.state.verify_test_runner = PassingRunner()  # type: ignore[attr-defined]
        yield Ctx(h, csrf, sha, draft["repair_id"], scanner)
        break


def _approve(c: Ctx, diff: str):  # type: ignore[no-untyped-def]
    return c.h.client.post(
        f"/api/v1/repairs/{c.repair_id}/approve",
        json={"diff_text": diff, "base_sha": c.sha},
        headers=c.h.write_headers(c.csrf),
    )


def _verify(c: Ctx):  # type: ignore[no-untyped-def]
    return c.h.client.post(
        f"/api/v1/repairs/{c.repair_id}/verify-run", headers=c.h.write_headers(c.csrf)
    )


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path, FILES)


def test_al082_f1_cr_line_shift_never_reaches_verified(ctx: Ctx) -> None:
    """修正前: 承認され、verify-run が `verified`（2 つの eval は残ったまま）。"""

    r = _approve(ctx, SHIFT)
    assert r.status_code == 422, r.text
    assert r.json()["code"] == "line_break_in_line"
    r = _verify(ctx)
    assert r.status_code == 409 and r.json()["code"] == "not_approved"


def test_real_fix_still_verified_with_the_same_scanner(ctx: Ctx) -> None:
    """対照: 同じ検査器・同じ配置で、対象の行を直す差分は verified になる（試験が空でない）。"""

    assert _approve(ctx, FIX).status_code == 200
    body = _verify(ctx).json()
    assert body["status"] == "verified" and body["result"] == "pass", body


def test_crlf_target_file_keeps_bytes_outside_hunks(tmp_path: Path) -> None:
    """CRLF のファイルへの正当な差分: 候補のファイルはハンクの外が元のバイト列のまま。"""

    crlf = CALC.replace("\n", "\r\n")
    for c in _setup(tmp_path, {**FILES, TARGET: crlf}):
        assert _approve(c, FIX).status_code == 200
        body = _verify(c).json()
        assert body["status"] == "verified", body
        assert c.scanner.seen["base"] == crlf.encode()
        expect = crlf.replace(
            "return eval(expr)\r\n\r\n\r\ndef calc2", "return int(expr)\r\n\r\n\r\ndef calc2"
        )
        assert c.scanner.seen["candidate"] == expect.encode()
