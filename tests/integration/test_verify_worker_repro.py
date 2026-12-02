"""AL-045 / ADR-020 §3: 再現テスト（security_tests/）をワーカー経由で判定に使う。

合成リポジトリと決定的な検査器・テスト実行器の代役だけを使う（実コンテナは
tests/security/test_repro_docker.py）。外部の指摘の代役は「元の検査に対象が出ない」状況
（BlindScanner）で作る。
"""

import json
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_api.db.models import AuditEvent
from aegis_api.test_runner import ContainerUnittestRunner
from aegis_core.safety import BoundaryStatus
from aegis_core.verification import TestOutcome as Outcome
from tests.integration.test_verify_worker import (
    FILES,
    FIX,
    NO_FIX,
    BlindScanner,
    Ctx,
    _approve,
    _db,
    _setup,
    _verify,
)

pytestmark = pytest.mark.safety

REPRO_TEST = (
    "import unittest\n\n\nclass Repro(unittest.TestCase):\n"
    "    def test_no_bad_call(self):\n"
    "        with open('app/tasks.py') as f:\n"
    "            self.assertNotIn('bad()', f.read())\n"
)
REPRO_FILES = {**FILES, "security_tests/test_repro.py": REPRO_TEST}
P, F, U = Outcome.PASSED, Outcome.FAILED, Outcome.UNKNOWN


@dataclass
class SuiteFakeRunner:
    """固定テストと再現テストに別々に答える代役（側は書き出し先の名前で区別する）。"""

    tests: Outcome = P
    base_repro: Outcome = F
    cand_repro: Outcome = P
    calls: list[tuple[str, str]] = field(default_factory=list)

    def run(self, snapshot_root: Path) -> Outcome:
        self.calls.append(("tests", snapshot_root.name))
        return self.tests

    def run_repro(self, snapshot_root: Path) -> Outcome:
        self.calls.append(("repro", snapshot_root.name))
        return self.cand_repro if snapshot_root.name == "candidate" else self.base_repro


@pytest.fixture
def rctx(tmp_path: Path):  # type: ignore[no-untyped-def]
    yield from _setup(tmp_path, files=REPRO_FILES)


def _use(c: Ctx, runner: object, *, blind: bool = True) -> None:
    state = c.h.client.app.state  # type: ignore[attr-defined]
    state.verify_test_runner = runner
    if blind:
        state.verify_scanners = [BlindScanner()]


def _audits(c: Ctx, action: str) -> list[tuple[str, dict[str, object]]]:
    engine, db = _db(c)
    with db:
        rows = [
            (e.outcome, json.loads(e.metadata_redacted))
            for e in db.scalars(select(AuditEvent).where(AuditEvent.action == action)).all()
        ]
    engine.dispose()
    return rows


# --- 外部の指摘（元の検査に対象が無い） ---------------------------------------------------


def test_external_finding_fixed_by_repro_fail_to_pass_is_unknown(rctx: Ctx) -> None:
    """AL-072 / ADR-026 Q2: 再現テストの失敗→合格だけが根拠なら unknown（従来は verified）。

    再現テストは対象コードと同じプロセスで動き、作り込んだコードで合格を装える（AL-071 E1）。
    判定をテストの外に置く形式（AL-073）ができるまで、外部の指摘を確認済みにしない。
    """
    runner = SuiteFakeRunner()
    _use(rctx, runner)
    _approve(rctx, FIX)
    body = _verify(rctx).json()
    assert body["result"] == "unknown" and body["status"] != "verified", body
    assert body["reasons"] == ["repro_only_in_process"]
    assert body["test_basis"] == "in_process"
    # 固定テストと再現テストを、元・候補の両方で実行する
    assert sorted(runner.calls) == sorted(
        [("tests", "base"), ("tests", "candidate"), ("repro", "base"), ("repro", "candidate")]
    )
    ((outcome, meta),) = _audits(rctx, "repair.repro_tests")
    assert outcome == "success"
    assert meta == {"baseline": "failed", "candidate": "passed", "ran": None}


def test_repro_passing_on_base_is_unknown(rctx: Ctx) -> None:
    _use(rctx, SuiteFakeRunner(base_repro=P))
    _approve(rctx, FIX)
    body = _verify(rctx).json()
    assert body["result"] == "unknown" and body["status"] != "verified"
    assert "repro_does_not_reproduce" in body["reasons"]
    assert "target_not_in_baseline" in body["reasons"]


def test_candidate_repro_failing_is_fail(rctx: Ctx) -> None:
    _use(rctx, SuiteFakeRunner(cand_repro=F))
    _approve(rctx, NO_FIX)
    body = _verify(rctx).json()
    assert body["result"] == "fail" and body["status"] == "rejected"
    assert "repro_still_fails" in body["reasons"]
    ((outcome, meta),) = _audits(rctx, "repair.repro_tests")
    assert outcome == "error" and meta["candidate"] == "failed"


@pytest.mark.parametrize(("base", "cand"), [(U, P), (F, U), (U, U)])
def test_repro_unknown_is_unknown(rctx: Ctx, base: Outcome, cand: Outcome) -> None:
    _use(rctx, SuiteFakeRunner(base_repro=base, cand_repro=cand))
    _approve(rctx, FIX)
    body = _verify(rctx).json()
    assert body["result"] == "unknown" and body["status"] != "verified"
    assert "repro_unknown" in body["reasons"]


def test_regular_tests_still_required(rctx: Ctx) -> None:
    _use(rctx, SuiteFakeRunner(tests=F))
    _approve(rctx, FIX)
    body = _verify(rctx).json()
    assert body["result"] == "fail"
    assert "baseline_tests_not_passed" in body["reasons"]


def test_runner_without_repro_support_is_unknown(rctx: Ctx) -> None:
    """固定テストしか実行できないランナーでは、再現テストは判定材料にならない。"""

    @dataclass
    class FixedTestsOnly:
        def run(self, snapshot_root: Path) -> Outcome:
            return P

    _use(rctx, FixedTestsOnly())
    _approve(rctx, FIX)
    body = _verify(rctx).json()
    assert body["result"] == "unknown"
    assert "repro_unknown" in body["reasons"]


def test_runner_disabled_means_repro_unknown(tmp_path: Path) -> None:
    """境界は実測済みでも、利用者がテスト実行を受け入れていなければ再現テストも実行しない。"""
    for c in _setup(
        tmp_path, files=REPRO_FILES, accept=False, static_boundary=BoundaryStatus.VERIFIED
    ):
        runner = SuiteFakeRunner()
        _use(c, runner)
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "unknown" and body["status"] != "verified"
        assert "repro_unknown" in body["reasons"]
        assert runner.calls == []  # 代役は選ばれない（DisabledTestRunner）
        ((_, meta),) = _audits(c, "repair.repro_tests")
        assert meta == {"baseline": "unknown", "candidate": "unknown", "ran": None}


# --- 元の検査にも対象がある（両方の条件） -------------------------------------------------


def test_target_in_baseline_and_repro_fixed_is_verified(rctx: Ctx) -> None:
    _use(rctx, SuiteFakeRunner(), blind=False)
    _approve(rctx, FIX)
    body = _verify(rctx).json()
    assert body["result"] == "pass" and body["status"] == "verified", body


def test_target_in_baseline_but_repro_does_not_reproduce_is_unknown(rctx: Ctx) -> None:
    _use(rctx, SuiteFakeRunner(base_repro=P), blind=False)
    _approve(rctx, FIX)
    body = _verify(rctx).json()
    assert body["result"] == "unknown"
    assert body["reasons"] == ["repro_does_not_reproduce"]


def test_target_still_present_fails_even_if_repro_passes(rctx: Ctx) -> None:
    _use(rctx, SuiteFakeRunner(), blind=False)
    _approve(rctx, NO_FIX)
    body = _verify(rctx).json()
    assert body["result"] == "fail"
    assert "target_finding_still_present" in body["reasons"]


# --- 再現テストを差分で変えられない -------------------------------------------------------


def test_patch_touching_security_tests_is_rejected_at_approve(rctx: Ctx) -> None:
    path = "security_tests/test_repro.py"
    old = REPRO_TEST.splitlines()[-1]
    diff = (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -7 +7 @@\n"
        f"-{old}\n+            pass\n"
    )
    r = rctx.h.client.post(
        f"/api/v1/repairs/{rctx.repair_id}/approve",
        json={"diff_text": diff, "base_sha": rctx.sha},
        headers=rctx.h.write_headers(rctx.csrf),
    )
    assert r.status_code == 422, r.text
    assert r.json()["code"] == "forbidden_path"
    ((outcome, meta),) = _audits(rctx, "repair.approve")
    assert outcome == "denied" and meta == {"reason": "forbidden_path"}


# --- 実行器の代役（docker の代役）を通した件数比較 ----------------------------------------


def _fake_docker(tmp_path: Path, cand_ran: int) -> str:
    """固定テストは合格、再現テストは元で失敗・候補で合格を返す docker の代役。

    候補の再現テストの実行件数を `cand_ran` にできる（件数比較の確認用）。
    """
    d = tmp_path / "fake-docker"
    d.write_text(
        "#!/bin/sh\nside=base\nsuite=tests\n"
        'for a in "$@"; do case "$a" in\n'
        "  */candidate:/input:ro) side=candidate;;\n"
        "  *\"discover('security_tests'\"*) suite=repro;;\nesac; done\n"
        "read nonce\nran=2; fail=0\n"
        'if [ "$suite" = repro ]; then\n'
        '  if [ "$side" = base ]; then fail=2; else ran=' + str(cand_ran) + "; fi\nfi\n"
        'printf \'AEGIS-RESULT {"nonce": "%s", "ran": %s, "failures": %s, "errors": 0, '
        '"skipped": 0, "unexpected": 0, "expected": 0}\\n\' "$nonce" "$ran" "$fail"\nexit 0\n'
    )
    d.chmod(0o755)
    return str(d)


@pytest.mark.parametrize(("cand_ran", "result"), [(2, "pass"), (1, "unknown"), (3, "unknown")])
def test_repro_counts_compared_through_container_runner(
    tmp_path: Path, cand_ran: int, result: str
) -> None:
    for c in _setup(tmp_path, files=REPRO_FILES):
        # 対象が元の検査にある状況で比べる（AL-072: 再現テストだけが根拠なら件数が合っても
        # unknown になり、件数比較の効果を見分けられないため）
        _use(c, ContainerUnittestRunner(binary=_fake_docker(tmp_path, cand_ran)), blind=False)
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == result, body
        if result == "unknown":
            assert "repro_unknown" in body["reasons"], body
        ((_, meta),) = _audits(c, "repair.repro_tests")
        assert meta["baseline"] == "failed" and meta["ran"] == 2
        assert meta["candidate"] == ("passed" if result == "pass" else "unknown")


# --- 再現テストが無いプロジェクトは従来どおり ---------------------------------------------


def test_project_without_repro_is_unchanged(tmp_path: Path) -> None:
    for c in _setup(tmp_path):
        runner = SuiteFakeRunner(base_repro=P, cand_repro=F)  # 呼ばれないはず
        _use(c, runner, blind=False)
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "pass"
        assert all(kind == "tests" for kind, _ in runner.calls)
        assert _audits(c, "repair.repro_tests") == []
