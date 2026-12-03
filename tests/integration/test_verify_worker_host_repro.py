"""AL-073 / ADR-026 案 G: ホスト判定の再現テスト（security_tests/*.repro.json）を
ワーカー経由で判定に使う。

合成リポジトリと決定的な代役（検査器・テスト実行器）だけを使う（実コンテナは
tests/security/test_host_repro_docker.py）。外部の指摘の代役は「元の検査に対象が出ない」状況（BlindScanner）。
受け入れの条件は固定テストと同じ（ADR-028）: `accept_static_container_boundary` と
`accept_target_test_execution` の両方、かつ静的境界 VERIFIED。
AL-122 / AL-101 G6-F5: さらに `accept_host_judged_repro`（既定は無効）が要る。この試験は受け入れた
場合を確かめるので、全て明示的に有効にする
（無効の場合は tests/integration/test_al122_host_repro_gate.py）。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from aegis_api.host_repro import HostReproRun
from aegis_api.test_runner import ContainerUnittestRunner
from aegis_core.safety import BoundaryStatus
from aegis_core.verification import TestOutcome as Outcome
from tests.integration.test_verify_worker import FILES, FIX, NO_FIX, Ctx, _approve, _setup, _verify
from tests.integration.test_verify_worker_repro import REPRO_TEST, _audits, _use

pytestmark = pytest.mark.safety

SPEC = {
    "format": "aegis-host-judged-repro",
    "version": 1,
    "cases": [
        {
            "id": "no-bad-call",
            "module": "app.tasks",
            "function": "run",
            "args": ["x"],
            "expect": {"kind": "returns", "value": "x"},
        }
    ],
}
HOST_FILES = {**FILES, "security_tests/tasks.repro.json": json.dumps(SPEC)}
P, F, U = Outcome.PASSED, Outcome.FAILED, Outcome.UNKNOWN


@dataclass
class HostFakeRunner:
    """固定テストとホスト判定の再現テストに別々に答える代役（側は書き出し先の名前で区別する）。"""

    tests: Outcome = P
    base: HostReproRun = field(default_factory=lambda: HostReproRun(F, cases=1, matched=0))
    cand: HostReproRun = field(default_factory=lambda: HostReproRun(P, cases=1, matched=1))
    calls: list[tuple[str, str]] = field(default_factory=list)

    def run(self, snapshot_root: Path) -> Outcome:
        self.calls.append(("tests", snapshot_root.name))
        return self.tests

    def run_host_repro(self, snapshot_root: Path) -> HostReproRun:
        self.calls.append(("host", snapshot_root.name))
        return self.cand if snapshot_root.name == "candidate" else self.base


@pytest.fixture
def hctx(tmp_path: Path):  # type: ignore[no-untyped-def]
    yield from _setup(tmp_path, files=HOST_FILES, host_repro=True)


def test_external_finding_fixed_by_host_judged_repro_is_verified(hctx: Ctx) -> None:
    runner = HostFakeRunner()
    _use(hctx, runner)
    _approve(hctx, FIX)
    body = _verify(hctx).json()
    assert body["result"] == "pass" and body["status"] == "verified", body
    assert body["test_basis"] == "host_judged"
    assert body["tests_not_run"] is None  # 両方の受け入れ + VERIFIED で実行した（ADR-028）
    assert sorted(runner.calls) == sorted(
        [("tests", "base"), ("tests", "candidate"), ("host", "base"), ("host", "candidate")]
    )
    ((outcome, meta),) = _audits(hctx, "repair.host_repro_tests")
    assert outcome == "success"
    assert meta == {
        "baseline": "failed",
        "candidate": "passed",
        "cases": 1,
        "baseline_matched": 0,
        "candidate_matched": 1,
        "baseline_error": None,
        "candidate_error": None,
    }
    ((_, vmeta),) = _audits(hctx, "repair.verify")
    assert vmeta == {"result": "pass", "reasons": ["ok"], "test_basis": "host_judged"}
    detail = hctx.h.client.get(f"/api/v1/repairs/{hctx.repair_id}/verification").json()
    assert detail["test_basis"] == "host_judged"
    assert "見分けられません" in detail["explanation"]["test_basis_note"]


@pytest.mark.parametrize(
    ("base", "cand", "result", "reason"),
    [
        (HostReproRun(P, 1, 1), HostReproRun(P, 1, 1), "unknown", "repro_does_not_reproduce"),
        (HostReproRun(F, 1, 0), HostReproRun(F, 1, 0), "fail", "repro_still_fails"),
        (HostReproRun(F, 1, 0), HostReproRun(U, 1, error="timeout"), "unknown", "repro_unknown"),
        (HostReproRun(U, error="spec_x"), HostReproRun(P, 1, 1), "unknown", "repro_unknown"),
        # 件数が元と違う候補は判定材料にしない
        (HostReproRun(F, 1, 0), HostReproRun(P, 2, 2), "unknown", "repro_unknown"),
    ],
)
def test_host_outcomes(
    hctx: Ctx, base: HostReproRun, cand: HostReproRun, result: str, reason: str
) -> None:
    _use(hctx, HostFakeRunner(base=base, cand=cand))
    _approve(hctx, FIX if result != "fail" else NO_FIX)
    body = _verify(hctx).json()
    assert body["result"] == result and body["status"] != "verified", body
    assert reason in body["reasons"]
    assert "repro_only_in_process" not in body["reasons"]


def test_runner_without_host_support_is_unknown(hctx: Ctx) -> None:
    @dataclass
    class FixedTestsOnly:
        def run(self, snapshot_root: Path) -> Outcome:
            return P

    _use(hctx, FixedTestsOnly())
    _approve(hctx, FIX)
    body = _verify(hctx).json()
    assert body["result"] == "unknown" and "repro_unknown" in body["reasons"]
    ((outcome, meta),) = _audits(hctx, "repair.host_repro_tests")
    assert outcome == "error" and meta["candidate_error"] == "runner_unsupported"


def test_not_accepted_means_not_run_and_unknown(tmp_path: Path) -> None:
    """境界は実測済みでも、利用者がテスト実行を受け入れていなければ実行器も動かさない。

    `_setup(accept=False)` は静的境界だけを受け入れた構成（ADR-028 の「真 / 偽」）。"""
    for c in _setup(
        tmp_path,
        files=HOST_FILES,
        accept=False,
        static_boundary=BoundaryStatus.VERIFIED,
        host_repro=True,
    ):
        runner = HostFakeRunner()
        _use(c, runner)
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "unknown" and body["status"] != "verified"
        assert body["tests_not_run"] == "tests_not_accepted"
        assert "repro_unknown" in body["reasons"]
        assert body["test_basis"] != "host_judged"
        assert runner.calls == []
        ((_, meta),) = _audits(c, "repair.host_repro_tests")
        assert meta["baseline_error"] == meta["candidate_error"] == "runner_disabled"


@pytest.mark.parametrize("status", [BoundaryStatus.UNVERIFIED, BoundaryStatus.FAILED])
def test_both_acceptances_without_verified_boundary_do_not_run_executor(
    tmp_path: Path, status: BoundaryStatus
) -> None:
    """両方を受け入れても静的境界が VERIFIED でなければ再検証自体を拒否し、実行器も動かさない。"""
    for c in _setup(tmp_path, files=HOST_FILES, static_boundary=status, host_repro=True):
        runner = HostFakeRunner()
        _use(c, runner)
        _approve(c, FIX)
        r = _verify(c)
        assert r.status_code == 403, r.text
        assert runner.calls == []
        assert _audits(c, "repair.host_repro_tests") == []


def test_invalid_spec_is_unknown_without_container(tmp_path: Path) -> None:
    """実際のランナーで、仕様の検証に失敗すればコンテナを起動せずに unknown（docker 不要）。"""
    bad = json.loads(json.dumps(SPEC))
    bad["cases"][0]["module"] = "os"
    for c in _setup(
        tmp_path, files={**FILES, "security_tests/x.repro.json": json.dumps(bad)}, host_repro=True
    ):
        _use(c, ContainerUnittestRunner(binary="/nonexistent/docker"))
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "unknown" and "repro_unknown" in body["reasons"]
        ((_, meta),) = _audits(c, "repair.host_repro_tests")
        assert meta["baseline_error"] == "spec_module_reserved"


def test_in_process_repro_alongside_host_spec_must_also_pass(tmp_path: Path) -> None:
    """unittest の再現テストが併存すれば、その条件（AL-045）も従来どおり求める。"""

    @dataclass
    class Both(HostFakeRunner):
        cand_repro: Outcome = F

        def run_repro(self, snapshot_root: Path) -> Outcome:
            return self.cand_repro if snapshot_root.name == "candidate" else F

    files = {**HOST_FILES, "security_tests/test_repro.py": REPRO_TEST}
    for c in _setup(tmp_path, files=files, host_repro=True):
        _use(c, Both())
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "fail" and "repro_still_fails" in body["reasons"]
