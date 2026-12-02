"""無人能動検査オーケストレーションの一気通し（AL-037 / ADR-020 §2）。

リース → 境界確認 → 計画/総当たり → 連続検査 → 確認済み SARIF → 既存の取り込み（parse_sarif）。
隔離の安全性は test_boundary_docker.py が別途保証（ここは配線と取り込みの往復を確かめる）。
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from vulnlab.app import VulnLab  # noqa: E402
from vulnlab.inprocess_lab import InProcessTestLab  # noqa: E402

from aegis_adapters.sarif import parse_sarif  # noqa: E402
from aegis_api.active_lease import TargetLeaseStore  # noqa: E402
from aegis_api.active_worker import run_unattended_active_audit  # noqa: E402
from aegis_core.campaign import CampaignLimits  # noqa: E402
from aegis_core.safety import (  # noqa: E402
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    Reason,
    SafetyContext,
)

pytestmark = pytest.mark.safety

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
ENDPOINTS = [
    ("/xss_vuln", "q"),
    ("/sqli_vuln", "id"),
    ("/redirect_vuln", "next"),
    ("/read_vuln", "name"),
    ("/ping_vuln", "host"),
    ("/xss_safe", "q"),
    ("/read_safe", "name"),
]
LIMITS = CampaignLimits(max_iterations=2, max_total_requests=10_000)


def _ctx(boundary: BoundaryStatus, now: datetime) -> SafetyContext:
    return SafetyContext(
        target_registered=True,
        owner_attested=True,
        policy=PolicySnapshot(
            state=PolicyState.VALID,
            allowed_profile="dyn",
            allowed_operations=frozenset(Operation),
            expires_at=NOW + timedelta(days=1),
        ),
        requested_profile="dyn",
        boundaries={BoundaryKind.DYNAMIC_CONTAINER: boundary},
        human_approved=False,
        now=now,
    )


def _run(base_url: str, leases: TargetLeaseStore, plan=None):  # type: ignore[no-untyped-def]
    # テスト専用の代役ラボ（ループバックの合成アプリへ同じプロセスから送る）。製品は AppLab。
    return run_unattended_active_audit(
        target_id="proj-A",
        run_key="run-1",
        lab=InProcessTestLab(base_url, lambda: BoundaryStatus.VERIFIED),
        endpoints=ENDPOINTS,
        limits=LIMITS,
        unattended_enabled=True,
        make_ctx=_ctx,
        clock=lambda: NOW,
        leases=leases,
        plan_candidates=plan,
    )


def test_full_chain_bruteforce_confirmed_findings_import(tmp_path: Path) -> None:
    with VulnLab() as lab:
        out = _run(lab.base_url, TargetLeaseStore(tmp_path))
    assert out.acquired and out.sarif is not None
    parsed = parse_sarif(out.sarif, source_name="active-test")
    classes = {o.rule_id for o in parsed.observations}
    assert classes == {
        "active-test/reflected-xss",
        "active-test/sql-injection",
        "active-test/open-redirect",
        "active-test/path-traversal",
        "active-test/command-injection",
    }
    # 安全な双子は確認済みにならない。
    assert all(not o.relative_path.endswith("_safe") for o in parsed.observations)
    # ENDPOINTS に含めた脆弱 endpoint の数ちょうど（この e2e は 5 クラスの部分集合）。
    vuln_in_scope = {p for p, _ in ENDPOINTS if p.endswith("_vuln")}
    assert len(parsed.observations) == len(vuln_in_scope) == 5


def test_ai_plan_narrows_probes_same_confirmed_set(tmp_path: Path) -> None:
    # ADR-032 / AL-091: AI の計画は id の組だけ
    # （E001 = ENDPOINTS[0] = /xss_vuln、E005 = /ping_vuln）
    plan = [
        {"entry": "E001", "probe": "reflected-xss"},
        {"entry": "E005", "probe": "command-injection"},
    ]
    with VulnLab() as lab:
        out = _run(lab.base_url, TargetLeaseStore(tmp_path), plan=plan)
    assert out.specs_planned == 2  # 総当たり(35)ではなく計画の 2 だけ送る
    found = {(f.path, f.cls) for f in out.campaign.findings}
    assert found == {("/xss_vuln", "reflected-xss"), ("/ping_vuln", "command-injection")}


def test_ai_plan_cannot_supply_paths(tmp_path: Path) -> None:
    """ADR-032: AI が path の文字列を書いた候補（旧形式・未登録の入口・URL）は 1 件も送らない。"""

    plan = [
        {"path": "/xss_vuln", "param": "q", "class": "reflected-xss"},  # 旧形式（案 B）
        {"path": "/fetch_vuln", "param": "url", "class": "ssrf"},  # 未登録の入口
        {"entry": "/xss_vuln", "probe": "reflected-xss"},
        {"entry": "http://evil.invalid/x", "probe": "reflected-xss"},
        {"entry": "E001", "probe": "reflected-xss", "path": "/admin"},
        {"entry": "E001", "probe": '"><svg/onload=alert(1)>'},
        {"entry": "E099", "probe": "reflected-xss"},
    ]
    with VulnLab() as lab:
        test_lab = InProcessTestLab(lab.base_url, lambda: BoundaryStatus.VERIFIED)
        out = run_unattended_active_audit(
            target_id="proj-A",
            run_key="run-1",
            lab=test_lab,
            endpoints=ENDPOINTS,
            limits=LIMITS,
            unattended_enabled=True,
            make_ctx=_ctx,
            clock=lambda: NOW,
            leases=TargetLeaseStore(tmp_path),
            plan_candidates=plan,
        )
    assert out.specs_planned == 0
    assert test_lab.sent == []
    assert out.campaign is not None and out.campaign.findings == []


def test_lease_blocks_second_run_on_same_target(tmp_path: Path) -> None:
    # 別の実行（someone-else）が同じ対象のリースを保持している間は開始しない。
    store = TargetLeaseStore(tmp_path)
    held = store.try_acquire("proj-A", "someone-else", now=NOW, ttl=timedelta(hours=1))
    assert held is not None
    try:
        with VulnLab() as lab:
            out = _run(lab.base_url, store)
    finally:
        held.release()
    assert not out.acquired and out.skipped_reason is Reason.CAMPAIGN_LEASE_HELD
    assert out.sarif is None
