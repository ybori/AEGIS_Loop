"""AL-058（AL-054 M-1）: 能動検査は境界を測ったラボの中からしか送れない。

修正前の実測: ラボではないループバックの代役を base_url にし、boundary_status=VERIFIED、tester
省略で
run_unattended_active_audit を呼ぶと、代役が 7
件の攻撃ペイロード付き要求を受信した（ホストの網から送信）。
"""

from __future__ import annotations

import http.server
import inspect
import itertools
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from aegis_adapters import active_campaign, active_reverify
from aegis_adapters.active_lab import ActiveLab
from aegis_adapters.active_tester import ActiveRunResult, ProbeSend, ProbeSpec
from aegis_api import active_worker, boundary_check
from aegis_api.active_lease import TargetLeaseStore
from aegis_api.boundary_check import AppLab, DockerLabRunner
from aegis_core.campaign import CampaignLimits
from aegis_core.isolation import ProbeName, ProbeResult
from aegis_core.safety import (
    BoundaryKind,
    BoundaryStatus,
    Operation,
    PolicySnapshot,
    PolicyState,
    SafetyContext,
)

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
LIMITS = CampaignLimits(max_iterations=1, max_total_requests=10_000)


def _ctx(b: BoundaryStatus, now: datetime) -> SafetyContext:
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
        boundaries={BoundaryKind.DYNAMIC_CONTAINER: b},
        human_approved=False,
        now=now,
    )


@contextmanager
def decoy() -> Iterator[tuple[str, list[str]]]:
    """ラボではないループバックの代役（第三者の代役）。受けた要求を記録する。"""

    hits: list[str] = []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: object) -> None:
            pass

        def do_GET(self) -> None:
            hits.append(self.path)
            self.send_response(404)
            self.end_headers()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", hits
    finally:
        srv.shutdown()
        srv.server_close()


@dataclass
class RecordingLab:
    status: BoundaryStatus = BoundaryStatus.VERIFIED
    sent: list[ProbeSpec] = field(default_factory=list)
    boundary_calls: int = 0

    def boundary_status(self) -> BoundaryStatus:
        self.boundary_calls += 1
        return self.status

    def run_probes(
        self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
    ) -> ActiveRunResult:
        done = list(itertools.takewhile(may_send, specs))
        self.sent.extend(done)
        return ActiveRunResult(findings=(), sends=tuple(ProbeSend(s, True) for s in done))


# --- 入口に任意の宛先・検査器・境界コールバックを渡す口が無い -------------------------------------

_FORBIDDEN = {"base_url", "baseline_url", "candidate_url", "tester", "boundary_status"}


@pytest.mark.parametrize(
    "fn",
    [
        active_worker.run_unattended_active_audit,
        active_campaign.run_active_campaign,
        active_reverify.reverify_active_fix,
    ],
)
def test_entry_points_take_a_lab_not_a_url_or_tester(fn: object) -> None:
    params = set(inspect.signature(fn).parameters)  # type: ignore[arg-type]
    assert not (params & _FORBIDDEN)
    assert {"lab"} <= params or {"baseline_lab", "candidate_lab"} <= params


def test_reviewer_scenario_decoy_gets_nothing(tmp_path: Path) -> None:
    # 修正前の呼び方（base_url・boundary_status・tester 省略）は引数の段階で拒否され、
    # 代役は何も受けない。
    with decoy() as (url, hits):
        with pytest.raises(TypeError):
            active_worker.run_unattended_active_audit(  # type: ignore[call-arg]
                target_id="t",
                run_key="r",
                base_url=url,
                endpoints=[("/search", "q")],
                limits=LIMITS,
                unattended_enabled=True,
                boundary_status=lambda: BoundaryStatus.VERIFIED,
                make_ctx=_ctx,
                clock=lambda: NOW,
                leases=TargetLeaseStore(tmp_path),
            )
        # URL 文字列をラボとして渡しても拒否される。
        with pytest.raises(TypeError):
            active_worker.run_unattended_active_audit(
                target_id="t",
                run_key="r",
                lab=url,  # type: ignore[arg-type]
                endpoints=[("/search", "q")],
                limits=LIMITS,
                unattended_enabled=True,
                make_ctx=_ctx,
                clock=lambda: NOW,
                leases=TargetLeaseStore(tmp_path),
            )
    assert hits == []


@pytest.mark.parametrize("status", [s for s in BoundaryStatus if s is not BoundaryStatus.VERIFIED])
def test_boundary_comes_from_the_lab_that_sends(tmp_path: Path, status: BoundaryStatus) -> None:
    # 境界の値は送るラボそのものを測った結果だけ。VERIFIED でなければ 1 件も送らない。
    lab = RecordingLab(status=status)
    out = active_worker.run_unattended_active_audit(
        target_id="t",
        run_key="r",
        lab=lab,
        endpoints=[("/search", "q")],
        limits=LIMITS,
        unattended_enabled=True,
        make_ctx=_ctx,
        clock=lambda: NOW,
        leases=TargetLeaseStore(tmp_path),
    )
    assert out.acquired and lab.boundary_calls >= 1
    assert lab.sent == [] and out.campaign is not None and out.campaign.requests_sent == 0


def test_campaign_rejects_object_without_lab_methods() -> None:
    class NotALab:
        def run_probes(  # 境界を測れない
            self, specs: Sequence[ProbeSpec], *, may_send: Callable[[ProbeSpec], bool]
        ) -> ActiveRunResult:
            raise AssertionError("must not be called")

    with pytest.raises(TypeError):
        active_campaign.run_active_campaign(
            lab=NotALab(),  # type: ignore[arg-type]
            specs=[ProbeSpec("/x", "q", "reflected-xss")],
            limits=LIMITS,
            unattended_enabled=True,
            make_ctx=_ctx,
            clock=lambda: NOW,
        )


# --- 製品のラボ（AppLab）: 境界の測定と送信が同じ対象・同じポートに結び付いている
# -------------------


def test_app_lab_is_the_lab_and_has_no_free_url() -> None:
    lab = AppLab(target_name="aegis-app-target-x", port=18081, runner=DockerLabRunner("x"))
    assert isinstance(lab, ActiveLab)
    assert not hasattr(lab, "base_url")


def test_app_lab_measures_and_sends_within_the_same_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probes: list[tuple[str, str]] = []

    class FakeRunner(DockerLabRunner):
        def probe(self, test_cmd: str, *, want: str) -> ProbeResult | None:
            probes.append((self.target_name, test_cmd))
            return ProbeResult(ProbeName.EGRESS_PINNED_TO_TARGET, passed=True, detail="fake")

        def cleanup_probe(self) -> ProbeResult:
            # AL-122: 使い捨ての確認も、測った結果を注入する（この対象の netns で測ったとみなす）
            probes.append((self.target_name, "cleanup"))
            return ProbeResult(ProbeName.EPHEMERAL_CLEANUP, passed=True, detail="fake measured")

    calls: list[tuple[str, int]] = []

    def fake_netns(target_name: str, port: int, specs: Sequence[ProbeSpec], **kw: object):  # type: ignore[no-untyped-def]
        calls.append((target_name, port))
        return ActiveRunResult(findings=(), sends=tuple(ProbeSend(s, True) for s in specs))

    import aegis_api.active_netns as netns

    monkeypatch.setattr(netns, "run_active_probes_in_netns", fake_netns)
    lab = AppLab(
        target_name="aegis-app-target-1", port=18081, runner=FakeRunner("aegis-app-target-1")
    )
    assert lab.boundary_status() is BoundaryStatus.VERIFIED
    lab.run_probes([ProbeSpec("/x", "q", "reflected-xss")], may_send=lambda _s: True)
    # 境界の測定は全てこの対象の netns で、宛先固定はこの対象のポートで確かめる。
    assert {t for t, _ in probes} == {"aegis-app-target-1"}
    assert any("127.0.0.1 18081" in c for _, c in probes)
    # 送信も同じ対象・同じポートだけ。
    assert calls == [("aegis-app-target-1", 18081)]


def test_product_code_has_no_host_network_default() -> None:
    # 製品の入口の既定値に、同じプロセスから送る検査器（run_active_probes / run_active_tester）
    # が無い。
    for fn in (
        active_worker.run_unattended_active_audit,
        active_campaign.run_active_campaign,
        active_reverify.reverify_active_fix,
    ):
        for p in inspect.signature(fn).parameters.values():
            assert getattr(p.default, "__name__", "") not in {
                "run_active_probes",
                "run_active_tester",
            }
    # テスト専用の代役ラボは製品コードから import されない。
    roots = [ROOT / "apps/api/src", *(ROOT / "packages").glob("*/src"), ROOT / "worker"]
    for root in roots:
        for src in root.rglob("*.py"):
            text = src.read_text(encoding="utf-8")
            assert "inprocess_lab" not in text and "InProcessTestLab" not in text, src


def test_boundary_check_module_exposes_app_lab_only_via_docker_app_lab() -> None:
    # docker_app_lab は --network none で起動し、AppLab を渡す（ラボの作り方は 1 つ）。
    src = inspect.getsource(boundary_check.docker_app_lab)
    assert '"none"' in src and "AppLab(" in src
