"""利用者提供の対象イメージをラボで起動し、隔離したまま能動検査する一気通し（AL-034 / ADR-024）。

対象（合成アプリを python イメージで起動した代役）は network none。検査器は対象の netns に
参加した使い捨てコンテナで動き、外部・ホスト・メタデータへは出られない。Docker と必要な
イメージが無ければ skip。環境依存のため safety マーカーは付けない。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.active_tester import ProbeSpec
from aegis_api.active_netns import TESTER_IMAGE, run_active_tester_in_netns
from aegis_api.boundary_check import PROBE_IMAGE, docker_app_lab
from aegis_core.safety import BoundaryStatus

ROOT = Path(__file__).resolve().parents[2]
DOCKER = shutil.which("docker")
PORT = 18081


def _image_ready(image: str) -> bool:
    if DOCKER is None:
        return False
    try:
        if subprocess.run(  # noqa: S603
            [DOCKER, "info"], capture_output=True, timeout=10, check=False
        ).returncode:
            return False
        return (
            subprocess.run(  # noqa: S603
                [DOCKER, "image", "inspect", image], capture_output=True, timeout=30, check=False
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


needs_images = pytest.mark.skipif(
    not (_image_ready(PROBE_IMAGE) and _image_ready(TESTER_IMAGE)),
    reason="docker or pinned images unavailable",
)


def _readable_copy(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
    for root, _dirs, files in os.walk(dst):
        os.chmod(root, 0o755)  # noqa: S103 - 非 root の対象コンテナから読めるように
        for f in files:
            os.chmod(Path(root) / f, 0o644)
    return dst


def _specs() -> tuple[list[ProbeSpec], set[tuple[str, str]]]:
    data = json.loads((ROOT / "tests/fixtures/vulnlab/ground_truth.json").read_text("utf-8"))
    cls_by = {v["path"].replace("_vuln", ""): v["class"] for v in data["vulnerable"]}
    specs = [ProbeSpec(v["path"], v["param"], v["class"]) for v in data["vulnerable"]]
    for s in data["safe_twins"]:
        specs.append(ProbeSpec(s["path"], s["param"], cls_by[s["path"].replace("_safe", "")]))
    gt = {(v["path"], v["class"]) for v in data["vulnerable"]}
    return specs, gt


@needs_images
def test_isolated_app_lab_boundary_and_active_test(tmp_path: Path) -> None:
    app_dir = _readable_copy(ROOT / "tests/fixtures/vulnlab", tmp_path / "vulnlab")
    specs, gt = _specs()
    with docker_app_lab(
        TESTER_IMAGE,
        PORT,
        command=["python", "-B", "/app/serve.py", str(PORT)],
        mounts=[(str(app_dir), "/app")],
    ) as lab:
        report = lab.boundary_report()
        failed = [r.name.value for r in report.failed()]
        assert report.status() is BoundaryStatus.VERIFIED, f"failed probes: {failed}"
        findings = run_active_tester_in_netns(lab.target_name, PORT, specs)
    found = {(f.path, f.cls) for f in findings}
    assert gt <= found, f"missed: {gt - found}"
    assert not [f for f in findings if f.path.endswith("_safe")]


@needs_images
def test_orchestrated_unattended_audit_in_isolated_lab(tmp_path: Path) -> None:
    """一本の無人オーケストレーションを、実ラボ（実境界確認・netns 内検査器）で通す。"""

    from datetime import UTC, datetime, timedelta

    from aegis_adapters.sarif import parse_sarif
    from aegis_api.active_lease import TargetLeaseStore
    from aegis_api.active_worker import run_unattended_active_audit
    from aegis_core.campaign import CampaignLimits
    from aegis_core.safety import (
        BoundaryKind,
        Operation,
        PolicySnapshot,
        PolicyState,
        SafetyContext,
    )

    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

    def make_ctx(boundary: BoundaryStatus, at: datetime) -> SafetyContext:
        return SafetyContext(
            target_registered=True,
            owner_attested=True,
            policy=PolicySnapshot(
                state=PolicyState.VALID,
                allowed_profile="dyn",
                allowed_operations=frozenset(Operation),
                expires_at=now + timedelta(days=1),
            ),
            requested_profile="dyn",
            boundaries={BoundaryKind.DYNAMIC_CONTAINER: boundary},
            human_approved=False,
            now=at,
        )

    app_dir = _readable_copy(ROOT / "tests/fixtures/vulnlab", tmp_path / "vulnlab")
    data = json.loads((ROOT / "tests/fixtures/vulnlab/ground_truth.json").read_text("utf-8"))
    endpoints = [(e["path"], e["param"]) for e in data["vulnerable"]]
    with docker_app_lab(
        TESTER_IMAGE,
        PORT,
        command=["python", "-B", "/app/serve.py", str(PORT)],
        mounts=[(str(app_dir), "/app")],
    ) as lab:
        # AL-058: ラボそのものを渡す。境界の測定も送信も、このラボ（対象の netns）から行う。
        out = run_unattended_active_audit(
            target_id="proj-A",
            run_key="run-1",
            lab=lab,
            endpoints=endpoints,
            limits=CampaignLimits(max_iterations=1, max_total_requests=10_000),
            unattended_enabled=True,
            make_ctx=make_ctx,
            clock=lambda: now,
            leases=TargetLeaseStore(tmp_path / "leases"),
        )
    assert out.acquired and out.campaign is not None and out.sarif is not None
    assert out.campaign.iterations == 1
    assert out.campaign.all_sends_reached
    # 束（既定 10 件）の前ごとに、実ラボで境界を測っている。
    assert out.campaign.boundary_checks >= 2
    parsed = parse_sarif(out.sarif, source_name="active-test")
    found = {o.rule_id.removeprefix("active-test/") for o in parsed.observations}
    assert found == {v["class"] for v in data["vulnerable"]}


@needs_images
def test_app_lab_refuses_target_that_never_answers() -> None:
    """AL-056: 待ち時間内に応答しない対象のラボは渡さない。

    渡すと検査器の「所見なし」が PASS に見えてしまう。
    """

    from aegis_api.boundary_check import AppLabNotReadyError

    entered = False
    with (
        pytest.raises(AppLabNotReadyError),
        docker_app_lab(TESTER_IMAGE, PORT, command=["sleep", "120"], ready_timeout=3),
    ):
        entered = True
    assert not entered


@needs_images
def test_netns_probes_report_reach_and_reverify_is_not_pass_when_unreached(
    tmp_path: Path,
) -> None:
    """AL-056: netns 内の検査器が送信ごとの到達を返し、届かない側の再検証は PASS にならない。"""

    from aegis_adapters.active_reverify import reverify_active_fix
    from aegis_adapters.active_tester import ActiveRunResult
    from aegis_api.active_netns import run_active_probes_in_netns
    from aegis_core.states import VerificationResult
    from aegis_core.verification import VerificationReason

    app_dir = _readable_copy(ROOT / "tests/fixtures/vulnlab", tmp_path / "vulnlab")
    xss = ProbeSpec("/xss_vuln", "q", "reflected-xss")
    with docker_app_lab(
        TESTER_IMAGE,
        PORT,
        command=["python", "-B", "/app/serve.py", str(PORT)],
        mounts=[(str(app_dir), "/app")],
    ) as lab:
        live = run_active_probes_in_netns(lab.target_name, PORT, [xss])
        dead = run_active_probes_in_netns(lab.target_name, PORT + 1, [xss])

        class DiedAfterMeasureLab:
            """テスト専用: 境界は実ラボで測り（VERIFIED）、
            送信の時点では対象が応答しない状況の代役。

            同じ netns の待ち受けていないポートへ送る（対象が測定の後に落ちた場合の模擬）。
            """

            def boundary_status(self) -> BoundaryStatus:
                return lab.boundary_status()

            def run_probes(self, specs, *, may_send):  # type: ignore[no-untyped-def]
                out: ActiveRunResult = run_active_probes_in_netns(
                    lab.target_name, PORT + 1, specs, may_send=may_send
                )
                return out

        # 修正前は実ラボ、修正後は届かない対象。
        v = reverify_active_fix(
            target_key=("/xss_vuln", "q", "reflected-xss"),
            specs=[xss],
            baseline_lab=lab,
            candidate_lab=DiedAfterMeasureLab(),
            patch_approved=True,
        )
    assert [s.reached for s in live.sends] == [True] and live.findings
    assert [s.reached for s in dead.sends] == [False] and dead.findings == ()
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_UNREACHABLE in v.reasons


@needs_images
def test_real_lab_stops_before_next_send_mid_batch(tmp_path: Path) -> None:
    """AL-069: 実ラボ（netns 内の検査器）でも、束の途中の停止要求で次の送信の前に止まる。

    束（既定 10 件）は 1 つのコンテナで送り、送信ごとにコンテナを起動しない。境界の測定は束の前の
    1 回だけ。
    """

    from datetime import UTC, datetime, timedelta

    from aegis_adapters.active_campaign import run_active_campaign
    from aegis_adapters.active_tester import ActiveRunResult
    from aegis_core.campaign import CampaignLimits
    from aegis_core.safety import (
        BoundaryKind,
        Operation,
        PolicySnapshot,
        PolicyState,
        Reason,
        SafetyContext,
    )

    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)

    def make_ctx(boundary: BoundaryStatus, at: datetime) -> SafetyContext:
        return SafetyContext(
            target_registered=True,
            owner_attested=True,
            policy=PolicySnapshot(
                state=PolicyState.VALID,
                allowed_profile="dyn",
                allowed_operations=frozenset(Operation),
                expires_at=now + timedelta(days=1),
            ),
            requested_profile="dyn",
            boundaries={BoundaryKind.DYNAMIC_CONTAINER: boundary},
            human_approved=False,
            now=at,
        )

    app_dir = _readable_copy(ROOT / "tests/fixtures/vulnlab", tmp_path / "vulnlab")
    specs, _gt = _specs()
    specs = [s for s in specs if s.cls != "ssrf"]
    assert len(specs) > 4
    with docker_app_lab(
        TESTER_IMAGE,
        PORT,
        command=["python", "-B", "/app/serve.py", str(PORT)],
        mounts=[(str(app_dir), "/app")],
    ) as lab:

        class Recording:
            """実ラボをそのまま使い、測定の回数と許可した送信を記録するだけの包み。"""

            def __init__(self) -> None:
                self.measures = 0
                self.granted: list[ProbeSpec] = []
                self.batches = 0

            def boundary_status(self) -> BoundaryStatus:
                self.measures += 1
                return lab.boundary_status()

            def run_probes(self, specs, *, may_send):  # type: ignore[no-untyped-def]
                self.batches += 1

                def gate(spec: ProbeSpec) -> bool:
                    ok = bool(may_send(spec))
                    if ok:
                        self.granted.append(spec)
                    return ok

                out: ActiveRunResult = lab.run_probes(specs, may_send=gate)
                return out

        rec = Recording()
        res = run_active_campaign(
            lab=rec,
            specs=specs,
            limits=CampaignLimits(max_iterations=1, max_total_requests=10_000),
            unattended_enabled=True,
            make_ctx=make_ctx,
            clock=lambda: now,
            cancel=lambda: len(rec.granted) >= 3,
        )
    assert rec.granted == specs[:3]
    assert res.requests_sent == 3 == res.sends_reached and res.sends_unreached == 0
    assert res.stop_reasons == (Reason.CANCEL_REQUESTED,)
    assert rec.measures == 1 and rec.batches == 1
