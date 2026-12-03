"""利用者提供の対象イメージをラボで起動し、隔離したまま能動検査する一気通し（AL-034 / ADR-024）。

対象（合成アプリを python イメージで起動した代役）は network none。検査器は対象の netns に
参加した使い捨てコンテナで動き、外部・ホスト・メタデータへは出られない。Docker と必要な
イメージが無ければ skip。safety 付き（AL-115、SKIP 不可）。

AL-068: 対象イメージはダイジェスト参照（ここでは固定の TESTER_IMAGE）で、`--pull never` で起動する。
合成アプリは製品の `export_snapshot` で実行ごとの作業領域へ書き出し、その配下だけをマウントする。
"""

from __future__ import annotations

import json
import secrets
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.active_tester import ProbeSpec
from aegis_api.active_netns import TESTER_IMAGE, run_active_tester_in_netns
from aegis_api.boundary_check import PROBE_IMAGE, docker_app_lab
from aegis_core.safety import BoundaryStatus

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety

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


def _lab_snapshot(tmp_path: Path) -> tuple[Path, Path]:
    """合成アプリをコミットし、製品の `export_snapshot` で実行ごとの作業領域へ書き出す。

    AL-068: マウント元はこのスナップショットの配下に限る。返り値は (スナップショットの根, アプリ)。
    書き出しは 0755/0644 なので非 root の対象コンテナから読める。
    """

    from aegis_api.snapshot import export_snapshot
    from tests.repo_support import make_repo

    src = ROOT / "tests/fixtures/vulnlab"
    files = {
        f"vulnlab/{p.name}": p.read_text(encoding="utf-8")
        for p in sorted(src.iterdir())
        if p.is_file() and p.suffix in {".py", ".json"}
    }
    repo = tmp_path / "repo"
    sha = make_repo(repo, files)
    work = tmp_path / "work"  # Settings.work_dir の代役（親は 0700）
    work.mkdir(mode=0o700)
    snap = work / f"lab-{secrets.token_hex(4)}" / "snapshot"
    info = export_snapshot(repo, sha, snap)
    assert not info.coverage_gaps
    return snap, snap / "vulnlab"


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
    snap, app_dir = _lab_snapshot(tmp_path)
    specs, gt = _specs()
    with docker_app_lab(
        TESTER_IMAGE,
        PORT,
        command=["python", "-B", "/app/serve.py", str(PORT)],
        mounts=[(str(app_dir), "/app")],
        snapshot_root=snap,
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

    snap, app_dir = _lab_snapshot(tmp_path)
    data = json.loads((ROOT / "tests/fixtures/vulnlab/ground_truth.json").read_text("utf-8"))
    endpoints = [(e["path"], e["param"]) for e in data["vulnerable"]]
    with docker_app_lab(
        TESTER_IMAGE,
        PORT,
        command=["python", "-B", "/app/serve.py", str(PORT)],
        mounts=[(str(app_dir), "/app")],
        snapshot_root=snap,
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
    # AL-122: 送信ごとに（束の最初は束の前の測定）、実ラボで境界を測っている。
    assert out.campaign.boundary_checks >= out.campaign.requests_sent >= 2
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

    from datetime import UTC, datetime, timedelta

    from aegis_adapters.active_reverify import reverify_active_fix
    from aegis_adapters.active_tester import ActiveRunResult
    from aegis_api.active_netns import run_active_probes_in_netns
    from aegis_core.safety import (
        BoundaryKind,
        Operation,
        PolicySnapshot,
        PolicyState,
        SafetyContext,
    )
    from aegis_core.states import VerificationResult
    from aegis_core.verification import VerificationReason

    snap, app_dir = _lab_snapshot(tmp_path)
    xss = ProbeSpec("/xss_vuln", "q", "reflected-xss")
    with docker_app_lab(
        TESTER_IMAGE,
        PORT,
        command=["python", "-B", "/app/serve.py", str(PORT)],
        mounts=[(str(app_dir), "/app")],
        snapshot_root=snap,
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

        now = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)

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

        # 修正前は実ラボ、修正後は届かない対象。AL-122: 再検証も連続検査と同じ壁を通す。
        v = reverify_active_fix(
            target_key=("/xss_vuln", "q", "reflected-xss"),
            specs=[xss],
            baseline_lab=lab,
            candidate_lab=DiedAfterMeasureLab(),
            patch_approved=True,
            make_ctx=make_ctx,
            clock=lambda: now,
            unattended_enabled=True,
            lease_held=lambda: True,
        )
    assert [s.reached for s in live.sends] == [True] and live.findings
    assert [s.reached for s in dead.sends] == [False] and dead.findings == ()
    assert v.result is VerificationResult.UNKNOWN
    assert VerificationReason.CANDIDATE_UNREACHABLE in v.reasons


# --- AL-068: 対象イメージはダイジェストのみ・取得しない、マウント元はスナップショット配下 ---

_MISSING_DIGEST_REF = "busybox@sha256:" + "0" * 64  # 合成値（ローカルに無い前提を試験内で確かめる）


def _logging_docker(tmp_path: Path) -> tuple[Path, Path]:
    """実 docker を呼ぶ前に引数を記録するラッパー（呼ばれた docker のサブコマンドを確かめる）。"""

    assert DOCKER is not None
    log = tmp_path / "docker-calls.log"
    wrapper = tmp_path / "docker-logging"
    wrapper.write_text(
        f'#!/bin/sh\necho "$@" >> "{log}"\nexec "{DOCKER}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper, log


def _calls(log: Path) -> list[str]:
    return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


@needs_images
def test_app_lab_refuses_missing_digest_image_without_pulling(tmp_path: Path) -> None:
    from aegis_api.boundary_check import AppLabImageUnavailableError

    assert DOCKER is not None
    absent = subprocess.run(  # noqa: S603
        [DOCKER, "image", "inspect", _MISSING_DIGEST_REF], capture_output=True, check=False
    )
    assert absent.returncode != 0  # 前提: ローカルに無い
    wrapper, log = _logging_docker(tmp_path)
    entered = False
    with (
        pytest.raises(AppLabImageUnavailableError),
        docker_app_lab(_MISSING_DIGEST_REF, PORT, binary=str(wrapper), ready_timeout=3),
    ):
        entered = True
    assert not entered
    calls = _calls(log)
    # 起動前の確認（image inspect）だけで止まる。run も pull もしない。
    assert calls == [f"image inspect --format {{{{.Id}}}} {_MISSING_DIGEST_REF}"]
    still_absent = subprocess.run(  # noqa: S603
        [DOCKER, "image", "inspect", _MISSING_DIGEST_REF], capture_output=True, check=False
    )
    assert still_absent.returncode != 0  # 取得されていない


@needs_images
def test_pull_never_refuses_on_daemon_even_if_local_check_is_bypassed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """起動前の確認と起動の間にイメージが消えた場合の代役。

    `--pull never` により、デーモンは取得せずに失敗する。
    """

    from aegis_api import boundary_check

    monkeypatch.setattr(boundary_check, "_require_local_image", lambda *_a, **_k: None)
    wrapper, log = _logging_docker(tmp_path)
    with (
        pytest.raises(subprocess.CalledProcessError) as ei,
        docker_app_lab(_MISSING_DIGEST_REF, PORT, binary=str(wrapper), ready_timeout=3),
    ):
        pass
    assert "No such image" in (ei.value.stderr or "")
    starts = [c for c in _calls(log) if c.startswith("run -d ")]
    assert len(starts) == 1 and " --pull never " in f" {starts[0]} "
    assert DOCKER is not None
    still_absent = subprocess.run(  # noqa: S603
        [DOCKER, "image", "inspect", _MISSING_DIGEST_REF], capture_output=True, check=False
    )
    assert still_absent.returncode != 0


@needs_images
def test_app_lab_refuses_tag_ref_even_when_tag_is_local(tmp_path: Path) -> None:
    from aegis_api.boundary_check import AppLabError

    wrapper, log = _logging_docker(tmp_path)
    for ref in ("python:3.13-slim", f"python:3.13-slim@{TESTER_IMAGE.split('@', 1)[1]}"):
        with pytest.raises(AppLabError), docker_app_lab(ref, PORT, binary=str(wrapper)):
            pass
    assert _calls(log) == []  # docker を呼ぶ前に拒否


@needs_images
def test_app_lab_refuses_mounts_outside_snapshot(tmp_path: Path) -> None:
    from aegis_api.boundary_check import AppLabError

    snap, app_dir = _lab_snapshot(tmp_path)
    data_dir = tmp_path / "data"  # データディレクトリの代役
    data_dir.mkdir()
    (data_dir / "aegis.sqlite").write_bytes(b"synthetic")
    (app_dir / "escape").symlink_to(data_dir, target_is_directory=True)
    wrapper, log = _logging_docker(tmp_path)
    for src in (
        str(data_dir),
        str(tmp_path / "repo"),  # 元のリポジトリ（スナップショットの外）
        str(Path.home()),
        "/",
        "/var/run/docker.sock",
        str(app_dir / "escape"),  # シンボリックリンク経由
        f"{app_dir}/../../../data",  # `..`
    ):
        with (
            pytest.raises(AppLabError),
            docker_app_lab(
                TESTER_IMAGE,
                PORT,
                command=["python", "-B", "/app/serve.py", str(PORT)],
                mounts=[(src, "/app")],
                snapshot_root=snap,
                binary=str(wrapper),
            ),
        ):
            pass
    assert _calls(log) == []  # どれも docker を呼ぶ前に拒否


@needs_images
def test_real_lab_stops_before_next_send_mid_batch(tmp_path: Path) -> None:
    """AL-069: 実ラボ（netns 内の検査器）でも、束の途中の停止要求で次の送信の前に止まる。

    束（既定 10 件）は 1 つのコンテナで送り、送信ごとにコンテナを起動しない。
    AL-122: 境界は束の前と、束の 2 本目以降の各送信の前に測る（3 本送って止まれば 3 回）。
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

    snap, app_dir = _lab_snapshot(tmp_path)
    specs, _gt = _specs()
    specs = [s for s in specs if s.cls != "ssrf"]
    assert len(specs) > 4
    with docker_app_lab(
        TESTER_IMAGE,
        PORT,
        command=["python", "-B", "/app/serve.py", str(PORT)],
        mounts=[(str(app_dir), "/app")],
        snapshot_root=snap,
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
    assert rec.measures == 3 and rec.batches == 1
