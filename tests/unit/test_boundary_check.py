"""AL-009/AL-030 F2: 境界チェッカのプローブ判定（偽ランナーで Docker 非依存）。

プローブはコンテナ内マーカーの有無で合否を決める（rc だけで判断しない）。
途中終了（OOM・コマンド不在）でマーカーが出なければ合格にしない。
"""

import subprocess
from dataclasses import dataclass, field

import pytest

from aegis_api.boundary_check import (
    _BAD,
    _OK,
    check_dynamic_vm_boundary,
    check_static_container_boundary,
)
from aegis_core.safety import BoundaryStatus

pytestmark = pytest.mark.safety


@dataclass
class FakeRunner:
    """shell 内の test_cmd に、違反条件を満たす部分文字列が含まれれば _BAD、無ければ _OK を出す。

    crash=True のときは出力を空にして、コンテナ途中終了（マーカー無し）を模す。
    """

    breached: frozenset[str] = field(default_factory=frozenset)
    crash: bool = False
    binary: str = "docker"
    timeout: int = 60
    # AL-122: ephemeral_cleanup は測った結果を注入する（以前は境界チェッカが常に合格としていた）
    cleanup_ok: bool = True

    def run(
        self, args: list[str], input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        shell = args[-1]
        if self.crash:
            return subprocess.CompletedProcess(args, 137, "", "OOMKilled")
        violated = any(b in shell for b in self.breached)
        out = f"{_BAD}\n" if violated else f"{_OK}\n"
        return subprocess.CompletedProcess(args, 0, out, "")

    def cleanup_probe(self):  # type: ignore[no-untyped-def]
        from aegis_core.isolation import ProbeName
        from aegis_core.isolation import ProbeResult as PR

        return PR(ProbeName.EPHEMERAL_CLEANUP, passed=self.cleanup_ok, detail="fake measured")


def test_hardened_runner_is_verified() -> None:
    rep = check_static_container_boundary(FakeRunner())
    assert rep.status() is BoundaryStatus.VERIFIED


def test_network_reachable_is_failed() -> None:
    rep = check_static_container_boundary(FakeRunner(breached=frozenset({"example.com"})))
    assert rep.status() is BoundaryStatus.FAILED


def test_host_reachable_is_failed() -> None:
    # AL-058（L-1）: 静的境界もホストを IP で測る。
    rep = check_static_container_boundary(FakeRunner(breached=frozenset({"172.17.0.1"})))
    assert rep.status() is BoundaryStatus.FAILED


def test_netns_not_loopback_only_is_failed() -> None:
    rep = check_static_container_boundary(FakeRunner(breached=frozenset({"/proc/net/dev"})))
    assert rep.status() is BoundaryStatus.FAILED


def test_metadata_reachable_is_failed() -> None:
    rep = check_static_container_boundary(FakeRunner(breached=frozenset({"169.254.169.254"})))
    assert rep.status() is BoundaryStatus.FAILED


def test_writable_root_is_failed() -> None:
    rep = check_static_container_boundary(FakeRunner(breached=frozenset({"touch"})))
    assert rep.status() is BoundaryStatus.FAILED


def test_root_user_is_failed() -> None:
    rep = check_static_container_boundary(FakeRunner(breached=frozenset({"id -u"})))
    assert rep.status() is BoundaryStatus.FAILED


def test_container_crash_is_not_verified() -> None:
    """AL-030 F2: マーカーが出ない（途中終了）なら VERIFIED にしない。"""
    rep = check_static_container_boundary(FakeRunner(crash=True))
    assert rep.status() is not BoundaryStatus.VERIFIED
    # ランナー実行のプローブ（ネットワーク/書込/権限）は、マーカーが出ないので合格にならない
    from aegis_core.isolation import ProbeName

    runner_probes = {
        ProbeName.NETNS_LOOPBACK_ONLY,
        ProbeName.NO_EXTERNAL_NETWORK,
        ProbeName.NO_HOST_LOOPBACK,
        ProbeName.NO_CLOUD_METADATA,
        ProbeName.READONLY_INPUT,
        ProbeName.DROPPED_PRIVILEGES,
    }
    assert all(not r.passed for r in rep.results if r.name in runner_probes)


def test_timeout_counts_as_unreachable_pass() -> None:
    @dataclass
    class TimeoutRunner:
        binary: str = "docker"
        timeout: int = 60

        def run(self, args: list[str], input_mount: str | None = None):  # type: ignore[no-untyped-def]
            raise subprocess.TimeoutExpired(args, self.timeout)

    rep = check_static_container_boundary(TimeoutRunner())
    assert rep.status() is not BoundaryStatus.VERIFIED


def test_partial_marker_output_not_verified() -> None:
    """違反マーカーも成功マーカーも出ない曖昧な出力は合格にしない。"""

    @dataclass
    class GarbageRunner:
        binary: str = "docker"
        timeout: int = 60

        def run(
            self, args: list[str], input_mount: str | None = None
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args, 0, "unexpected\n", "")

    rep = check_static_container_boundary(GarbageRunner())
    assert rep.status() is not BoundaryStatus.VERIFIED


def test_dynamic_vm_never_verified_without_backend() -> None:
    rep = check_dynamic_vm_boundary(FakeRunner())
    assert rep.status() is BoundaryStatus.FAILED


# --- 能動検査コンテナラボ（AL-034 / ADR-024）: 偽ランナーで Docker 非依存 ---

from aegis_api.boundary_check import (  # noqa: E402
    _TARGET_PORT,
    LabRunner,
    check_dynamic_container_boundary,
)
from aegis_core.isolation import ProbeName  # noqa: E402


@dataclass
class FakeLab(LabRunner):
    """封じ込めプローブは既定で合格（到達ブロック）、対象へは到達可能とみなす。

    breached に部分文字列が含まれる封じ込めプローブは「到達成功＝違反」で不合格にする。
    target_down=True のとき egress プローブ（対象到達）が不合格になる。
    """

    breached: frozenset[str] = field(default_factory=frozenset)
    target_down: bool = False
    cleanup_ok: bool = True  # AL-122: ephemeral_cleanup の測った結果を注入する

    def probe(self, test_cmd: str, *, want: str):  # type: ignore[no-untyped-def]
        from aegis_core.isolation import ProbeResult as PR

        if want == "reachable":
            passed = not self.target_down
            return PR(ProbeName.EGRESS_PINNED_TO_TARGET, passed=passed, detail="fake")
        violated = any(b in test_cmd for b in self.breached)
        return PR(ProbeName.EGRESS_PINNED_TO_TARGET, passed=not violated, detail="fake")

    def cleanup_probe(self):  # type: ignore[no-untyped-def]
        from aegis_core.isolation import ProbeResult as PR

        return PR(ProbeName.EPHEMERAL_CLEANUP, passed=self.cleanup_ok, detail="fake measured")


def test_container_lab_verified_when_contained_and_target_reachable() -> None:
    rep = check_dynamic_container_boundary(FakeLab())
    assert rep.status() is BoundaryStatus.VERIFIED


def test_container_lab_failed_if_external_reachable() -> None:
    rep = check_dynamic_container_boundary(FakeLab(breached=frozenset({"example.com"})))
    assert rep.status() is BoundaryStatus.FAILED


def test_container_lab_failed_if_metadata_reachable() -> None:
    rep = check_dynamic_container_boundary(FakeLab(breached=frozenset({"169.254.169.254"})))
    assert rep.status() is BoundaryStatus.FAILED


def test_container_lab_failed_if_host_reachable() -> None:
    # AL-058（L-1）: ホストは名前（host.docker.internal）ではなく IP（Docker
    # ブリッジのゲートウェイ）で測る。
    rep = check_dynamic_container_boundary(FakeLab(breached=frozenset({"172.17.0.1"})))
    assert rep.status() is BoundaryStatus.FAILED


def test_container_lab_failed_if_discovered_host_ip_reachable() -> None:
    rep = check_dynamic_container_boundary(
        FakeLab(breached=frozenset({"10.99.0.1"})), host_ips=("10.99.0.1",)
    )
    assert rep.status() is BoundaryStatus.FAILED


def test_container_lab_failed_if_netns_has_routes() -> None:
    rep = check_dynamic_container_boundary(FakeLab(breached=frozenset({"/proc/net/route"})))
    assert rep.status() is BoundaryStatus.FAILED


def test_container_lab_failed_if_target_unreachable() -> None:
    # 対象へ到達できない＝ egress 固定が機能していない（ラボとして無効）。
    rep = check_dynamic_container_boundary(FakeLab(target_down=True))
    assert rep.status() is BoundaryStatus.FAILED


def test_container_lab_no_marker_is_failed() -> None:
    class Blind(LabRunner):
        def probe(self, test_cmd: str, *, want: str):  # type: ignore[no-untyped-def]
            return None

    rep = check_dynamic_container_boundary(Blind())
    assert rep.status() is BoundaryStatus.FAILED
    assert _TARGET_PORT > 0
