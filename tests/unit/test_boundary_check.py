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

    def run(
        self, args: list[str], input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        shell = args[-1]
        if self.crash:
            return subprocess.CompletedProcess(args, 137, "", "OOMKilled")
        violated = any(b in shell for b in self.breached)
        out = f"{_BAD}\n" if violated else f"{_OK}\n"
        return subprocess.CompletedProcess(args, 0, out, "")


def test_hardened_runner_is_verified() -> None:
    rep = check_static_container_boundary(FakeRunner())
    assert rep.status() is BoundaryStatus.VERIFIED


def test_network_reachable_is_failed() -> None:
    rep = check_static_container_boundary(FakeRunner(breached=frozenset({"example.com"})))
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
