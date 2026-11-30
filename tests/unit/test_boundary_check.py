"""AL-009: 境界チェッカのプローブ組み立てと判定（偽ランナーで Docker 非依存）。"""

import subprocess
from dataclasses import dataclass, field

import pytest

from aegis_api.boundary_check import (
    check_dynamic_vm_boundary,
    check_static_container_boundary,
)
from aegis_core.safety import BoundaryStatus

pytestmark = pytest.mark.safety


@dataclass
class FakeRunner:
    """shell 文字列 → 返すリターンコードを決める。省略時は「到達成功(rc=0)」。"""

    rc_by_marker: dict[str, int] = field(default_factory=dict)
    binary: str = "docker"
    timeout: int = 60
    calls: list[list[str]] = field(default_factory=list)

    def run(
        self, args: list[str], input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        shell = args[-1]
        rc = 1  # 既定: 到達できない/書けない（= ハードニング済み）
        for marker, val in self.rc_by_marker.items():
            if marker in shell:
                rc = val
        return subprocess.CompletedProcess(args, rc, "", "")


def test_hardened_runner_is_verified() -> None:
    rep = check_static_container_boundary(FakeRunner())
    assert rep.status() is BoundaryStatus.VERIFIED


def test_network_reachable_is_failed() -> None:
    # example.com に到達できてしまう(rc=0)と NO_EXTERNAL_NETWORK が失敗
    rep = check_static_container_boundary(FakeRunner(rc_by_marker={"example.com": 0}))
    assert rep.status() is BoundaryStatus.FAILED


def test_metadata_reachable_is_failed() -> None:
    rep = check_static_container_boundary(FakeRunner(rc_by_marker={"169.254.169.254": 0}))
    assert rep.status() is BoundaryStatus.FAILED


def test_writable_root_is_failed() -> None:
    rep = check_static_container_boundary(FakeRunner(rc_by_marker={"touch": 0}))
    assert rep.status() is BoundaryStatus.FAILED


def test_root_user_is_failed() -> None:
    rep = check_static_container_boundary(FakeRunner(rc_by_marker={"id -u": 0}))
    assert rep.status() is BoundaryStatus.FAILED


def test_timeout_counts_as_unreachable_pass() -> None:
    @dataclass
    class TimeoutRunner:
        binary: str = "docker"
        timeout: int = 60

        def run(self, args: list[str], input_mount: str | None = None):  # type: ignore[no-untyped-def]
            raise subprocess.TimeoutExpired(args, self.timeout)

    # タイムアウトは「到達できない」ではなく失敗(未達)扱い → VERIFIED にしない
    rep = check_static_container_boundary(TimeoutRunner())
    assert rep.status() is not BoundaryStatus.VERIFIED


def test_dynamic_vm_never_verified_without_backend() -> None:
    rep = check_dynamic_vm_boundary(FakeRunner())
    assert rep.status() is BoundaryStatus.FAILED
