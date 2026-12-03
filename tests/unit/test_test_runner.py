"""AL-038: 固定テストの隔離実行。受け入れ・境界実測が揃わなければ実行しない（unknown）。"""

import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_api.test_runner import (
    TEST_IMAGE,
    ContainerUnittestRunner,
    DisabledTestRunner,
    has_fixed_tests,
    select_test_runner,
)
from aegis_api.test_runner import (
    test_manifest_digest as manifest_digest,
)
from aegis_core.safety import BoundaryStatus
from aegis_core.verification import TestOutcome as Outcome

PASSING = "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        pass\n"
FAILING = PASSING.replace("pass", "self.fail('x')")


def _snap(root: Path, test_body: str | None) -> Path:
    (root / "app").mkdir(parents=True)
    (root / "app" / "m.py").write_text("X = 1\n")
    if test_body is not None:
        (root / "tests").mkdir()
        (root / "tests" / "__init__.py").write_text("")
        (root / "tests" / "test_m.py").write_text(test_body)
    return root


@pytest.mark.safety
@pytest.mark.parametrize(
    ("status", "accepted", "runs"),
    [
        (BoundaryStatus.VERIFIED, True, True),
        (BoundaryStatus.VERIFIED, False, False),
        (BoundaryStatus.UNVERIFIED, True, False),
        (BoundaryStatus.FAILED, True, False),
        (BoundaryStatus.UNKNOWN, True, False),
    ],
)
def test_runner_selected_only_when_verified_and_accepted(
    status: BoundaryStatus, accepted: bool, runs: bool
) -> None:
    # ADR-028: 以前の 1 つの受け入れ（accepted）は、テスト実行の受け入れに当たる。
    # 静的境界の受け入れは真に固定し、組み合わせ表の意図（VERIFIED かつ受け入れのときだけ）を保つ
    sentinel = DisabledTestRunner(reason="sentinel")
    chosen = select_test_runner(
        static_boundary=status,
        static_accepted=True,
        test_execution_accepted=accepted,
        runner=sentinel,
    )
    assert (chosen is sentinel) is runs
    if not runs:
        assert chosen.run(Path(".")) is Outcome.UNKNOWN


@pytest.mark.safety
def test_manifest_digest_tracks_test_files(tmp_path: Path) -> None:
    a = _snap(tmp_path / "a", PASSING)
    b = _snap(tmp_path / "b", PASSING)
    assert manifest_digest(a) == manifest_digest(b)
    (b / "app" / "m.py").write_text("X = 2\n")  # 本体の変更はマニフェストに影響しない
    assert manifest_digest(a) == manifest_digest(b)
    (b / "tests" / "test_m.py").write_text(FAILING)  # テストの変更は検出する
    assert manifest_digest(a) != manifest_digest(b)
    (b / "tests" / "test_m.py").write_text(PASSING)
    (b / "tests" / "test_extra.py").write_text("")  # 追加も検出する
    assert manifest_digest(a) != manifest_digest(b)


@pytest.mark.safety
def test_no_tests_is_unknown(tmp_path: Path) -> None:
    snap = _snap(tmp_path / "s", None)
    assert not has_fixed_tests(snap)
    assert ContainerUnittestRunner(binary="/nonexistent").run(snap) is Outcome.UNKNOWN


@pytest.mark.safety
def test_missing_docker_is_unknown(tmp_path: Path) -> None:
    snap = _snap(tmp_path / "s", PASSING)
    assert ContainerUnittestRunner(binary="/nonexistent/docker").run(snap) is Outcome.UNKNOWN


def _image_ready() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    try:
        r = subprocess.run(  # noqa: S603
            [docker, "image", "inspect", TEST_IMAGE], capture_output=True, timeout=20, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


docker_image = pytest.mark.skipif(not _image_ready(), reason="docker or pinned image unavailable")


@pytest.mark.safety  # AL-115: 実 Docker の隔離（SKIP はリリース不可）
@docker_image
@pytest.mark.parametrize(
    ("body", "expected"), [(PASSING, Outcome.PASSED), (FAILING, Outcome.FAILED)]
)
def test_container_runs_unittest(tmp_path: Path, body: str, expected: Outcome) -> None:
    snap = _snap(tmp_path / "s", body)
    snap.chmod(0o755)
    for p in snap.rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    assert ContainerUnittestRunner(timeout=120).run(snap) is expected


@pytest.mark.safety  # AL-115: 実 Docker の隔離（SKIP はリリース不可）
@docker_image
def test_container_has_no_network_and_cannot_write_snapshot(tmp_path: Path) -> None:
    probe = (
        "import socket, unittest, pathlib\n\n\nclass T(unittest.TestCase):\n"
        "    def test_isolated(self):\n"
        "        with self.assertRaises(OSError):\n"
        "            socket.create_connection(('1.1.1.1', 53), timeout=3)\n"
        "        with self.assertRaises(OSError):\n"
        "            pathlib.Path('app/m.py').write_text('changed')\n"
    )
    snap = _snap(tmp_path / "s", probe)
    for p in [snap, *snap.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    assert ContainerUnittestRunner(timeout=120).run(snap) is Outcome.PASSED
    assert (snap / "app" / "m.py").read_text() == "X = 1\n"
