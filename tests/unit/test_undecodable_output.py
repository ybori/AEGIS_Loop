"""AL-076: 対象が UTF-8 として読めないバイトを出力しても、例外で止まらず「検査不能」になる。

``run_container`` は ``subprocess.run(..., text=True)`` を使うため、コンテナ内の対象コードが
``sys.stdout.buffer.write(b"\\xff")`` のように不正なバイトを書くと、プロセス終了後の復号で
``UnicodeDecodeError``（``ValueError`` の派生）が起きる。これが呼び出し側へ漏れると、再検証
（``POST /repairs/{id}/verify-run``）が unknown を記録せずに例外で終わる。合格にはならないが、
「検査不能は unknown」（fail-closed）の規則に合わせ、各呼び出し側で検査不能・ERROR・不合格に倒す。
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

import pytest

import aegis_api.boundary_check as boundary_check
import aegis_api.test_runner as test_runner
from aegis_adapters.bandit import BanditScanner
from aegis_adapters.base import ScanRequest
from aegis_adapters.codemap.runner import run_codemap
from aegis_adapters.containers import run_container, stop_container
from aegis_adapters.gitleaks import GitleaksScanner
from aegis_adapters.opengrep import OpengrepScanner
from aegis_adapters.semgrep import SemgrepScanner
from aegis_api.boundary_check import DockerLabRunner, check_static_container_boundary
from aegis_api.test_runner import TEST_IMAGE, ContainerUnittestRunner
from aegis_core.safety import BoundaryStatus
from aegis_core.states import ScannerRunStatus
from aegis_core.verification import TestOutcome as Outcome

PASSING = "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        pass\n"


def _decode_error() -> UnicodeDecodeError:
    return UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")


def _raise_decode(*_args: object, **_kwargs: object) -> NoReturn:
    raise _decode_error()


def _snap(root: Path, *, tests: str | None = PASSING, repro: str | None = PASSING) -> Path:
    (root / "app").mkdir(parents=True)
    (root / "app" / "m.py").write_text("X = 1\n")
    for d, body in (("tests", tests), ("security_tests", repro)):
        if body is not None:
            (root / d).mkdir()
            (root / d / "__init__.py").write_text("")
            (root / d / "test_m.py").write_text(body)
    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    return root


# --- 固定テスト・再現テストの実行器（ContainerUnittestRunner._invoke） --------------------------


@pytest.mark.safety
def test_undecodable_output_is_unknown_for_fixed_and_repro_tests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(test_runner, "run_container", _raise_decode)
    snap = _snap(tmp_path / "s")
    runner = ContainerUnittestRunner()
    assert runner.run(snap) is Outcome.UNKNOWN
    assert runner.run_repro(snap) is Outcome.UNKNOWN
    # 件数（元と候補の比較に使う）も記録しない
    assert runner.stats == {}
    assert runner.repro_stats == {}


@pytest.mark.safety
def test_undecodable_output_is_unknown_for_host_judged_repro(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AL-073 の実行器は以前から ValueError を検査不能にしている（回帰の確認）。"""

    monkeypatch.setattr(test_runner, "run_container", _raise_decode)
    snap = _snap(tmp_path / "s")
    run = ContainerUnittestRunner().run_host_repro(snap)
    assert run.outcome is Outcome.UNKNOWN


def _fake_docker(tmp_path: Path) -> Path:
    """`run` では不正な UTF-8 を出力して 0 で終わり、停止・確認には「無い」と答える偽の docker。"""

    script = tmp_path / "fake-docker"
    script.write_text(
        "#!/bin/sh\n"
        'case "$1" in\n'
        "  run) cat >/dev/null; printf '\\377\\376'; printf '\\377' >&2; exit 0 ;;\n"
        "  container) echo 'Error: No such container' >&2; exit 1 ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n"
    )
    script.chmod(0o755)
    return script


@pytest.mark.safety
def test_real_decode_failure_through_run_container_is_unknown(tmp_path: Path) -> None:
    """monkeypatch ではなく実際の subprocess の復号失敗が、検査不能になることを確かめる。"""

    fake = _fake_docker(tmp_path)
    name = "aegis-test-" + "0" * 32
    with pytest.raises(UnicodeDecodeError):
        run_container([str(fake), "run", "--name", name, "img"], name, timeout=30)
    snap = _snap(tmp_path / "s")
    runner = ContainerUnittestRunner(binary=str(fake), timeout=30)
    assert runner.run(snap) is Outcome.UNKNOWN
    assert runner.run_repro(snap) is Outcome.UNKNOWN
    assert runner.run_host_repro(snap).outcome is Outcome.UNKNOWN


def _undecodable_cleanup_docker(tmp_path: Path) -> Path:
    script = tmp_path / "noisy-docker"
    script.write_text("#!/bin/sh\nprintf '\\377'\nexit 0\n")
    script.chmod(0o755)
    return script


@pytest.mark.safety
def test_stop_container_reports_undecodable_cli_output(tmp_path: Path) -> None:
    """停止処理の docker 出力が読めなくても、例外にせず「確かめられなかった」と返す。"""

    problem = stop_container(str(_undecodable_cleanup_docker(tmp_path)), "aegis-x", timeout=5)
    assert problem == "docker_error:UnicodeDecodeError"


# --- 検査器アダプター -------------------------------------------------------------------------


class _DecodeFailRunner:
    """ScannerRunner / CommandRunner の代わり。どの呼び方でも復号失敗を送出する。"""

    def run(self, *_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise _decode_error()


def _request(tmp_path: Path) -> ScanRequest:
    return ScanRequest(snapshot_dir=tmp_path, profile="python-static-v1", project_id="p")


@pytest.mark.safety
@pytest.mark.parametrize(
    "make",
    [
        lambda r: BanditScanner(r),
        lambda r: OpengrepScanner(r),
        lambda r: SemgrepScanner(r, wrapper_sinks=False),
        lambda r: SemgrepScanner(r, wrapper_sinks=True),
        lambda r: GitleaksScanner(runner=r),
    ],
    ids=["bandit", "opengrep", "semgrep", "semgrep-wrappers", "gitleaks"],
)
def test_scanner_undecodable_output_is_error(tmp_path: Path, make: object) -> None:
    scanner = make(_DecodeFailRunner())  # type: ignore[operator]
    res = scanner.scan(_request(tmp_path))
    assert res.status is ScannerRunStatus.ERROR
    assert res.observations == ()


@pytest.mark.safety
def test_codemap_undecodable_output_is_incomplete(tmp_path: Path) -> None:
    run = run_codemap(tmp_path, _DecodeFailRunner())  # type: ignore[arg-type]
    assert run.codemap is None
    assert run.complete is False


# --- 境界の確認（読めない出力は「境界を確認できていない」= 不合格） ---------------------------


@pytest.mark.safety
def test_static_boundary_probe_undecodable_is_failed() -> None:
    class Runner:
        binary = "docker"
        timeout = 60

        def run(
            self, args: Sequence[str], input_mount: str | None = None
        ) -> subprocess.CompletedProcess[str]:
            raise _decode_error()

    rep = check_static_container_boundary(Runner())  # type: ignore[arg-type]
    assert rep.status() is BoundaryStatus.FAILED
    undecodable = [r for r in rep.results if r.detail == "probe output undecodable"]
    assert undecodable
    assert not any(r.passed for r in undecodable)


@pytest.mark.safety
def test_lab_probe_undecodable_is_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(boundary_check, "run_container", _raise_decode)
    res = DockerLabRunner(target_name="aegis-lab-target-x").probe("true", want="reachable")
    assert res is not None
    assert res.passed is False
    assert res.detail == "probe output undecodable"


# --- 実コンテナ（docker と固定イメージがあるときだけ） ----------------------------------------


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


WRITES_FF = (
    "import sys, unittest\n\n\nclass T(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        sys.{stream}.buffer.write(b'\\xff')\n"
    "        sys.{stream}.buffer.flush()\n"
)


@pytest.mark.skipif(not _image_ready(), reason="docker or pinned image unavailable")
@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_container_test_writing_invalid_utf8_is_unknown(tmp_path: Path, stream: str) -> None:
    body = WRITES_FF.format(stream=stream)
    snap = _snap(tmp_path / "s", tests=body, repro=body)
    runner = ContainerUnittestRunner(timeout=120)
    assert runner.run(snap) is Outcome.UNKNOWN
    assert runner.run_repro(snap) is Outcome.UNKNOWN
