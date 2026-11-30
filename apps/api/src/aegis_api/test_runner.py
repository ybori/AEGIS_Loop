"""固定テストの隔離実行（AL-038 / ADR-013）。

対象コードを実行するため、既定では実行しない（結果 unknown → verified にならない）。
静的コンテナ境界が実測で VERIFIED かつ利用者が `accept_container_test_boundary=true` で
明示的に受け入れた場合だけ、使い捨てコンテナで `python -m unittest` を実行する。

固定テストマニフェスト = スナップショットの tests/ 配下ファイルの (パス, sha256) の一覧の
ダイジェスト。元と候補で一致しなければ AL-021 の verify() が manifest_mismatch で fail にする。
"""

from __future__ import annotations

import hashlib
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from aegis_core.safety import BoundaryStatus
from aegis_core.verification import TestOutcome

# 固定版（ダイジェストで実行）。python:3.13-slim（2026-11-30 取得）
TEST_IMAGE = "python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
TEST_DIR = "tests"
UNITTEST_NO_TESTS_RC = 5  # Python 3.12+: テストが 1 件も実行されなかった

_HARDENING: tuple[str, ...] = (
    "--network",
    "none",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=64m",  # noqa: S108 - container tmpfs spec, not host path
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--user",
    "65534:65534",
    "--pids-limit",
    "128",
    "--memory",
    "1g",
    "--cpus",
    "1",
    "-e",
    "PYTHONDONTWRITEBYTECODE=1",
    "-e",
    "HOME=/tmp",
)


def test_manifest_digest(snapshot_root: Path) -> str:
    """tests/ 配下の全ファイルの (相対パス, sha256) を並べたダイジェスト。"""

    entries: list[str] = []
    base = snapshot_root / TEST_DIR
    if base.is_dir():
        for p in sorted(base.rglob("*")):
            if p.is_file() and not p.is_symlink():
                rel = p.relative_to(snapshot_root).as_posix()
                entries.append(f"{rel}\x1f{hashlib.sha256(p.read_bytes()).hexdigest()}")
    return hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()


def has_fixed_tests(snapshot_root: Path) -> bool:
    base = snapshot_root / TEST_DIR
    return base.is_dir() and any(p.suffix == ".py" for p in base.rglob("test*.py"))


class TestRunner(Protocol):
    def run(self, snapshot_root: Path) -> TestOutcome: ...


@dataclass(frozen=True)
class DisabledTestRunner:
    """テスト実行を行わない（既定）。結果は常に unknown。"""

    reason: str = "test execution not accepted"

    def run(self, snapshot_root: Path) -> TestOutcome:
        return TestOutcome.UNKNOWN


@dataclass(frozen=True)
class ContainerUnittestRunner:
    """使い捨てコンテナで `python -m unittest discover` を実行する（ADR-013）。"""

    binary: str = "docker"
    image: str = TEST_IMAGE
    timeout: int = 600

    def run(self, snapshot_root: Path) -> TestOutcome:
        if not has_fixed_tests(snapshot_root):
            return TestOutcome.UNKNOWN
        cmd = [
            self.binary,
            "run",
            "--rm",
            *_HARDENING,
            "-v",
            f"{snapshot_root.resolve()}:/input:ro",
            "-w",
            "/input",
            self.image,
            "python",
            "-m",
            "unittest",
            "discover",
            "-s",
            TEST_DIR,
            "-t",
            ".",
        ]
        try:
            proc = subprocess.run(  # noqa: S603 - 固定テンプレート、対象やAI出力を引数に使わない
                cmd, capture_output=True, text=True, timeout=self.timeout, check=False
            )
        except (subprocess.TimeoutExpired, OSError):
            return TestOutcome.UNKNOWN
        if proc.returncode == 0:
            return TestOutcome.PASSED
        if proc.returncode == UNITTEST_NO_TESTS_RC:
            return TestOutcome.UNKNOWN
        return TestOutcome.FAILED


def select_test_runner(
    *, static_boundary: BoundaryStatus, accepted: bool, runner: TestRunner | None = None
) -> TestRunner:
    """境界の実測と利用者の受け入れが揃ったときだけ実行ランナーを返す（ADR-013）。"""

    if static_boundary is BoundaryStatus.VERIFIED and accepted:
        return runner or ContainerUnittestRunner()
    return DisabledTestRunner()
