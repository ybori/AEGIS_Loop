"""固定テストの隔離実行（AL-038 / ADR-013）。

対象コードを実行するため、既定では実行しない（結果 unknown → verified にならない）。
静的コンテナ境界が実測で VERIFIED かつ利用者が `accept_container_test_boundary=true` で
明示的に受け入れた場合だけ、使い捨てコンテナで `python -m unittest` を実行する。

固定テストマニフェスト = スナップショットの tests/ 配下ファイルの (パス, sha256) の一覧の
ダイジェスト。元と候補で一致しなければ AL-021 の verify() が manifest_mismatch で fail にする。

AL-042 / ADR-014: 利用者がさらに `accept_test_dependency_install=true` を指定した場合だけ、
元スナップショットの requirements.txt から wheel のみを隔離外で導入し（対象のコードは実行しない）、
同じ依存ディレクトリを元・候補の両方に読み取り専用で /deps にマウントする。導入の失敗は unknown。
"""

from __future__ import annotations

import hashlib
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

from aegis_core.safety import BoundaryStatus
from aegis_core.verification import TestOutcome

from .test_deps import (
    MAX_DEPS_BYTES,
    MAX_DEPS_FILES,
    DependencyError,
    DependencyInstaller,
    InstalledDependencies,
    UvInstaller,
    inspect_dependencies,
)
from .test_deps import install_dependencies as install_into

# 固定版（ダイジェストで実行）。python:3.13-slim（2026-11-30 取得）
TEST_IMAGE = "python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
TEST_DIR = "tests"
DEPS_MOUNT = "/deps"
_DEP_PREFIX = "dependency_"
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


@runtime_checkable
class PreparableTestRunner(Protocol):
    """元スナップショットから実行準備（依存導入）が必要なランナー（AL-042）。"""

    def run(self, snapshot_root: Path) -> TestOutcome: ...

    def prepare(self, base_root: Path, deps_dir: Path) -> TestRunner: ...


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
    deps_dir: Path | None = None  # AL-042: 導入済み依存（読み取り専用で /deps に渡す）

    def run(self, snapshot_root: Path) -> TestOutcome:
        if not has_fixed_tests(snapshot_root):
            return TestOutcome.UNKNOWN
        deps: list[str] = []
        if self.deps_dir is not None:
            deps = [
                "-v",
                f"{self.deps_dir.resolve()}:{DEPS_MOUNT}:ro",
                "-e",
                f"PYTHONPATH={DEPS_MOUNT}",
            ]
        cmd = [
            self.binary,
            "run",
            "--rm",
            *_HARDENING,
            *deps,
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


@dataclass(frozen=True)
class PreparedDependencyRunner:
    """依存導入済みのランナー。実行直前に依存ディレクトリが導入時のままか確かめる。"""

    container: ContainerUnittestRunner
    deps_dir: Path
    installed: InstalledDependencies
    max_bytes: int = MAX_DEPS_BYTES
    max_files: int = MAX_DEPS_FILES

    def run(self, snapshot_root: Path) -> TestOutcome:
        try:
            now = inspect_dependencies(
                self.deps_dir, max_bytes=self.max_bytes, max_files=self.max_files
            )
        except (DependencyError, OSError):
            return TestOutcome.UNKNOWN
        if now.digest != self.installed.digest:
            return TestOutcome.UNKNOWN
        return self.container.run(snapshot_root)


@dataclass(frozen=True)
class DependencyUnittestRunner:
    """依存を導入してから使い捨てコンテナで unittest を実行する（AL-042 / ADR-014）。

    `prepare()` 前の `run()` は依存なしで実行せず unknown を返す（準備漏れを合格にしない）。
    """

    installer: DependencyInstaller = field(default_factory=UvInstaller)
    binary: str = "docker"
    image: str = TEST_IMAGE
    timeout: int = 600
    max_bytes: int = MAX_DEPS_BYTES
    max_files: int = MAX_DEPS_FILES

    def run(self, snapshot_root: Path) -> TestOutcome:
        return TestOutcome.UNKNOWN

    def prepare(self, base_root: Path, deps_dir: Path) -> TestRunner:
        try:
            installed = install_into(
                base_root,
                deps_dir,
                self.installer,
                max_bytes=self.max_bytes,
                max_files=self.max_files,
            )
        except DependencyError as e:
            return DisabledTestRunner(reason=f"{_DEP_PREFIX}{e.code}")
        except Exception:  # 導入器の想定外の異常も「検査不能」（合格にしない）
            return DisabledTestRunner(reason=f"{_DEP_PREFIX}installer_exception")
        container = ContainerUnittestRunner(
            binary=self.binary, image=self.image, timeout=self.timeout, deps_dir=deps_dir
        )
        return PreparedDependencyRunner(
            container, deps_dir, installed, max_bytes=self.max_bytes, max_files=self.max_files
        )


def prepare_test_runner(runner: TestRunner, base_root: Path, deps_dir: Path) -> TestRunner:
    """準備が必要なランナーなら元スナップショットで準備する。それ以外はそのまま返す。"""

    if isinstance(runner, PreparableTestRunner):
        return runner.prepare(base_root, deps_dir)
    return runner


AuditValue = str | int | bool | None | list[str | int | bool | None]


def dependency_audit(runner: TestRunner) -> dict[str, AuditValue] | None:
    """依存導入の結果を監査用に要約する（秘密情報は含まない）。導入しない場合は None。

    失敗時は {"dependency_error": <コード>}（コードは短い固定語。監査のマスク処理を通る長さ）。
    """

    if isinstance(runner, PreparedDependencyRunner):
        return {
            "deps_digest": runner.installed.digest,
            "distributions": list(runner.installed.distributions),
            "bytes": runner.installed.total_bytes,
            "files": runner.installed.file_count,
        }
    if isinstance(runner, DisabledTestRunner) and runner.reason.startswith(_DEP_PREFIX):
        return {"dependency_error": runner.reason.removeprefix(_DEP_PREFIX)}
    return None


def select_test_runner(
    *,
    static_boundary: BoundaryStatus,
    accepted: bool,
    runner: TestRunner | None = None,
    install_dependencies: bool = False,
    installer: DependencyInstaller | None = None,
) -> TestRunner:
    """境界の実測と利用者の受け入れが揃ったときだけ実行ランナーを返す（ADR-013）。

    依存導入（ADR-014）は、さらに `install_dependencies`（設定
    `accept_test_dependency_install`）が真のときだけ。
    """

    if static_boundary is BoundaryStatus.VERIFIED and accepted:
        if runner is not None:
            return runner
        if install_dependencies:
            return DependencyUnittestRunner(installer=installer or UvInstaller())
        return ContainerUnittestRunner()
    return DisabledTestRunner()
