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
import re
import secrets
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

# 固定の実行スクリプト。合言葉（ノンス）は標準入力で受け取り、対象コードを読み込む前に
# 標準入力を閉じる。全テストが最後まで実行されたときだけ、合言葉付きの結果を 1 行出す。
# 読み込み時の終了・偽の「OK」出力では合言葉付きの結果が出ないため合格にならない。
_WRAPPER = (
    "import json, sys, unittest\n"
    "def _aegis(nonce):\n"
    "    suite = unittest.defaultTestLoader.discover('tests', top_level_dir='.')\n"
    "    r = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(suite)\n"
    "    out = {'nonce': nonce, 'ran': r.testsRun, 'failures': len(r.failures),\n"
    "           'errors': len(r.errors), 'skipped': len(r.skipped),\n"
    "           'unexpected': len(r.unexpectedSuccesses)}\n"
    "    sys.__stdout__.write('AEGIS-RESULT ' + json.dumps(out) + '\\n')\n"
    "    sys.__stdout__.flush()\n"
    "_n = sys.stdin.readline().strip()\n"
    "sys.stdin.close()\n"
    "_aegis(_n)\n"
    "del _n\n"
)
_RESULT = re.compile(r"^AEGIS-RESULT (\{.*\})$", re.MULTILINE)


def parse_wrapper_output(stdout: str, nonce: str) -> tuple[bool, TestStats] | None:
    """合言葉の一致する結果行がちょうど 1 つあるときだけ (全件成功か, 件数) を返す。"""

    import json

    lines = _RESULT.findall(stdout)
    if len(lines) != 1:
        return None
    try:
        data = json.loads(lines[0])
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("nonce") != nonce:
        return None
    try:
        ran, skipped = int(data["ran"]), int(data["skipped"])
        bad = int(data["failures"]) + int(data["errors"]) + int(data["unexpected"])
    except (KeyError, TypeError, ValueError):
        return None
    return bad == 0, TestStats(ran=ran, skipped=skipped)


@dataclass(frozen=True)
class TestStats:
    """unittest の出力から読んだ実行件数（赤チーム検証: 終了コード 0 だけでは偽装できた）。"""

    ran: int
    skipped: int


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
    # 実行ごとの件数（スナップショットのパス → 件数）。元と候補の比較に使う。
    stats: dict[str, TestStats] = field(default_factory=dict, compare=False, hash=False)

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
            "-i",
            *_HARDENING,
            *deps,
            "-v",
            f"{snapshot_root.resolve()}:/input:ro",
            "-w",
            "/input",
            self.image,
            "python",
            "-c",
            _WRAPPER,
        ]
        nonce = secrets.token_hex(16)
        try:
            proc = subprocess.run(  # noqa: S603 - 固定テンプレート、対象やAI出力を引数に使わない
                cmd,
                input=nonce + "\n",
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError):
            return TestOutcome.UNKNOWN
        parsed = parse_wrapper_output(proc.stdout or "", nonce)
        if parsed is None:
            return TestOutcome.UNKNOWN  # 最後まで実行された証拠がない（終了・偽装・異常）
        all_ok, stats = parsed
        if not all_ok:
            return TestOutcome.FAILED
        if stats.ran == 0 or stats.skipped >= stats.ran:
            return TestOutcome.UNKNOWN
        self.stats[str(snapshot_root.resolve())] = stats
        return TestOutcome.PASSED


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


def run_stats(runner: object, snapshot_root: Path) -> TestStats | None:
    """ランナー（依存付きのラッパーを含む）から、その実行の件数を取り出す。"""

    target: object = getattr(runner, "container", runner)
    stats = getattr(target, "stats", None)
    if not isinstance(stats, dict):
        return None
    value = stats.get(str(snapshot_root.resolve()))
    return value if isinstance(value, TestStats) else None


def compare_test_runs(
    base: TestOutcome, cand: TestOutcome, base_stats: TestStats | None, cand_stats: TestStats | None
) -> TestOutcome:
    """両側が合格でも、候補の実行件数が減る・スキップが増えるなら候補を不合格とする。"""

    if base is not TestOutcome.PASSED or cand is not TestOutcome.PASSED:
        return cand
    if base_stats is None or cand_stats is None:
        return cand  # 件数を記録しないランナー（テスト用の代役など）は従来どおり
    if cand_stats.ran < base_stats.ran or cand_stats.skipped > base_stats.skipped:
        return TestOutcome.FAILED
    return cand
