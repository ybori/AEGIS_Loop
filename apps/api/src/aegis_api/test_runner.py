"""固定テストの隔離実行（AL-038 / ADR-013）。

対象コードを実行するため、既定では実行しない（結果 unknown → verified にならない）。
利用者が静的コンテナ境界（`accept_static_container_boundary=true`）と対象のテスト実行
（`accept_target_test_execution=true`）の両方を明示的に受け入れ、かつ静的コンテナ境界が実測で
VERIFIED の場合だけ、使い捨てコンテナで `python -m unittest` を実行する（ADR-028）。

固定テストマニフェスト = スナップショットの tests/ 配下ファイルの (パス, sha256) の一覧の
ダイジェスト。元と候補で一致しなければ AL-021 の verify() が manifest_mismatch で fail にする。

AL-042 / ADR-014: 利用者がさらに `accept_test_dependency_install=true` を指定した場合だけ、
元スナップショットの requirements.txt から wheel のみを隔離外で導入し（対象のコードは実行しない）、
同じ依存ディレクトリを元・候補の両方に読み取り専用で /deps にマウントする。導入の失敗は unknown。

AL-045 / ADR-020 §3: 対象リポジトリの `security_tests/`（人がコミットした再現テスト）を、
同じ隔離コンテナ・同じ合言葉付き実行スクリプト・同じ依存で別に実行する（`run_repro`）。
再現テストは「元で失敗し候補で合格」が期待なので、結果の読み方だけが異なる（`repro_outcome`）。

AL-073 / ADR-026 案 G: `security_tests/*.repro.json`（関数単位の宣言的な仕様）があれば、同じ隔離
コンテナで固定の実行器（`host_repro.EXECUTOR`）を動かし、観測した戻り値・例外の型だけを受け取って
ホストが期待と比べる（`run_host_repro`）。コンテナの中の「合格」の申告は使わない。
実行器も対象コードを実行するため、受け入れ条件は固定テストと同じ（静的境界の受け入れ・実測
VERIFIED・対象のテスト実行の受け入れの 3 つ。`select_test_runner` が選ばなければ
`DisabledTestRunner` で UNKNOWN）。

AL-077: コンテナの出力（標準出力・標準エラー）が UTF-8 として読めなければ、どの実行（固定テスト・
再現テスト・ホスト判定の実行器）も UNKNOWN にする（エラーで止めない・置換して読み進めない）。
"""

from __future__ import annotations

import hashlib
import re
import secrets
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

from aegis_adapters.containers import container_name, run_container
from aegis_core.safety import BoundaryStatus
from aegis_core.verification import TestOutcome

from .host_repro import (
    EXECUTOR,
    HostReproRun,
    SpecError,
    executor_request,
    judge,
    load_specs,
    parse_executor_output,
    unknown_run,
)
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
SECURITY_TEST_DIR = "security_tests"  # 再現テスト（AL-045 / ADR-020 §3）
# 実行スクリプトの開始ディレクトリは固定値だけ（対象のデータから組み立てない）
_SUITE_DIRS: frozenset[str] = frozenset({TEST_DIR, SECURITY_TEST_DIR})
DEPS_MOUNT = "/deps"
_INPUT_MOUNT = "/input"
_DEP_PREFIX = "dependency_"

# 対象のパス（コンテナ内）を実行スクリプトへ渡す環境変数（AL-057）。値は固定値だけ。
TARGET_PATH_ENV = "AEGIS_TEST_PATH"
# インタープリタの起動オプション（AL-057）。-I: 作業ディレクトリ・PYTHONPATH・ユーザーの
# site-packages を sys.path に入れず、PYTHON* 環境変数を無視する（-E -P -s 相当）。
# -B: -I で PYTHONDONTWRITEBYTECODE が無視されるため、バイトコードを書かないことを明示する。
_PYTHON_FLAGS: tuple[str, ...] = ("-I", "-B")

# 固定の実行スクリプト。合言葉（ノンス）は標準入力で受け取り、対象コードを読み込む前に
# 標準入力を閉じる。全テストが最後まで実行されたときだけ、合言葉付きの結果を 1 行出す。
# 読み込み時の終了・偽の「OK」出力では合言葉付きの結果が出ないため合格にならない。
#
# AL-057: 対象（/input）と依存（/deps）は、標準ライブラリの後ろ・site-packages の前に
# 明示的に加える（-I のため作業ディレクトリは sys.path に入らない）。直下の `pprint.py` 等が
# 標準ライブラリより先に読まれて結果を偽装することを防ぐ。/input が sys.path にあるため、
# unittest の探索は /input を先頭に挿し直さない。
# 結果行は json を使わず、対象コードが動く前に取り出した書き込み関数と文字列の書式だけで作る
# （対象コードが json.dumps 等のモジュール属性を差し替えても結果が変わらない）。合言葉は
# 関数内の局所変数だけに置き、`__main__` の大域変数には置かない。ただし同じプロセスで動く
# 対象コードはフレームをたどれば局所変数も読める（秘匿ではない。ADR-026 の既知事項・AL-076 L1）。
# 偽の結果行は、差分の禁止語（多層防御）と元との件数の一致（compare_test_runs）で狭めるだけで、
# 防ぎきれない（ADR-026 で受容した残リスク）。
_WRAPPER_TEMPLATE = (
    "import os, site, sys, unittest\n"
    "def _aegis():\n"
    "    write, flush, count = sys.__stdout__.write, sys.__stdout__.flush, len\n"
    '    fmt = (\'AEGIS-RESULT {"nonce": "%s", "ran": %d, "failures": %d, \'\n'
    '           \'"errors": %d, "skipped": %d, "unexpected": %d, "expected": %d}\\n\')\n'
    "    nonce = sys.stdin.readline().strip()\n"
    "    sys.stdin.close()\n"
    "    extra = [p for p in os.environ.get('@ENV@', '').split(':') if p]\n"
    "    sp = set(site.getsitepackages())\n"
    "    at = next((i for i, p in enumerate(sys.path) if p in sp), len(sys.path))\n"
    "    sys.path[at:at] = extra\n"
    "    suite = unittest.defaultTestLoader.discover('@SUITE@', top_level_dir='.')\n"
    "    r = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(suite)\n"
    "    write(fmt % (nonce, r.testsRun, count(r.failures), count(r.errors),\n"
    "                 count(r.skipped), count(r.unexpectedSuccesses),\n"
    "                 count(r.expectedFailures)))\n"
    "    flush()\n"
    "_aegis()\n"
)


def _wrapper(suite_dir: str) -> str:
    """固定の実行スクリプト。開始ディレクトリは許可した固定値だけ（tests / security_tests）。"""

    if suite_dir not in _SUITE_DIRS:
        raise ValueError("unsupported test suite directory")
    return _WRAPPER_TEMPLATE.replace("@ENV@", TARGET_PATH_ENV).replace("@SUITE@", suite_dir)


_WRAPPER = _wrapper(TEST_DIR)
_REPRO_WRAPPER = _wrapper(SECURITY_TEST_DIR)
_RESULT = re.compile(r"^AEGIS-RESULT (\{.*\})$", re.MULTILINE)


@dataclass(frozen=True)
class WrapperResult:
    """合言葉付きの結果行の中身（件数のみ。テストの出力本文は持たない）。"""

    ran: int
    failures: int
    errors: int
    skipped: int
    unexpected: int
    expected: int = 0

    @property
    def stats(self) -> TestStats:
        return TestStats(ran=self.ran, skipped=self.skipped)


def parse_wrapper_result(stdout: str, nonce: str) -> WrapperResult | None:
    """合言葉の一致する結果行がちょうど 1 つあるときだけ件数を返す。"""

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
        res = WrapperResult(
            ran=int(data["ran"]),
            failures=int(data["failures"]),
            errors=int(data["errors"]),
            skipped=int(data["skipped"]),
            unexpected=int(data["unexpected"]),
            expected=int(data.get("expected", 0)),
        )
    except (KeyError, TypeError, ValueError):
        return None
    if min(res.ran, res.failures, res.errors, res.skipped, res.unexpected, res.expected) < 0:
        return None
    return res


def parse_wrapper_output(stdout: str, nonce: str) -> tuple[bool, TestStats] | None:
    """合言葉の一致する結果行がちょうど 1 つあるときだけ (全件成功か, 件数) を返す。"""

    res = parse_wrapper_result(stdout, nonce)
    if res is None:
        return None
    bad = res.failures + res.errors + res.unexpected
    return bad == 0, res.stats


def repro_outcome(res: WrapperResult | None) -> TestOutcome:
    """再現テスト 1 回分の結果（AL-045）。

    - 合言葉付きの結果が無い・1 件も実行されない → UNKNOWN
    - スキップ・想定内の失敗（expectedFailure）・想定外の成功がある → UNKNOWN
      （読み込み時の SkipTest 等で「失敗/合格」を装えないようにする）
    - 失敗またはエラーが 1 件以上 → FAILED（元で期待される結果）
    - 全件合格 → PASSED（候補で期待される結果）
    """

    if res is None or res.ran <= 0:
        return TestOutcome.UNKNOWN
    if res.skipped or res.expected or res.unexpected:
        return TestOutcome.UNKNOWN
    if res.failures + res.errors > 0:
        return TestOutcome.FAILED
    return TestOutcome.PASSED


def compare_repro_runs(
    base: TestOutcome,
    cand: TestOutcome,
    base_res: WrapperResult | None,
    cand_res: WrapperResult | None,
) -> TestOutcome:
    """候補の再現テストは、元と同じ件数だけ実行されていなければ UNKNOWN とする。

    件数を記録しないランナー（テスト用の代役など）は、結果をそのまま使う。
    """

    if cand is TestOutcome.UNKNOWN or base is TestOutcome.UNKNOWN:
        return cand
    if base_res is None or cand_res is None:
        return cand
    if cand_res.ran != base_res.ran:
        return TestOutcome.UNKNOWN
    return cand


@dataclass(frozen=True)
class TestStats:
    """unittest の出力から読んだ実行件数（赤チーム検証: 終了コード 0 だけでは偽装できた）。"""

    ran: int
    skipped: int


_HARDENING: tuple[str, ...] = (
    "--pull",
    "never",  # AL-074 / ADR-027 Q5: イメージを取得しない（無ければ起動せずに失敗する）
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


# AL-080 L2（AL-076）: ホスト判定の再現テストの実行器には、仕様（security_tests/*.repro.json）を
# 見せない。仕様はホストだけが読む（期待は標準入力でも渡さない）。/input の security_tests/ を空の
# 読み取り専用 tmpfs で覆う（docker はマウント先の浅い順に重ねるため、/input の後に重なる）。
# これが無いと、仕様を実行時に読み、フレームから合言葉と記録用の fd を取って期待どおりの記録を書く
# 汎用の差分で、直していない対象が passed になった。実行器が呼べるモジュールは security_tests/ に
# 置けない（host_repro._RESERVED_TOP）ため、実行に必要なものは減らない。
_HIDE_SPEC_DIR: tuple[str, ...] = (
    "--tmpfs",
    f"{_INPUT_MOUNT}/{SECURITY_TEST_DIR}:ro,noexec,nosuid,nodev,size=4k,mode=0555",
)


def _manifest_entries(snapshot_root: Path, suite_dir: str) -> list[str]:
    entries: list[str] = []
    base = snapshot_root / suite_dir
    if base.is_dir():
        for p in sorted(base.rglob("*")):
            if p.is_file() and not p.is_symlink():
                rel = p.relative_to(snapshot_root).as_posix()
                entries.append(f"{rel}\x1f{hashlib.sha256(p.read_bytes()).hexdigest()}")
    return entries


def test_manifest_digest(snapshot_root: Path) -> str:
    """tests/ 配下の全ファイルの (相対パス, sha256) を並べたダイジェスト。"""

    entries = _manifest_entries(snapshot_root, TEST_DIR)
    return hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()


def repro_manifest_digest(snapshot_root: Path) -> str:
    """security_tests/ 配下の全ファイルの (相対パス, sha256) のダイジェスト（AL-045）。

    再現テストが無ければ空文字（verify() は空のマニフェストを判定材料にしない）。
    """

    entries = _manifest_entries(snapshot_root, SECURITY_TEST_DIR)
    if not entries:
        return ""
    return hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()


def _has_suite(snapshot_root: Path, suite_dir: str) -> bool:
    base = snapshot_root / suite_dir
    if not base.is_dir() or base.is_symlink():
        return False
    return any(p.is_file() and not p.is_symlink() for p in base.rglob("test*.py"))


def has_fixed_tests(snapshot_root: Path) -> bool:
    base = snapshot_root / TEST_DIR
    return base.is_dir() and any(p.suffix == ".py" for p in base.rglob("test*.py"))


def has_repro_tests(snapshot_root: Path) -> bool:
    """security_tests/ に test*.py があるか（AL-045）。"""

    return _has_suite(snapshot_root, SECURITY_TEST_DIR)


class TestRunner(Protocol):
    def run(self, snapshot_root: Path) -> TestOutcome: ...


@runtime_checkable
class PreparableTestRunner(Protocol):
    """元スナップショットから実行準備（依存導入）が必要なランナー（AL-042）。"""

    def run(self, snapshot_root: Path) -> TestOutcome: ...

    def prepare(self, base_root: Path, deps_dir: Path) -> TestRunner: ...


@runtime_checkable
class ReproTestRunner(Protocol):
    """再現テスト（security_tests/）も実行できるランナー（AL-045）。"""

    def run(self, snapshot_root: Path) -> TestOutcome: ...

    def run_repro(self, snapshot_root: Path) -> TestOutcome: ...


@runtime_checkable
class HostReproRunner(Protocol):
    """ホスト側で判定する再現テスト（security_tests/*.repro.json）を実行できるランナー（AL-073）。"""

    def run(self, snapshot_root: Path) -> TestOutcome: ...

    def run_host_repro(self, snapshot_root: Path) -> HostReproRun: ...


@dataclass(frozen=True)
class DisabledTestRunner:
    """テスト実行を行わない（既定）。結果は常に unknown。"""

    reason: str = "test execution not accepted"

    def run(self, snapshot_root: Path) -> TestOutcome:
        return TestOutcome.UNKNOWN

    def run_repro(self, snapshot_root: Path) -> TestOutcome:
        return TestOutcome.UNKNOWN

    def run_host_repro(self, snapshot_root: Path) -> HostReproRun:
        return unknown_run("runner_disabled")


@dataclass(frozen=True)
class ContainerUnittestRunner:
    """使い捨てコンテナで `python -m unittest discover` を実行する（ADR-013）。"""

    binary: str = "docker"
    image: str = TEST_IMAGE
    timeout: int = 600
    deps_dir: Path | None = None  # AL-042: 導入済み依存（読み取り専用で /deps に渡す）
    # 実行ごとの件数（スナップショットのパス → 件数）。元と候補の比較に使う。
    stats: dict[str, TestStats] = field(default_factory=dict, compare=False, hash=False)
    # 再現テストの実行ごとの件数（AL-045）。元と候補の実行件数の比較に使う。
    repro_stats: dict[str, WrapperResult] = field(default_factory=dict, compare=False, hash=False)

    def run(self, snapshot_root: Path) -> TestOutcome:
        if not has_fixed_tests(snapshot_root):
            return TestOutcome.UNKNOWN
        parsed = self._invoke(snapshot_root, _WRAPPER)
        if parsed is None:
            return TestOutcome.UNKNOWN  # 最後まで実行された証拠がない（終了・偽装・異常）
        bad = parsed.failures + parsed.errors + parsed.unexpected
        stats = parsed.stats
        if bad:
            return TestOutcome.FAILED
        if stats.ran == 0 or stats.skipped >= stats.ran:
            return TestOutcome.UNKNOWN
        self.stats[str(snapshot_root.resolve())] = stats
        return TestOutcome.PASSED

    def run_repro(self, snapshot_root: Path) -> TestOutcome:
        """security_tests/ を同じ隔離・同じ合言葉付き実行スクリプトで実行する（AL-045）。"""

        if not has_repro_tests(snapshot_root):
            return TestOutcome.UNKNOWN
        parsed = self._invoke(snapshot_root, _REPRO_WRAPPER)
        outcome = repro_outcome(parsed)
        if parsed is not None and outcome is not TestOutcome.UNKNOWN:
            self.repro_stats[str(snapshot_root.resolve())] = parsed
        return outcome

    def run_host_repro(self, snapshot_root: Path) -> HostReproRun:
        """仕様を検証し、固定の実行器を同じ隔離で動かし、観測をホストで判定する（AL-073）。

        仕様の不正・時間切れ・起動の失敗・非 0 終了・出力の不正は UNKNOWN（合格にしない）。
        仕様の値はコマンドラインに入れず、標準入力（JSON）だけで渡す。
        """

        try:
            spec = load_specs(snapshot_root)
        except SpecError as e:
            return unknown_run(f"spec_{e.code}")
        except OSError:
            return unknown_run("spec_unreadable")
        nonce = secrets.token_hex(16)
        deps: list[str] = []
        target_path = _INPUT_MOUNT
        if self.deps_dir is not None:
            deps = [
                "-v",
                f"{self.deps_dir.resolve()}:{DEPS_MOUNT}:ro",
                "-e",
                f"PYTHONPATH={DEPS_MOUNT}",
            ]
            target_path = f"{_INPUT_MOUNT}:{DEPS_MOUNT}"
        # AL-066: 時間切れ・例外のときに名前で止めて消す。起動オプションは固定テストと同じ
        # _HARDENING（AL-074 の --pull never を含む: 固定イメージが手元に無ければ取得せずに
        # 失敗させる → 非 0 終了 → UNKNOWN）。--pull は _HARDENING の 1 つだけにする。
        # 受け入れ条件はランナーの選択（select_test_runner、ADR-028）で固定テストと同じ。
        name = container_name("host-repro")
        cmd = [
            self.binary,
            "run",
            "--rm",
            "--name",
            name,
            "-i",
            *_HARDENING,
            *deps,
            "-e",
            f"{TARGET_PATH_ENV}={target_path}",
            "-v",
            f"{snapshot_root.resolve()}:{_INPUT_MOUNT}:ro",
            *_HIDE_SPEC_DIR,
            "-w",
            _INPUT_MOUNT,
            self.image,
            "python",
            *_PYTHON_FLAGS,
            "-c",
            EXECUTOR,
        ]
        count = len(spec.cases)
        try:
            proc = run_container(
                cmd, name, input=executor_request(spec, nonce), timeout=self.timeout
            )
        except subprocess.TimeoutExpired:
            return unknown_run("timeout", count)
        except (OSError, ValueError):  # 起動の失敗・出力が文字として読めない（AL-077）
            return unknown_run("container_error", count)
        if proc.returncode != 0:
            return unknown_run("exit_nonzero", count)
        observations = parse_executor_output(proc.stdout or "", nonce, count)
        if observations is None:
            return unknown_run("output_invalid", count)
        return judge(spec.cases, observations)

    def _invoke(self, snapshot_root: Path, wrapper: str) -> WrapperResult | None:
        """固定の実行スクリプトを使い捨てコンテナで実行し、合言葉付きの結果だけを返す。"""

        if wrapper not in (_WRAPPER, _REPRO_WRAPPER):
            raise ValueError("unsupported wrapper")
        deps: list[str] = []
        target_path = _INPUT_MOUNT
        if self.deps_dir is not None:
            # 実行スクリプトは -I で PYTHONPATH を無視し、TARGET_PATH_ENV で /deps を
            # 標準ライブラリの後ろに加える（AL-057）。PYTHONPATH はテストが起動する
            # 子プロセス向けに従来どおり渡す。
            deps = [
                "-v",
                f"{self.deps_dir.resolve()}:{DEPS_MOUNT}:ro",
                "-e",
                f"PYTHONPATH={DEPS_MOUNT}",
            ]
            target_path = f"{_INPUT_MOUNT}:{DEPS_MOUNT}"
        # AL-066: 時間切れ・例外のときに名前で止めて消すため、推測できない一意の名前を付ける。
        name = container_name("test")
        cmd = [
            self.binary,
            "run",
            "--rm",
            "--name",
            name,
            "-i",
            *_HARDENING,
            *deps,
            "-e",
            f"{TARGET_PATH_ENV}={target_path}",
            "-v",
            f"{snapshot_root.resolve()}:{_INPUT_MOUNT}:ro",
            "-w",
            _INPUT_MOUNT,
            self.image,
            "python",
            *_PYTHON_FLAGS,
            "-c",
            wrapper,
        ]
        nonce = secrets.token_hex(16)
        try:
            # 固定テンプレート、対象やAI出力を引数に使わない。時間切れ・例外ならコンテナを消す。
            proc = run_container(cmd, name, input=nonce + "\n", timeout=self.timeout)
        except (subprocess.TimeoutExpired, OSError):
            return None  # 停止の成否に依らず検査不能（停止の失敗はログに残る）
        except UnicodeDecodeError:
            # AL-077: 対象が標準出力・標準エラーに不正な UTF-8 を書いた。出力を文字として読めず、
            # 合言葉付きの結果を確かめられないので検査不能（置換して読み進めることはしない）。
            # コンテナの停止・削除の確認は run_container が例外の経路で済ませている（AL-066）。
            return None
        return parse_wrapper_result(proc.stdout or "", nonce)


@dataclass(frozen=True)
class PreparedDependencyRunner:
    """依存導入済みのランナー。実行直前に依存ディレクトリが導入時のままか確かめる。"""

    container: ContainerUnittestRunner
    deps_dir: Path
    installed: InstalledDependencies
    max_bytes: int = MAX_DEPS_BYTES
    max_files: int = MAX_DEPS_FILES

    def run(self, snapshot_root: Path) -> TestOutcome:
        if not self._deps_intact():
            return TestOutcome.UNKNOWN
        return self.container.run(snapshot_root)

    def run_repro(self, snapshot_root: Path) -> TestOutcome:
        if not self._deps_intact():
            return TestOutcome.UNKNOWN
        return self.container.run_repro(snapshot_root)

    def run_host_repro(self, snapshot_root: Path) -> HostReproRun:
        if not self._deps_intact():
            return unknown_run("dependencies_changed")
        return self.container.run_host_repro(snapshot_root)

    def _deps_intact(self) -> bool:
        try:
            now = inspect_dependencies(
                self.deps_dir, max_bytes=self.max_bytes, max_files=self.max_files
            )
        except (DependencyError, OSError):
            return False
        return now.digest == self.installed.digest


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

    def run_repro(self, snapshot_root: Path) -> TestOutcome:
        return TestOutcome.UNKNOWN  # 準備前は再現テストも実行しない

    def run_host_repro(self, snapshot_root: Path) -> HostReproRun:
        return unknown_run("not_prepared")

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


# テストを実行しない理由（ADR-028）。verify-run の応答で返し、利用者に理由を示す
# （短い固定語。監査・ログの共通マスクで伏せられない長さにしている）
TESTS_NOT_RUN_STATIC_NOT_ACCEPTED = "static_not_accepted"
TESTS_NOT_RUN_BOUNDARY_NOT_VERIFIED = "boundary_not_verified"
TESTS_NOT_RUN_NOT_ACCEPTED = "tests_not_accepted"


def select_test_runner(
    *,
    static_boundary: BoundaryStatus,
    static_accepted: bool,
    test_execution_accepted: bool,
    runner: TestRunner | None = None,
    install_dependencies: bool = False,
    installer: DependencyInstaller | None = None,
) -> TestRunner:
    """境界の実測と利用者の 2 つの受け入れが揃ったときだけ実行ランナーを返す（ADR-013, ADR-028）。

    - `static_accepted`（設定 `accept_static_container_boundary`）: 偽なら製品の経路では境界が
      測られず VERIFIED にならないが、ここでも独立に要求する（多重防御）。
    - `test_execution_accepted`（設定 `accept_target_test_execution`）: 対象コードの実行の受け入れ。
      旧キー `accept_container_test_boundary` はこれに当たらない（静的境界の別名だけ）。
    - 依存導入（ADR-014）は、さらに `install_dependencies`（設定
      `accept_test_dependency_install`）が真のときだけ。

    選ばれなければ `DisabledTestRunner`（結果は常に unknown）で、`reason` に最初に欠けた条件を残す。
    """

    if not static_accepted:
        return DisabledTestRunner(reason=TESTS_NOT_RUN_STATIC_NOT_ACCEPTED)
    if static_boundary is not BoundaryStatus.VERIFIED:
        return DisabledTestRunner(reason=TESTS_NOT_RUN_BOUNDARY_NOT_VERIFIED)
    if not test_execution_accepted:
        return DisabledTestRunner(reason=TESTS_NOT_RUN_NOT_ACCEPTED)
    if runner is not None:
        return runner
    if install_dependencies:
        return DependencyUnittestRunner(installer=installer or UvInstaller())
    return ContainerUnittestRunner()


def why_tests_not_run(runner: object) -> str | None:
    """選ばれたランナーがテストを実行しない理由（受け入れ・境界の欠け）。実行するなら None。"""

    if isinstance(runner, DisabledTestRunner) and not runner.reason.startswith(_DEP_PREFIX):
        return runner.reason
    return None


def run_stats(runner: object, snapshot_root: Path) -> TestStats | None:
    """ランナー（依存付きのラッパーを含む）から、その実行の件数を取り出す。"""

    target: object = getattr(runner, "container", runner)
    stats = getattr(target, "stats", None)
    if not isinstance(stats, dict):
        return None
    value = stats.get(str(snapshot_root.resolve()))
    return value if isinstance(value, TestStats) else None


def run_repro_tests(runner: object, snapshot_root: Path) -> TestOutcome:
    """ランナーが再現テストに対応していれば実行する。対応しなければ UNKNOWN（AL-045）。"""

    if isinstance(runner, ReproTestRunner):
        return runner.run_repro(snapshot_root)
    return TestOutcome.UNKNOWN


def run_host_repro_tests(runner: object, snapshot_root: Path) -> HostReproRun:
    """ランナーがホスト判定の再現テストに対応していれば実行する。無ければ UNKNOWN（AL-073）。"""

    if isinstance(runner, HostReproRunner):
        return runner.run_host_repro(snapshot_root)
    return unknown_run("runner_unsupported")


def repro_run_stats(runner: object, snapshot_root: Path) -> WrapperResult | None:
    """ランナー（依存付きのラッパーを含む）から、その再現テスト実行の件数を取り出す。"""

    target: object = getattr(runner, "container", runner)
    stats = getattr(target, "repro_stats", None)
    if not isinstance(stats, dict):
        return None
    value = stats.get(str(snapshot_root.resolve()))
    return value if isinstance(value, WrapperResult) else None


def compare_test_runs(
    base: TestOutcome, cand: TestOutcome, base_stats: TestStats | None, cand_stats: TestStats | None
) -> TestOutcome:
    """両側が合格でも、候補の実行件数・スキップ件数が元と違えば候補を不合格とする。

    固定テストは元と候補でマニフェストが一致する（同じテスト）ため、件数は一致するはず。
    多い側も拒否する（AL-079 / AL-076 L1: 偽の結果行は件数を自由に書けるため、`ran=99` 等の
    多い件数を受け入れると合格の根拠にならない）。
    """

    if base is not TestOutcome.PASSED or cand is not TestOutcome.PASSED:
        return cand
    if base_stats is None or cand_stats is None:
        return cand  # 件数を記録しないランナー（テスト用の代役など）は従来どおり
    if cand_stats.ran != base_stats.ran or cand_stats.skipped != base_stats.skipped:
        return TestOutcome.FAILED
    return cand
