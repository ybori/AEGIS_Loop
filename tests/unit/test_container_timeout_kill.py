"""AL-066 / 脅威モデル §8 G13: 時間切れ・例外のときにコンテナを名前で止めて消す（Docker 非依存）。

docker の代役（呼び出しを記録するシェルスクリプト）で、次を確かめる。
- 起動の argv は従来の固定テンプレートに ``--name <推測できない一意の名前>`` が加わるだけ。
- 時間切れのあと、同じ名前で ``kill`` → ``rm -f`` → ``container inspect``（残っていないことの
  確認）を呼ぶ。
- 時間切れの結果は従来どおり（テスト実行は unknown、検査器は NetnsTesterError、境界プローブは
  不合格、スキャナーの実行は TimeoutExpired の送出）。停止を確かめられなくても合格にせず、
  理由を記録する。
- 正常終了では停止処理を呼ばない（結果は従来どおり）。
実 Docker での確認は tests/integration/test_container_timeout_kill_docker.py。
"""

from __future__ import annotations

import logging
import re
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from aegis_adapters import bandit, containers, gitleaks, opengrep, semgrep, trivy
from aegis_adapters.active_tester import ProbeSpec
from aegis_api import active_netns, boundary_check, test_runner
from aegis_api.test_runner import _HARDENING, _WRAPPER, TEST_IMAGE, ContainerUnittestRunner
from aegis_core.isolation import ProbeName
from aegis_core.verification import TestOutcome as Outcome

pytestmark = pytest.mark.safety

_NAME = re.compile(r"aegis-[a-z][a-z0-9-]*-[0-9a-f]{32}")
_SEP = "\x1f"  # 引数の区切り（引数は改行を含みうる）
_END = "\x1e"  # 呼び出しの区切り


class FakeDocker:
    """docker の代役。呼び出しごとに引数を記録する。

    run: ``run_mode`` が sleep なら眠る（時間切れ用）、result なら合言葉付きの結果行を返す、
    ok なら何もせず 0 で終わる。inspect: ``inspect_mode`` が gone なら「No such container」で 1、
    present なら running を出して 0、broken なら別のエラーで 1。
    """

    def __init__(
        self, tmp_path: Path, *, run_mode: str = "sleep", inspect_mode: str = "gone"
    ) -> None:
        self.log = tmp_path / "docker-calls.log"
        self.path = tmp_path / "fake-docker"
        run = {
            "sleep": "exec sleep 20",
            "result": (
                "read nonce\n"
                '  printf \'AEGIS-RESULT {"nonce": "%s", "ran": 1, "failures": 0, "errors": 0, '
                '"skipped": 0, "unexpected": 0, "expected": 0}\\n\' "$nonce"\n  exit 0'
            ),
            "ok": "exit 0",
        }[run_mode]
        inspect = {
            "gone": 'echo "Error response from daemon: No such container: $last" >&2; exit 1',
            "present": "echo running; exit 0",
            "broken": 'echo "Cannot connect to the Docker daemon" >&2; exit 1',
        }[inspect_mode]
        self.path.write_text(
            "#!/bin/sh\n"
            f'{{ for a in "$@"; do printf "%s{_SEP}" "$a"; done; printf "{_END}"; }}'
            f' >> "{self.log}"\n'
            'for a in "$@"; do last="$a"; done\n'
            'case "$1" in\n'
            f"  run)\n  {run}\n  ;;\n"
            "  kill) exit 0;;\n"
            '  rm) [ "$2" = "-f" ] && exit 0; exit 1;;\n'
            f'  container) [ "$2" = inspect ] || exit 1\n  {inspect}\n  ;;\n'
            "esac\nexit 2\n",
            encoding="utf-8",
        )
        self.path.chmod(0o755)

    @property
    def binary(self) -> str:
        return str(self.path)

    def calls(self) -> list[list[str]]:
        if not self.log.exists():
            return []
        return [
            rec.rstrip(_SEP).split(_SEP)
            for rec in self.log.read_text(encoding="utf-8").split(_END)
            if rec
        ]

    def started_name(self) -> str:
        """最初の ``run`` の argv で ``--rm`` の直後に付いた名前（形も確かめる）。"""

        run = self.calls()[0]
        assert run[:3] == ["run", "--rm", "--name"]
        assert _NAME.fullmatch(run[3]), run[3]
        return run[3]

    def assert_cleaned(self, name: str) -> None:
        """起動のあと、同じ名前で kill → rm -f → 残っていないことの確認、だけが呼ばれた。"""

        assert self.calls()[1:] == [
            ["kill", name],
            ["rm", "-f", name],
            ["container", "inspect", "--format", "{{.State.Status}}", name],
        ]


@pytest.fixture
def fast_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    # 「残っている」の再確認を短くする（既定は 15 秒）。
    monkeypatch.setattr(containers, "CLEANUP_TIMEOUT", 0.5)


def _snapshot(root: Path, suite: str = "tests") -> Path:
    (root / suite).mkdir(parents=True)
    (root / suite / "__init__.py").write_text("")
    (root / suite / "test_m.py").write_text("import unittest\n")
    return root


# --- 名前と起動の前提 --------------------------------------------------------------------


def test_container_names_are_unique_and_unpredictable() -> None:
    names = {containers.container_name("test") for _ in range(200)}
    assert len(names) == 200
    assert all(_NAME.fullmatch(n) and n.startswith("aegis-test-") for n in names)
    for bad in ("", "Test", "a b", "x;rm", "-x", "a" * 40):
        with pytest.raises(ValueError):
            containers.container_name(bad)


@pytest.mark.parametrize(
    "argv",
    [
        ["docker", "run", "--rm", "img"],  # 名前なし
        ["docker", "run", "--rm", "--name", "other", "img"],  # 別の名前
        ["docker", "exec", "--name", "n", "img"],  # run 以外
        ["docker", "run", "--rm", "--name"],  # 値なし
    ],
)
def test_run_container_requires_matching_name(argv: list[str]) -> None:
    with pytest.raises(ValueError):
        containers.run_container(argv, "n", timeout=1)


# --- 固定テスト・再現テストの実行（ContainerUnittestRunner） ------------------------------


@pytest.mark.parametrize("repro", [False, True])
def test_test_runner_timeout_kills_named_container(tmp_path: Path, repro: bool) -> None:
    fake = FakeDocker(tmp_path)
    snap = _snapshot(tmp_path / "s", "security_tests" if repro else "tests")
    runner = ContainerUnittestRunner(binary=fake.binary, timeout=1)
    outcome = runner.run_repro(snap) if repro else runner.run(snap)
    assert outcome is Outcome.UNKNOWN  # 時間切れは従来どおり検査不能
    name = fake.started_name()
    assert name.startswith("aegis-test-")
    fake.assert_cleaned(name)
    assert runner.stats == {} and runner.repro_stats == {}


def test_test_runner_names_differ_per_run(tmp_path: Path) -> None:
    fake = FakeDocker(tmp_path, run_mode="ok")
    snap = _snapshot(tmp_path / "s")
    runner = ContainerUnittestRunner(binary=fake.binary)
    runner.run(snap)
    runner.run(snap)
    names = [c[3] for c in fake.calls()]
    assert len(names) == 2 and names[0] != names[1]


def test_test_runner_normal_argv_only_gains_name(tmp_path: Path) -> None:
    """正常終了の結果は従来どおりで、argv は従来の固定テンプレートに --name が加わるだけ。"""

    fake = FakeDocker(tmp_path, run_mode="result")
    snap = _snapshot(tmp_path / "s")
    assert ContainerUnittestRunner(binary=fake.binary).run(snap) is Outcome.PASSED
    [call] = fake.calls()  # 停止処理は呼ばない
    name = fake.started_name()
    before = [
        "run",
        "--rm",
        "-i",
        *_HARDENING,
        "-e",
        "AEGIS_TEST_PATH=/input",
        "-v",
        f"{snap.resolve()}:/input:ro",
        "-w",
        "/input",
        TEST_IMAGE,
        "python",
        "-I",
        "-B",
        "-c",
        _WRAPPER,
    ]
    assert call == [*before[:2], "--name", name, *before[2:]]


def test_test_runner_exception_kills_container_and_propagates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """時間切れ以外の例外（中断など）でも止めて消し、例外はそのまま送出する（結果を作らない）。"""

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], *args: Any, **kwargs: Any) -> Any:
        calls.append(list(cmd))
        if cmd[1] == "run":
            raise KeyboardInterrupt
        if cmd[1:3] == ["container", "inspect"]:
            return subprocess.CompletedProcess(cmd, 1, "", "Error: No such container: x")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    snap = _snapshot(tmp_path / "s")
    with pytest.raises(KeyboardInterrupt):
        ContainerUnittestRunner(binary="docker").run(snap)
    name = calls[0][calls[0].index("--name") + 1]
    assert [c[1:] for c in calls[1:]] == [
        ["kill", name],
        ["rm", "-f", name],
        ["container", "inspect", "--format", "{{.State.Status}}", name],
    ]


@pytest.mark.usefixtures("fast_cleanup")
@pytest.mark.parametrize("inspect_mode", ["present", "broken"])
def test_test_runner_cleanup_failure_is_logged_and_stays_unknown(
    tmp_path: Path, inspect_mode: str, caplog: pytest.LogCaptureFixture
) -> None:
    fake = FakeDocker(tmp_path, inspect_mode=inspect_mode)
    snap = _snapshot(tmp_path / "s")
    with caplog.at_level(logging.WARNING, logger="aegis.containers"):
        outcome = ContainerUnittestRunner(binary=fake.binary, timeout=1).run(snap)
    assert outcome is Outcome.UNKNOWN  # 停止を確かめられなくても合格にしない
    fake.started_name()
    expected = "still_present:running" if inspect_mode == "present" else "inspect_failed"
    # 名前（16 進 32 桁）はログのマスク処理（logging_redaction）で伏せられうるため、理由で確かめる。
    want = f"not confirmed removed after TimeoutExpired: {expected}"
    assert [r.getMessage() for r in caplog.records if want in r.getMessage()]


def test_missing_docker_is_unknown_without_delay(tmp_path: Path) -> None:
    # 起動できない（docker が無い）場合は停止処理も即座に諦める（待たない）。結果は unknown。
    snap = _snapshot(tmp_path / "s")
    runner = ContainerUnittestRunner(binary=str(tmp_path / "missing-docker"))
    assert runner.run(snap) is Outcome.UNKNOWN


# --- 対象 netns の検査器（active_netns） --------------------------------------------------


def test_netns_tester_timeout_kills_named_container(tmp_path: Path) -> None:
    fake = FakeDocker(tmp_path)
    spec = ProbeSpec(path="/", param="q", cls="reflected-xss")
    with pytest.raises(active_netns.NetnsTesterError) as ei:
        active_netns.run_active_probes_in_netns(
            "aegis-app-target-x", 8080, [spec], binary=fake.binary, timeout=1
        )
    assert str(ei.value) == "tester timed out"  # 従来どおり（所見なしとは扱わない）
    name = fake.started_name()
    assert name.startswith("aegis-tester-")
    fake.assert_cleaned(name)


def test_netns_tester_normal_argv_only_gains_name(tmp_path: Path) -> None:
    fake = FakeDocker(tmp_path, run_mode="ok")
    spec = ProbeSpec(path="/", param="q", cls="reflected-xss")
    with pytest.raises(active_netns.NetnsTesterError, match="no result"):
        active_netns.run_active_tester_in_netns(
            "aegis-app-target-x", 8080, [spec], binary=fake.binary
        )
    [call] = fake.calls()  # 正常に戻った実行では停止処理を呼ばない
    name = fake.started_name()
    before = [
        "run",
        "--rm",
        "-i",
        *boundary_check._LAB_HARDENING,
        "--network",
        "container:aegis-app-target-x",
        active_netns.TESTER_IMAGE,
        "python",
        "-B",
        "-c",
        active_netns._BOOT,  # AL-069: 固定の起動スクリプト（送信ごとの許可を標準入力で受ける）
    ]
    assert call == [*before[:2], "--name", name, *before[2:]]


@pytest.mark.usefixtures("fast_cleanup")
def test_netns_tester_cleanup_failure_is_reported(tmp_path: Path) -> None:
    fake = FakeDocker(tmp_path, inspect_mode="present")
    spec = ProbeSpec(path="/", param="q", cls="reflected-xss")
    with pytest.raises(active_netns.NetnsTesterError) as ei:
        active_netns.run_active_probes_in_netns(
            "aegis-app-target-x", 8080, [spec], binary=fake.binary, timeout=1
        )
    assert str(ei.value) == ("tester timed out; container cleanup failed: still_present:running")


# --- 境界プローブ（boundary_check） ------------------------------------------------------


def test_static_boundary_probe_timeout_kills_named_container(tmp_path: Path) -> None:
    fake = FakeDocker(tmp_path)
    runner = boundary_check.DockerRunner(binary=fake.binary, timeout=1)
    res = boundary_check._probe(runner, ProbeName.DROPPED_PRIVILEGES, 'test "$(id -u)" = 0')
    assert not res.passed and res.detail == "probe timed out"
    name = fake.started_name()
    assert name.startswith("aegis-probe-")
    fake.assert_cleaned(name)


def test_lab_probe_timeout_kills_named_container(tmp_path: Path) -> None:
    fake = FakeDocker(tmp_path)
    runner = boundary_check.DockerLabRunner("aegis-lab-target-x", binary=fake.binary, timeout=1)
    res = runner.probe("nc -z -w3 127.0.0.1 1", want="reachable")
    assert res is not None and not res.passed and res.detail == "timeout"
    name = fake.started_name()
    assert name.startswith("aegis-lab-probe-")
    fake.assert_cleaned(name)


@pytest.mark.usefixtures("fast_cleanup")
def test_boundary_probe_cleanup_failure_in_detail(tmp_path: Path) -> None:
    fake = FakeDocker(tmp_path, inspect_mode="present")
    runner = boundary_check.DockerRunner(binary=fake.binary, timeout=1)
    res = boundary_check._probe(runner, ProbeName.DROPPED_PRIVILEGES, 'test "$(id -u)" = 0')
    assert not res.passed
    assert res.detail == "probe timed out; container cleanup failed: still_present:running"
    lab = boundary_check.DockerLabRunner("t", binary=fake.binary, timeout=1)
    lres = lab.probe("true", want="blocked")
    assert lres is not None and not lres.passed
    assert lres.detail == "timeout; container cleanup failed: still_present:running"


@pytest.mark.parametrize(
    "lab",
    [
        lambda b: boundary_check.docker_container_lab(binary=b, timeout=1),
        # AL-068: 対象イメージはダイジェスト参照のみ。
        lambda b: boundary_check.docker_app_lab(
            active_netns.TESTER_IMAGE, 8080, binary=b, timeout=1
        ),
    ],
    ids=["container_lab", "app_lab"],
)
def test_lab_target_start_timeout_still_removes_target(
    tmp_path: Path, lab: Callable[[str], Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """対象の起動（run -d）が時間切れでも、名前付きの対象を消す（以前は消さなかった）。

    AL-117（AL-066 の G3-F6）: 以前は ``rm -f`` だけ（結果も見ない）だった。今は他のコンテナと
    同じく kill → rm -f → 残っていないことの確認（``assert_cleaned``）まで行う。
    """

    # AL-068 の起動前のローカル確認（image inspect）は代役の docker では答えられないため、この試験
    # に限り通す（確認そのものは test_app_lab.py と実 Docker の試験で確かめている）。
    monkeypatch.setattr(boundary_check, "_require_local_image", lambda *_a, **_k: None)
    fake = FakeDocker(tmp_path)
    entered = False
    with pytest.raises(subprocess.TimeoutExpired), lab(fake.binary):
        entered = True
    assert not entered
    calls = fake.calls()
    start = calls[0]
    assert start[:2] == ["run", "-d"]
    name = start[start.index("--name") + 1]
    fake.assert_cleaned(name)


# --- スキャナー・地図・DB 取得のコンテナ ---------------------------------------------------


def _scanner_cases(src: Path) -> list[tuple[str, Callable[[str], object], list[str]]]:
    """(用途, 実行, 従来の argv（docker の後ろ・--name なし）)。"""

    m = [(src, "/input")]
    args = ["--version"]
    return [
        (
            "semgrep",
            lambda b: semgrep.DockerRunner(binary=b, timeout=1).run("img", args, mounts=m),
            ["run", "--rm", *semgrep._HARDENING, "-v", f"{src}:/input:ro", "img", *args],
        ),
        (
            "bandit",
            lambda b: bandit.BanditDockerRunner(binary=b, timeout=1).run("img", args, mounts=m),
            ["run", "--rm", *bandit._HARDENING, "-v", f"{src}:/input:ro", "img", *args],
        ),
        (
            "opengrep",
            lambda b: opengrep.OpengrepDockerRunner(binary=b, timeout=1).run("img", args, mounts=m),
            ["run", "--rm", *opengrep._HARDENING, "-v", f"{src}:/input:ro", "img", *args],
        ),
        (
            "gitleaks",
            lambda b: gitleaks.GitleaksDockerRunner(binary=b, timeout=1).run(
                args, input_mount=str(src)
            ),
            [
                "run",
                "--rm",
                *gitleaks._HARDENING,
                "-e",
                f"GITLEAKS_CONFIG_TOML={gitleaks.GITLEAKS_FIXED_CONFIG}",
                "-v",
                f"{src}:/input:ro",
                gitleaks.GITLEAKS_IMAGE,
                *args,
            ],
        ),
        (
            "trivy",
            lambda b: trivy.DockerTrivyRunner(binary=b, timeout=1).run(src, src / "cache"),
            [
                "run",
                "--rm",
                *trivy._HARDENING,
                "-v",
                f"{src}:{trivy._SNAPSHOT_MOUNT}:ro",
                "-v",
                f"{src / 'cache'}:{trivy._CACHE_MOUNT}:ro",
                trivy.TRIVY_IMAGE,
                *trivy._TRIVY_ARGS,
            ],
        ),
        (
            "probe",
            lambda b: boundary_check.DockerRunner(binary=b, timeout=1).run(
                ["img", *args], input_mount=str(src)
            ),
            ["run", "--rm", *boundary_check._HARDENING, "-v", f"{src}:/input:ro", "img", *args],
        ),
    ]


_KINDS = ["semgrep", "bandit", "opengrep", "gitleaks", "trivy", "probe"]


def _case(src: Path, kind: str) -> tuple[Callable[[str], object], list[str]]:
    [(call, before)] = [(c, b) for k, c, b in _scanner_cases(src) if k == kind]
    return call, before


@pytest.mark.parametrize("kind", _KINDS)
def test_scanner_runner_timeout_kills_named_container(tmp_path: Path, kind: str) -> None:
    fake = FakeDocker(tmp_path)
    call, _ = _case(tmp_path, kind)
    with pytest.raises(subprocess.TimeoutExpired):  # 呼び出し側は従来どおり失敗に倒す
        call(fake.binary)
    name = fake.started_name()
    assert name.startswith(f"aegis-{kind}-")
    fake.assert_cleaned(name)


@pytest.mark.parametrize("kind", _KINDS)
def test_scanner_runner_normal_argv_only_gains_name(tmp_path: Path, kind: str) -> None:
    fake = FakeDocker(tmp_path, run_mode="ok")
    call, before = _case(tmp_path, kind)
    proc = call(fake.binary)
    assert isinstance(proc, subprocess.CompletedProcess) and proc.returncode == 0
    [argv] = fake.calls()  # 正常終了では停止処理を呼ばない
    assert argv == [*before[:2], "--name", fake.started_name(), *before[2:]]


def test_trivy_fetch_db_timeout_kills_named_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeDocker(tmp_path)
    real_run = containers.run_container

    def short(*a: Any, **kw: Any) -> Any:
        kw["timeout"] = 1  # 管理工程の 600 秒を試験用に短くする
        return real_run(*a, **kw)

    monkeypatch.setattr(trivy, "run_container", short)
    with pytest.raises(subprocess.TimeoutExpired):
        trivy.fetch_db(tmp_path / "cache", binary=fake.binary)
    name = fake.started_name()
    assert name.startswith("aegis-trivy-db-")
    fake.assert_cleaned(name)


def test_test_runner_module_uses_shared_helper() -> None:
    # 製品の経路が共通の停止処理を通ること（直接 subprocess.run で docker run しない）。
    assert test_runner.run_container is containers.run_container
    # AL-069 以降、検査器は送信ごとの許可のため Popen で動かし、
    # 時間切れ・例外では共通の停止処理を呼ぶ。
    assert active_netns.stop_container is containers.stop_container
    assert boundary_check.run_container is containers.run_container
