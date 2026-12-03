"""AL-117（T17・NFR03・NFR04、AL-066 の G3-F4・G3-F6）: コンテナの残り時間・停止・確認。

Docker は使わない（docker の代役）。

- run の範囲（containers.scope）の中では、各コンテナの時間切れを検査器の固定の上限と run の
  残り時間の短い方にする。残りが無ければ起動しない。
- 範囲の stop_all（取消・孤児化を見つけた監視から呼ぶ）は、動いているコンテナを止め、以後の
  起動を拒む。
- AI エージェント CLI（Codex のコンテナ）は、時間切れ以外の中断（KeyboardInterrupt）でも
  プロセスグループを止め、コンテナを kill → rm -f → 残っていないことの確認で消す。
- ラボの対象コンテナの後始末も kill → rm -f → 確認。確かめられなければ警告し、元の例外は隠さない。
"""

from __future__ import annotations

import logging
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from aegis_adapters import containers
from aegis_adapters.model import ModelInput
from aegis_adapters.model_agent_cli import CodexCliModel, run_cli
from aegis_api import boundary_check
from tests.agent_cli_support import codex_events, make_fake_cli
from tests.lifecycle_support import KillableDocker
from tests.unit.test_container_timeout_kill import FakeDocker
from tests.unit.test_model_agent_cli import _auth, _codex_cfg, _env, _input

pytestmark = pytest.mark.safety


def _cmd(fake: KillableDocker | FakeDocker, name: str) -> list[str]:
    return [fake.binary, "run", "--rm", "--name", name, "img"]


@pytest.fixture
def fast_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(containers, "CLEANUP_TIMEOUT", 0.5)


# --- 残り時間（T17・NFR04） --------------------------------------------------------------


def test_scope_caps_container_timeout_to_remaining_time(tmp_path: Path) -> None:
    """固定の上限（300 秒）より run の残り（1 秒）が短ければ、残りで時間切れにして止めて消す。"""

    fake = KillableDocker(tmp_path)
    name = containers.container_name("test")
    t0 = time.monotonic()
    with (
        containers.scope(deadline=time.monotonic() + 1.0),
        pytest.raises(subprocess.TimeoutExpired),
    ):
        containers.run_container(_cmd(fake, name), name, timeout=300)
    assert time.monotonic() - t0 < 10
    assert fake.stops() == [name]
    assert ["rm", "-f", name] in fake.calls()


def test_scope_never_extends_scanner_cap(tmp_path: Path) -> None:
    """残りが固定の上限より長くても、固定の上限（1 秒）を超えては待たない。"""

    fake = KillableDocker(tmp_path)
    name = containers.container_name("test")
    t0 = time.monotonic()
    with (
        containers.scope(deadline=time.monotonic() + 3600),
        pytest.raises(subprocess.TimeoutExpired),
    ):
        containers.run_container(_cmd(fake, name), name, timeout=1)
    assert time.monotonic() - t0 < 10


def test_scope_with_no_time_left_does_not_start(tmp_path: Path) -> None:
    fake = KillableDocker(tmp_path)
    name = containers.container_name("test")
    with (
        containers.scope(deadline=time.monotonic() - 1),
        pytest.raises(subprocess.TimeoutExpired),
    ):
        containers.run_container(_cmd(fake, name), name, timeout=300)
    assert fake.calls() == []  # 起動もしない


def test_stop_all_kills_running_container_and_refuses_new_ones(tmp_path: Path) -> None:
    """取消を見つけた監視（別スレッド）が stop_all を呼ぶと、動いているコンテナは止まり、
    同じ範囲では次のコンテナを起動しない。"""

    fake = KillableDocker(tmp_path)
    name = containers.container_name("test")
    with containers.scope() as sc:
        stopper = threading.Timer(0.5, sc.stop_all)
        t0 = time.monotonic()
        stopper.start()
        try:
            res = containers.run_container(_cmd(fake, name), name, timeout=300)
        finally:
            stopper.cancel()
        assert res.returncode != 0  # 止められた（成功扱いにしない）
        assert time.monotonic() - t0 < 10
        assert fake.stops() == [name]
        assert sc.stopped and sc.active() == []
        other = containers.container_name("test")
        with pytest.raises(containers.ScopeStopped):
            containers.run_container(_cmd(fake, other), other, timeout=1)
    assert not any(c[:1] == ["run"] and other in c for c in fake.calls())


def test_outside_scope_behaviour_is_unchanged(tmp_path: Path) -> None:
    assert containers.current_scope() is None
    fake = FakeDocker(tmp_path, run_mode="ok")
    name = containers.container_name("test")
    res = containers.run_container(_cmd(fake, name), name, timeout=5)
    assert res.returncode == 0
    assert fake.calls() == [["run", "--rm", "--name", name, "img"]]


# --- AI エージェント CLI の中断（AL-066 G3-F4） -------------------------------------------


def _interrupt_first_wait(monkeypatch: pytest.MonkeyPatch, pids: list[int]) -> None:
    """``run_cli`` が待つ最初の ``wait`` で KeyboardInterrupt（Ctrl-C）を起こす。"""

    real = subprocess.Popen.wait
    state = {"raised": False}

    def wait(self: subprocess.Popen[Any], timeout: float | None = None) -> int:
        args = self.args if isinstance(self.args, list) else []
        if not state["raised"] and len(args) > 1 and args[1] in ("run", "-c"):
            state["raised"] = True
            pids.append(self.pid)
            time.sleep(0.3)  # 子が起動して眠りに入るのを待つ
            raise KeyboardInterrupt
        return real(self, timeout=timeout)

    monkeypatch.setattr(subprocess.Popen, "wait", wait)


def _gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def test_run_cli_interrupt_kills_process_group_and_calls_abort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "sleeper.sh"
    script.write_text("#!/bin/sh\nexec sleep 30\n")
    script.chmod(0o755)
    pids: list[int] = []
    aborted: list[bool] = []
    _interrupt_first_wait(monkeypatch, pids)
    t0 = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        run_cli(
            ["/bin/sh", "-c", f"exec {script}"],
            stdin_data=b"",
            env={"PATH": "/usr/bin:/bin"},
            cwd=str(tmp_path),
            timeout=60,
            max_output_bytes=1024,
            on_abort=lambda: aborted.append(True),
        )
    assert time.monotonic() - t0 < 15
    assert aborted == [True]
    assert pids and _gone(pids[0])  # 子プロセスは止められ、回収された


def test_codex_interrupt_stops_and_confirms_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ctrl-C で抜けても Codex のコンテナを kill → rm -f → 残っていないことの確認で消す。"""

    fake = make_fake_cli(tmp_path / "bin", "docker", codex_events(), sleep=30)
    pids: list[int] = []
    _interrupt_first_wait(monkeypatch, pids)
    model = CodexCliModel(_codex_cfg(fake, _auth(tmp_path), timeout_seconds=60), environ=_env())
    inp: ModelInput = _input()
    t0 = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        model.propose(inp)
    assert time.monotonic() - t0 < 20
    argv = fake.calls()[0]["argv"]
    assert isinstance(argv, list)
    name = argv[argv.index("--name") + 1]
    assert fake.kills() == [["kill", name]]
    assert fake.cleanups() == [
        ["rm", "-f", name],
        ["container", "inspect", "--format", "{{.State.Status}}", name],
    ]
    assert pids and _gone(pids[0])


def test_codex_timeout_also_confirms_removal(tmp_path: Path) -> None:
    fake = make_fake_cli(tmp_path / "bin", "docker", codex_events(), sleep=30)
    model = CodexCliModel(_codex_cfg(fake, _auth(tmp_path), timeout_seconds=0.5), environ=_env())
    with pytest.raises(Exception, match="timeout"):
        model.propose(_input())
    argv = fake.calls()[0]["argv"]
    assert isinstance(argv, list)
    name = argv[argv.index("--name") + 1]
    assert fake.cleanups()[-1] == ["container", "inspect", "--format", "{{.State.Status}}", name]


# --- ラボの対象コンテナ（AL-066 G3-F6） ---------------------------------------------------


@pytest.mark.parametrize(
    "lab",
    [
        lambda b: boundary_check.docker_container_lab(binary=b, timeout=1),
        lambda b: boundary_check.docker_app_lab(
            boundary_check.PROBE_IMAGE, 8080, binary=b, timeout=1
        ),
    ],
    ids=["container_lab", "app_lab"],
)
def test_lab_target_cleanup_failure_is_logged_and_original_error_kept(
    tmp_path: Path,
    lab: Any,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    fast_cleanup: None,
) -> None:
    """消せたことを確かめられなければ警告を残す。元の例外（起動の時間切れ）はそのまま送出する。"""

    monkeypatch.setattr(boundary_check, "_require_local_image", lambda *_a, **_k: None)
    fake = FakeDocker(tmp_path, inspect_mode="present")
    with (
        caplog.at_level(logging.WARNING, logger="aegis.boundary_check"),
        pytest.raises(subprocess.TimeoutExpired),
        lab(fake.binary),
    ):
        pass
    start = fake.calls()[0]
    name = start[start.index("--name") + 1]
    assert ["kill", name] in fake.calls() and ["rm", "-f", name] in fake.calls()
    assert any("not confirmed removed" in r.getMessage() for r in caplog.records)
