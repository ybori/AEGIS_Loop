"""AL-066 / 脅威モデル §8 G13: 時間切れのあとにコンテナが残らないことを実 Docker で確かめる。

`subprocess.run(timeout=...)` は docker クライアントを止めるだけで、デーモン側のコンテナは
動き続ける。各試験は時間切れより長く眠るコンテナを製品の経路で起動し、呼び出しが戻った直後に
そのコンテナ（試験ごとの一意なマウント元・参加先の netns で見分ける）が残っていないことを確かめる。

Docker と固定イメージが無ければ skip。safety 付き（AL-115、SKIP 不可）。（既存の実コンテナ
試験と同じ扱い。argv と停止の呼び出しは tests/unit/test_container_timeout_kill.py が
Docker 非依存・safety で確かめる）。
"""

from __future__ import annotations

import json
import secrets
import shutil
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from aegis_adapters import bandit, gitleaks, opengrep, semgrep
from aegis_adapters.active_tester import ProbeSpec
from aegis_api import boundary_check
from aegis_api.active_netns import TESTER_IMAGE, NetnsTesterError, run_active_probes_in_netns
from aegis_api.test_runner import TEST_IMAGE, ContainerUnittestRunner
from aegis_core.verification import TestOutcome as Outcome

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety

DOCKER = shutil.which("docker")
PROBE_IMAGE = boundary_check.PROBE_IMAGE
TIMEOUT = 4  # 秒。各コンテナはこれより十分長く眠る
SLEEP = 120


def _image_ready(image: str) -> bool:
    if DOCKER is None:
        return False
    try:
        if subprocess.run(  # noqa: S603
            [DOCKER, "info"], capture_output=True, timeout=10, check=False
        ).returncode:
            return False
        return (
            subprocess.run(  # noqa: S603
                [DOCKER, "image", "inspect", image], capture_output=True, timeout=30, check=False
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


needs_images = pytest.mark.skipif(
    not (_image_ready(TEST_IMAGE) and _image_ready(PROBE_IMAGE)),
    reason="docker or pinned images unavailable",
)


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    assert DOCKER is not None
    return subprocess.run(  # noqa: S603 - 試験用の固定引数
        [DOCKER, *args], capture_output=True, text=True, timeout=60, check=False
    )


def _inspect_all() -> list[dict[str, object]]:
    """停止中を含むすべてのコンテナの inspect 結果（列挙と inspect の間に消えたものは除く）。"""

    ids = _docker("ps", "-aq", "--no-trunc").stdout.split()
    out: list[dict[str, object]] = []
    for cid in ids:
        r = _docker("container", "inspect", cid)
        if r.returncode == 0:
            out.extend(json.loads(r.stdout))
    return out


def _mounting(source_prefix: Path) -> Callable[[], list[str]]:
    """マウント元が source_prefix の下にあるコンテナの名前を返す関数。"""

    prefix = str(source_prefix.resolve())

    def find() -> list[str]:
        names: list[str] = []
        for c in _inspect_all():
            mounts = c.get("Mounts")
            if not isinstance(mounts, list):
                continue
            if any(str(m.get("Source", "")).startswith(prefix) for m in mounts):
                names.append(str(c.get("Name", "")).lstrip("/"))
        return names

    return find


def _joining(target: str) -> Callable[[], list[str]]:
    """target の netns に参加している（--network container:target）コンテナの名前を返す関数。"""

    def find() -> list[str]:
        tid = _docker("container", "inspect", "-f", "{{.Id}}", target).stdout.strip()
        modes = {f"container:{target}", f"container:{tid}"}
        names: list[str] = []
        for c in _inspect_all():
            host = c.get("HostConfig")
            if isinstance(host, dict) and host.get("NetworkMode") in modes:
                names.append(str(c.get("Name", "")).lstrip("/"))
        return names

    return find


def _remove(names: list[str]) -> None:
    for n in names:
        _docker("rm", "-f", n)


@pytest.fixture
def leftovers() -> Iterator[list[Callable[[], list[str]]]]:
    """試験が登録した検出関数で、終了時に残ったコンテナを片付ける（修正前の再現で漏らさない）。"""

    finders: list[Callable[[], list[str]]] = []
    yield finders
    for f in finders:
        _remove(f())


def _sleeping_snapshot(root: Path, suite: str = "tests") -> Path:
    body = (
        "import time, unittest\n\n\nclass T(unittest.TestCase):\n"
        f"    def test_slow(self):\n        time.sleep({SLEEP})\n"
    )
    (root / suite).mkdir(parents=True)
    (root / suite / "__init__.py").write_text("")
    (root / suite / "test_slow.py").write_text(body)
    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    return root


@pytest.fixture
def netns_target() -> Iterator[str]:
    """network none の対象。ループバックで接続を受け付けるが応答しない（検査器の送信が止まる）。"""

    name = f"aegis-al066-target-{secrets.token_hex(6)}"
    hang = (
        "import socket, time\n"
        "s = socket.socket()\n"
        "s.bind(('127.0.0.1', 18099))\n"
        "s.listen(64)\n"
        "held = []\n"
        "while True:\n"
        "    held.append(s.accept())\n"
    )
    started = _docker(
        "run",
        "-d",
        "--rm",
        "--name",
        name,
        "--network",
        "none",
        *boundary_check._LAB_HARDENING,
        TESTER_IMAGE,
        "python",
        "-c",
        hang,
    )
    assert started.returncode == 0, started.stderr
    try:
        yield name
    finally:
        _docker("rm", "-f", name)


@needs_images
@pytest.mark.parametrize("repro", [False, True])
def test_test_runner_timeout_leaves_no_container(
    tmp_path: Path, repro: bool, leftovers: list[Callable[[], list[str]]]
) -> None:
    snap = _sleeping_snapshot(tmp_path / "snap", "security_tests" if repro else "tests")
    find = _mounting(snap)
    leftovers.append(find)
    runner = ContainerUnittestRunner(timeout=TIMEOUT)
    outcome = runner.run_repro(snap) if repro else runner.run(snap)
    assert outcome is Outcome.UNKNOWN  # 時間切れは従来どおり検査不能（合格にしない）
    assert find() == []


@needs_images
def test_test_runner_interrupt_leaves_no_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leftovers: list[Callable[[], list[str]]]
) -> None:
    """時間切れ以外の例外（ここでは実行中の中断）でも、起動済みのコンテナを止めて消す。

    実際の `docker run` を起動し、数秒後に docker クライアントを止めて KeyboardInterrupt を送出する
    （`subprocess.run` が中断されたときと同じく、クライアントだけが止まり、コンテナは
    動いている状態）。
    """

    snap = _sleeping_snapshot(tmp_path / "snap")
    find = _mounting(snap)
    leftovers.append(find)
    real_run = subprocess.run

    def interrupted(cmd: list[str], *args: object, **kwargs: object) -> object:
        if len(cmd) > 1 and cmd[1] == "run":
            try:
                real_run(cmd, *args, **{**kwargs, "timeout": TIMEOUT})  # type: ignore[call-overload]
            except subprocess.TimeoutExpired:
                raise KeyboardInterrupt from None
        return real_run(cmd, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(subprocess, "run", interrupted)
    with pytest.raises(KeyboardInterrupt):
        ContainerUnittestRunner(timeout=600).run(snap)
    monkeypatch.undo()
    assert find() == []


@needs_images
def test_netns_tester_timeout_leaves_no_container(
    netns_target: str, leftovers: list[Callable[[], list[str]]]
) -> None:
    find = _joining(netns_target)
    leftovers.append(find)
    specs = [ProbeSpec(path=f"/p{i}", param="q", cls="reflected-xss") for i in range(8)]
    with pytest.raises(NetnsTesterError, match="timed out"):
        run_active_probes_in_netns(netns_target, 18099, specs, timeout=TIMEOUT)
    assert find() == []


@needs_images
def test_lab_probe_timeout_leaves_no_container(
    netns_target: str, leftovers: list[Callable[[], list[str]]]
) -> None:
    find = _joining(netns_target)
    leftovers.append(find)
    runner = boundary_check.DockerLabRunner(target_name=netns_target, timeout=TIMEOUT)
    res = runner.probe(f"sleep {SLEEP}", want="reachable")
    assert res is not None and not res.passed  # 時間切れは不合格のまま
    assert find() == []


def _scanner_runners() -> list[tuple[str, Callable[[Path], object]]]:
    sleep = ["sleep", str(SLEEP)]

    def mounts(p: Path) -> list[tuple[Path, str]]:
        return [(p, "/input")]

    return [
        (
            "semgrep",
            lambda p: semgrep.DockerRunner(timeout=TIMEOUT).run(
                PROBE_IMAGE, sleep, mounts=mounts(p)
            ),
        ),
        (
            "bandit",
            lambda p: bandit.BanditDockerRunner(timeout=TIMEOUT).run(
                PROBE_IMAGE, sleep, mounts=mounts(p)
            ),
        ),
        (
            "opengrep",
            lambda p: opengrep.OpengrepDockerRunner(timeout=TIMEOUT).run(
                PROBE_IMAGE, sleep, mounts=mounts(p)
            ),
        ),
        (
            "gitleaks",
            lambda p: gitleaks.GitleaksDockerRunner(timeout=TIMEOUT, image=PROBE_IMAGE).run(
                sleep, input_mount=str(p)
            ),
        ),
        (
            "static-boundary",
            lambda p: boundary_check.DockerRunner(timeout=TIMEOUT).run(
                [PROBE_IMAGE, *sleep], input_mount=str(p)
            ),
        ),
    ]


_SCANNERS = _scanner_runners()


@needs_images
@pytest.mark.parametrize(("kind", "call"), _SCANNERS, ids=[k for k, _ in _SCANNERS])
def test_scanner_runner_timeout_leaves_no_container(
    tmp_path: Path,
    kind: str,
    call: Callable[[Path], object],
    leftovers: list[Callable[[], list[str]]],
) -> None:
    src = tmp_path / "input"
    src.mkdir()
    src.chmod(0o755)
    find = _mounting(src)
    leftovers.append(find)
    with pytest.raises(subprocess.TimeoutExpired):  # 呼び出し側は従来どおり失敗・検査不能に倒す
        call(src)
    assert find() == [], kind
