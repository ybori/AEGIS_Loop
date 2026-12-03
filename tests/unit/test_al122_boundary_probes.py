"""AL-122（AL-101 G3-F3・G7-F6）: 境界プローブは測れたときだけ合格にする（Docker 非依存）。

- ephemeral_cleanup: 以前は測らずに常に合格（"--rm enforced by runner"）だった。いまは使い捨ての
  コンテナを名前付きで起動し、印を書いて読み、終了後に残っていないことを `container inspect` で
  確かめる。測れないランナー・残った・印が無い・確かめられない場合は VERIFIED にならない。
- readonly_input・dropped_privileges: 以前は touch・id が無いと「守られている」になった。いまは
  「Read-only file system」・0 以外の uid という積極的な証拠が無ければ違反。

コマンドの判定は、ホストの sh で代役のコマンド（PATH に置いたシェルスクリプト）を使って確かめる
（ネットワーク・コンテナは使わない）。実コンテナでの確認は
tests/integration/test_boundary_docker.py。
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from aegis_adapters import containers
from aegis_api import boundary_check
from aegis_api.boundary_check import (
    _BAD,
    _OK,
    NON_ROOT_CMD,
    READONLY_ROOT_CMD,
    DockerLabRunner,
    DockerRunner,
    LabRunner,
    check_dynamic_container_boundary,
    check_static_container_boundary,
)
from aegis_core.isolation import ProbeName, ProbeResult
from aegis_core.safety import BoundaryStatus

pytestmark = pytest.mark.safety


# --- ephemeral_cleanup: 測らないランナーでは VERIFIED にならない ----------------------------------


@dataclass
class _NoCleanupRunner:
    """他のプローブは全て合格するが、使い捨ての確認を測れない（cleanup_probe が無い）ランナー。"""

    binary: str = "docker"
    timeout: int = 60

    def run(
        self, args: list[str], input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 0, f"{_OK}\n", "")


def test_static_boundary_without_cleanup_measurement_is_not_verified() -> None:
    rep = check_static_container_boundary(_NoCleanupRunner())  # type: ignore[arg-type]
    assert rep.status() is BoundaryStatus.UNVERIFIED
    assert ProbeName.EPHEMERAL_CLEANUP in rep.missing()
    assert ProbeName.EPHEMERAL_CLEANUP not in rep.passed_names


class _AllPassLab(LabRunner):
    """封じ込め・宛先固定は合格するが、使い捨ての確認は既定（測らない）のままのラボ。"""

    def probe(self, test_cmd: str, *, want: str) -> ProbeResult | None:
        return ProbeResult(ProbeName.EGRESS_PINNED_TO_TARGET, passed=True, detail="fake")


def test_lab_boundary_without_cleanup_measurement_is_not_verified() -> None:
    rep = check_dynamic_container_boundary(_AllPassLab())
    assert rep.status() is BoundaryStatus.UNVERIFIED
    assert ProbeName.EPHEMERAL_CLEANUP in rep.missing()


@pytest.mark.parametrize("kind", ["static", "lab"])
def test_failed_cleanup_measurement_fails_the_boundary(kind: str) -> None:
    failed = ProbeResult(ProbeName.EPHEMERAL_CLEANUP, passed=False, detail="remained")
    if kind == "static":

        @dataclass
        class R(_NoCleanupRunner):
            def cleanup_probe(self) -> ProbeResult:
                return failed

        rep = check_static_container_boundary(R())  # type: ignore[arg-type]
    else:

        class L(_AllPassLab):
            def cleanup_probe(self) -> ProbeResult | None:
                return failed

        rep = check_dynamic_container_boundary(L())
    assert rep.status() is BoundaryStatus.FAILED


def test_cleanup_result_is_recorded_under_its_own_name() -> None:
    # ランナーが別の名前の結果を返しても、ephemeral_cleanup として扱う
    # （他の必須プローブを埋めない）。
    @dataclass
    class R(_NoCleanupRunner):
        def cleanup_probe(self) -> ProbeResult:
            return ProbeResult(ProbeName.NO_EXTERNAL_NETWORK, passed=True, detail="x")

    rep = check_static_container_boundary(R())  # type: ignore[arg-type]
    names = [r.name for r in rep.results]
    assert names.count(ProbeName.NO_EXTERNAL_NETWORK) == 1
    assert ProbeName.EPHEMERAL_CLEANUP in rep.passed_names


# --- ephemeral_cleanup の実際の測り方（docker の代役） ------------------------------------------

_SEP = "\x1f"
_END = "\x1e"


class _Docker:
    """docker の代役。run は印（引数の AEGIS_CLEANUP_…）を出す・出さない・失敗する。

    inspect は gone（No such container）・present（残っている）・broken（別のエラー）。
    """

    def __init__(self, tmp_path: Path, *, run: str = "marker", inspect: str = "gone") -> None:
        self.log = tmp_path / "calls.log"
        self.path = tmp_path / "fake-docker"
        run_cmd = {
            "marker": (
                'for a in "$@"; do last="$a"; done\n'
                "  echo \"$last\" | grep -o 'AEGIS_CLEANUP_[0-9a-f]*' | head -n1; exit 0"
            ),
            "silent": "exit 0",
            "error": 'echo "docker: Error response from daemon" >&2; exit 125',
        }[run]
        inspect_cmd = {
            "gone": 'echo "Error: No such container: x" >&2; exit 1',
            "present": "echo exited; exit 0",
            "broken": 'echo "Cannot connect to the Docker daemon" >&2; exit 1',
        }[inspect]
        self.path.write_text(
            "#!/bin/sh\n"
            f'{{ for a in "$@"; do printf "%s{_SEP}" "$a"; done; printf "{_END}"; }}'
            f' >> "{self.log}"\n'
            'case "$1" in\n'
            f"  run)\n  {run_cmd}\n  ;;\n"
            "  kill) exit 0;;\n"
            "  rm) exit 0;;\n"
            f'  container) [ "$2" = inspect ] || exit 1\n  {inspect_cmd}\n  ;;\n'
            "esac\nexit 2\n",
            encoding="utf-8",
        )
        self.path.chmod(0o755)

    def calls(self) -> list[list[str]]:
        if not self.log.exists():
            return []
        return [
            r.rstrip(_SEP).split(_SEP)
            for r in self.log.read_text(encoding="utf-8").split(_END)
            if r
        ]


@pytest.fixture(autouse=True)
def _fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(containers, "CLEANUP_TIMEOUT", 0.3)


def _runner(kind: str, binary: str) -> DockerRunner | DockerLabRunner:
    if kind == "static":
        return DockerRunner(binary=binary, timeout=10)
    return DockerLabRunner(target_name="aegis-app-target-0", binary=binary, timeout=10)


@pytest.mark.parametrize("kind", ["static", "lab"])
def test_cleanup_measured_as_removed(tmp_path: Path, kind: str) -> None:
    d = _Docker(tmp_path)
    res = _runner(kind, str(d.path)).cleanup_probe()
    assert res is not None and res.passed and res.name is ProbeName.EPHEMERAL_CLEANUP
    run, *rest = d.calls()
    name = run[3]
    assert run[:4] == ["run", "--rm", "--name", name] and "--pull" in run
    assert boundary_check.PROBE_IMAGE in run
    if kind == "lab":
        assert "container:aegis-app-target-0" in run
    else:
        assert run[run.index("--network") + 1] == "none"
    # 確かめただけで、kill・rm はしていない（消したのはデーモンの --rm）
    assert rest == [["container", "inspect", "--format", "{{.State.Status}}", name]]


@pytest.mark.parametrize("kind", ["static", "lab"])
def test_container_left_after_exit_fails_and_is_cleaned(tmp_path: Path, kind: str) -> None:
    d = _Docker(tmp_path, inspect="present")
    res = _runner(kind, str(d.path)).cleanup_probe()
    assert res is not None and not res.passed and "not removed" in res.detail
    name = d.calls()[0][3]
    # 残っていたコンテナは不合格を返す前に片付ける
    assert ["kill", name] in d.calls() and ["rm", "-f", name] in d.calls()


@pytest.mark.parametrize(("run", "inspect"), [("silent", "gone"), ("error", "gone")])
def test_container_that_did_not_run_is_not_a_cleanup_measurement(
    tmp_path: Path, run: str, inspect: str
) -> None:
    # 印が読めない（動かなかった・起動に失敗した）コンテナは、消えていても測った根拠にならない。
    d = _Docker(tmp_path, run=run, inspect=inspect)
    res = DockerRunner(binary=str(d.path), timeout=10).cleanup_probe()
    assert not res.passed and "marker not written" in res.detail


def test_inspect_error_is_not_removed(tmp_path: Path) -> None:
    d = _Docker(tmp_path, inspect="broken")
    res = DockerRunner(binary=str(d.path), timeout=10).cleanup_probe()
    assert not res.passed


def test_confirm_removed_does_not_remove(tmp_path: Path) -> None:
    d = _Docker(tmp_path, inspect="present")
    assert containers.confirm_removed(str(d.path), "aegis-x-0", timeout=0.2) is not None
    assert {c[0] for c in d.calls()} == {"container"}  # kill・rm を呼ばない


# --- 権限・書き込みのプローブ: コマンドが無ければ違反（G7-F6） ---------------------------------


def _probe_shell(test_cmd: str, tmp_path: Path, tools: dict[str, str]) -> str:
    """境界チェッカと同じ if 文を、ホストの sh で、代役のコマンドだけの PATH で動かす。"""

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    grep = shutil.which("grep")
    assert grep is not None
    (bin_dir / "grep").symlink_to(grep)
    for name, body in tools.items():
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
        f.chmod(0o755)
    shell = f"if {test_cmd}; then echo {_BAD}; else echo {_OK}; fi"
    sh = shutil.which("sh")
    assert sh is not None
    proc = subprocess.run(  # noqa: S603 - 固定の sh と、テストが書いた代役のコマンドだけ
        [sh, "-c", shell],
        capture_output=True,
        text=True,
        timeout=10,
        env={"PATH": str(bin_dir), "HOME": str(tmp_path)},
        check=False,
        cwd=tmp_path,
    )
    return proc.stdout


_EROFS = 'echo "touch: /probe_write: Read-only file system" >&2; exit 1'


@pytest.mark.parametrize(
    ("tools", "held"),
    [
        ({"touch": _EROFS}, True),  # 読み取り専用で失敗した = 守られている
        ({"touch": "exit 0"}, False),  # 書けた
        ({"touch": 'echo "touch: Permission denied" >&2; exit 1'}, False),  # 別の理由
        ({}, False),  # touch が無い（以前は守られていると判定した）
    ],
)
def test_readonly_probe_needs_positive_evidence(
    tmp_path: Path, tools: dict[str, str], held: bool
) -> None:
    out = _probe_shell(READONLY_ROOT_CMD, tmp_path, tools)
    assert (_OK in out and _BAD not in out) is held, out


@pytest.mark.parametrize(
    ("tools", "held"),
    [
        ({"id": "echo 65534"}, True),
        ({"id": "echo 0"}, False),  # root
        ({"id": "exit 1"}, False),  # 失敗・出力なし
        ({"id": "echo nobody"}, False),  # 数字でない
        ({}, False),  # id が無い（以前は守られていると判定した）
    ],
)
def test_non_root_probe_needs_positive_evidence(
    tmp_path: Path, tools: dict[str, str], held: bool
) -> None:
    out = _probe_shell(NON_ROOT_CMD, tmp_path, tools)
    assert (_OK in out and _BAD not in out) is held, out


def test_probes_use_the_positive_evidence_commands() -> None:
    import inspect

    static_src = inspect.getsource(check_static_container_boundary)
    lab_src = inspect.getsource(check_dynamic_container_boundary)
    assert "READONLY_ROOT_CMD" in static_src and "NON_ROOT_CMD" in static_src
    assert "NON_ROOT_CMD" in lab_src
    src = Path(boundary_check.__file__).read_text("utf-8")
    assert 'detail="--rm enforced by runner"' not in src
