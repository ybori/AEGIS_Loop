"""対象イメージ起動設定の検証と、netns 内検査器スクリプトの組み立て（Docker 非依存）。"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_adapters.active_tester import ProbeSpec
from aegis_api.active_netns import NetnsTesterError, _script
from aegis_api.boundary_check import AppLabError, _validate_app_launch

pytestmark = pytest.mark.safety


def test_rejects_bad_image_refs() -> None:
    for bad in ("", "Ubuntu", "img; rm -rf /", "img name", "-v=/:/x", "img\nx"):
        with pytest.raises(AppLabError):
            _validate_app_launch(bad, 8080, (), ())


def test_rejects_bad_port() -> None:
    for bad in (0, 65536, -1):
        with pytest.raises(AppLabError):
            _validate_app_launch("python:3.13-slim", bad, (), ())


def test_mounts_are_read_only_and_validated(tmp_path: Path) -> None:
    args = _validate_app_launch("python:3.13-slim", 8080, (), [(str(tmp_path), "/app")])
    assert args == ["-v", f"{tmp_path}:/app:ro"]
    with pytest.raises(AppLabError):  # 相対パス
        _validate_app_launch("python:3.13-slim", 8080, (), [("rel/path", "/app")])
    with pytest.raises(AppLabError):  # 存在しない
        _validate_app_launch("python:3.13-slim", 8080, (), [(str(tmp_path / "nope"), "/app")])
    with pytest.raises(AppLabError):  # コンテナ側の不正パス
        _validate_app_launch("python:3.13-slim", 8080, (), [(str(tmp_path), "app")])
    with pytest.raises(AppLabError):
        _validate_app_launch("python:3.13-slim", 8080, (), [(str(tmp_path), "/a:/b")])


def test_rejects_nul_in_command() -> None:
    with pytest.raises(AppLabError):
        _validate_app_launch("python:3.13-slim", 8080, ("python", "a\x00b"), ())


def test_script_embeds_specs_as_literal_and_rejects_unknown_class() -> None:
    hostile = ProbeSpec("/x", "q", "reflected-xss")
    s = _script("http://127.0.0.1:1", [hostile], "MARK ", "GATE ")
    assert "run_active_tester(" in s and "'MARK '" in s
    # AL-069: 各送信の直前に問い合わせ行を出し、標準入力の許可を待つ。
    assert "'GATE '" in s and "may_send=_may_send" in s
    # 文字列は repr で埋め込まれ、コードとして解釈されない（引用符が閉じない）。
    tricky = ProbeSpec("/x'); import os; os.system('id'); ('", "q", "reflected-xss")
    s2 = _script("http://127.0.0.1:1", [tricky], "M ", "G ")
    compile(s2, "<tester>", "exec")  # 構文として壊れない（注入されない）
    with pytest.raises(NetnsTesterError):
        _script("http://127.0.0.1:1", [ProbeSpec("/x", "q", "rce-magic")], "M ", "G ")


# --- AL-056: 応答しない対象のラボを渡さない（Docker の代役で確かめる） ---------------------------


def _fake_docker(tmp_path: Path, *, ready: bool) -> tuple[Path, Path]:
    """docker の代役。run -d は成功、プローブは ready のときだけ合格の目印を出す。

    呼び出しは記録する。
    """

    log = tmp_path / "calls.log"
    ok = "echo AEGIS_OK_BOUNDARY_HELD" if ready else "true"
    fake = tmp_path / "fake-docker"
    fake.write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> "{log}"\n'
        'if [ "$1" = "run" ]; then\n'
        '  for a in "$@"; do [ "$a" = "-d" ] && exit 0; done\n'
        f"  {ok}\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    return fake, log


def test_app_lab_raises_when_target_never_ready(tmp_path: Path) -> None:
    from aegis_api.boundary_check import AppLabNotReadyError, docker_app_lab

    fake, log = _fake_docker(tmp_path, ready=False)
    entered = False
    with (
        pytest.raises(AppLabNotReadyError),
        docker_app_lab("python:3.13-slim", 8080, binary=str(fake), ready_timeout=0.2),
    ):
        entered = True
    assert not entered  # 応答しない対象は検査器に渡らない
    calls = log.read_text(encoding="utf-8").splitlines()
    assert any(c.startswith("rm -f aegis-app-target-") for c in calls)  # 破棄はされる


def test_app_lab_yields_when_target_ready(tmp_path: Path) -> None:
    from aegis_api.boundary_check import docker_app_lab

    fake, log = _fake_docker(tmp_path, ready=True)
    with docker_app_lab("python:3.13-slim", 8080, binary=str(fake), ready_timeout=5) as lab:
        assert lab.port == 8080
    assert any(c.startswith("rm -f ") for c in log.read_text(encoding="utf-8").splitlines())
