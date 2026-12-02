"""対象イメージ起動設定の検証と、netns 内検査器スクリプトの組み立て（Docker 非依存）。

AL-068（脅威モデル §8 G3・AL-054 L-2）: 対象イメージはダイジェスト参照だけを受け付け、
`--pull never` で起動し、ローカルに無ければ起動前に失敗する。マウント元は、呼び出し側が渡す
この実行のスナップショット（作業領域）の配下に限る（シンボリックリンクを解決して判定）。
"""

from __future__ import annotations

import os
import socket
from pathlib import Path

import pytest

from aegis_adapters.active_tester import ProbeSpec
from aegis_api.active_netns import NetnsTesterError, _script
from aegis_api.boundary_check import (
    AppLabError,
    AppLabImageUnavailableError,
    _validate_app_launch,
)

pytestmark = pytest.mark.safety

# 固定の合成値（実在するかは問わない。検証はローカルで完結し、取得しない）。
_HEX = "168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
IMG = f"python@sha256:{_HEX}"


def _snap(tmp_path: Path) -> Path:
    """製品が実行ごとに作る作業領域の代役（<work>/lab-<id>/snapshot）。"""

    root = tmp_path / "work" / "lab-1" / "snapshot"
    (root / "app").mkdir(parents=True)
    (root / "app" / "serve.py").write_text("print('x')\n", encoding="utf-8")
    return root


# --- イメージ参照（ダイジェストのみ） -----------------------------------------------------------


def test_rejects_bad_image_refs() -> None:
    for bad in ("", "Ubuntu", "img; rm -rf /", "img name", "-v=/:/x", "img\nx"):
        with pytest.raises(AppLabError):
            _validate_app_launch(bad, 8080, (), ())


@pytest.mark.parametrize(
    "ok",
    [
        IMG,
        f"library/python@sha256:{_HEX}",
        f"registry.example.test/team/app@sha256:{_HEX}",
        f"registry.example.test:5000/team/my_app-x@sha256:{_HEX}",
        f"localhost:5000/app@sha256:{_HEX}",
    ],
)
def test_accepts_digest_refs(ok: str) -> None:
    assert _validate_app_launch(ok, 8080, (), ()) == []


@pytest.mark.parametrize(
    "bad",
    [
        "python:3.13-slim",  # タグだけ
        "python",  # タグも digest も無い（暗黙の latest）
        "registry.example.test:5000/app:1.0",  # レジストリ付きのタグ
        f"python:3.13-slim@sha256:{_HEX}",  # タグ＋ダイジェスト
        f"python@sha256:{_HEX.upper()}",  # 大文字の hex
        f"python@sha256:{_HEX[:63]}",  # 短い
        f"python@sha256:{_HEX}0",  # 長い
        f"python@sha512:{_HEX}{_HEX}",  # sha256 以外
        f"python@{_HEX}",  # アルゴリズム無し
        f"sha256:{_HEX}",  # イメージ ID（リポジトリ無し）
        f"Python@sha256:{_HEX}",  # 大文字のリポジトリ
        f"python@sha256:{_HEX}\n",  # 末尾の改行（`$` の素通りを防ぐ）
        f"-python@sha256:{_HEX}",  # 引数注入
        f"python/@sha256:{_HEX}",  # 空の要素
        f"py..thon@sha256:{_HEX}",  # 区切りの連続
        f"{'a/' * 130}b@sha256:{_HEX}",  # 長すぎる
    ],
)
def test_rejects_tag_and_malformed_digest_refs(bad: str) -> None:
    with pytest.raises(AppLabError):
        _validate_app_launch(bad, 8080, (), ())


def test_rejects_bad_port() -> None:
    for bad in (0, 65536, -1):
        with pytest.raises(AppLabError):
            _validate_app_launch(IMG, bad, (), ())


def test_rejects_nul_in_command() -> None:
    with pytest.raises(AppLabError):
        _validate_app_launch(IMG, 8080, ("python", "a\x00b"), ())


# --- マウント元（スナップショット配下のみ・読み取り専用） ------------------------------------


def test_mounts_are_read_only_and_validated(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    app = root / "app"
    args = _validate_app_launch(IMG, 8080, (), [(str(app), "/app")], snapshot_root=root)
    assert args == ["-v", f"{app}:/app:ro"]
    # スナップショットそのもの・その配下のファイルも可（読み取り専用）
    args = _validate_app_launch(
        IMG,
        8080,
        (),
        [(str(root), "/src"), (str(app / "serve.py"), "/serve.py")],
        snapshot_root=root,
    )
    assert args == ["-v", f"{root}:/src:ro", "-v", f"{app / 'serve.py'}:/serve.py:ro"]
    with pytest.raises(AppLabError):  # 相対パス
        _validate_app_launch(IMG, 8080, (), [("rel/path", "/app")], snapshot_root=root)
    with pytest.raises(AppLabError):  # 存在しない
        _validate_app_launch(IMG, 8080, (), [(str(root / "nope"), "/app")], snapshot_root=root)
    with pytest.raises(AppLabError):  # コンテナ側の不正パス
        _validate_app_launch(IMG, 8080, (), [(str(app), "app")], snapshot_root=root)
    with pytest.raises(AppLabError):
        _validate_app_launch(IMG, 8080, (), [(str(app), "/a:/b")], snapshot_root=root)


def test_mounts_require_explicit_snapshot_root(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    with pytest.raises(AppLabError):  # マウントがあるのに許可する根が無い
        _validate_app_launch(IMG, 8080, (), [(str(root / "app"), "/app")])
    with pytest.raises(AppLabError):  # 根が相対
        _validate_app_launch(IMG, 8080, (), [(str(root / "app"), "/app")], snapshot_root="rel")
    with pytest.raises(AppLabError):  # 根が存在しない
        _validate_app_launch(
            IMG, 8080, (), [(str(root / "app"), "/app")], snapshot_root=tmp_path / "missing"
        )
    with pytest.raises(AppLabError):  # 根がファイル
        f = root / "app" / "serve.py"
        _validate_app_launch(IMG, 8080, (), [(str(f), "/s.py")], snapshot_root=f)
    with pytest.raises(AppLabError):  # 根がファイルシステムの根
        _validate_app_launch(IMG, 8080, (), [(str(root / "app"), "/app")], snapshot_root="/")
    home = Path.home()
    for wide in (home, *home.parents):  # 根がホーム（またはその祖先）
        with pytest.raises(AppLabError):
            _validate_app_launch(IMG, 8080, (), [(str(home), "/h")], snapshot_root=wide)
    # マウントが無ければ根は不要
    assert _validate_app_launch(IMG, 8080, (), ()) == []


def test_rejects_root_given_as_symlink(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    link = tmp_path / "root-link"
    link.symlink_to(root, target_is_directory=True)
    with pytest.raises(AppLabError):
        _validate_app_launch(IMG, 8080, (), [(str(link / "app"), "/app")], snapshot_root=link)


@pytest.mark.parametrize(
    "outside",
    [
        "/",
        "/etc",
        "/var/run/docker.sock",
        "/run/docker.sock",
    ],
)
def test_rejects_mount_sources_outside_snapshot(tmp_path: Path, outside: str) -> None:
    root = _snap(tmp_path)
    with pytest.raises(AppLabError):
        _validate_app_launch(IMG, 8080, (), [(outside, "/x")], snapshot_root=root)


def test_rejects_home_data_dir_and_siblings(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    data_dir = tmp_path / "data"  # データディレクトリの代役（aegis.sqlite 等）
    data_dir.mkdir()
    (data_dir / "aegis.sqlite").write_bytes(b"x")
    sibling = tmp_path / "work" / "lab-2" / "snapshot"  # 別の実行の作業領域
    sibling.mkdir(parents=True)
    prefix_twin = tmp_path / "work" / "lab-1" / "snapshot-evil"  # 文字列の前方一致だけ同じ
    prefix_twin.mkdir()
    for src in (
        str(Path.home()),
        str(data_dir),
        str(data_dir / "aegis.sqlite"),
        str(sibling),
        str(prefix_twin),
        str(root.parent),  # 作業領域の親（スナップショットの外）
        str(tmp_path),
    ):
        with pytest.raises(AppLabError):
            _validate_app_launch(IMG, 8080, (), [(src, "/x")], snapshot_root=root)


def test_rejects_dotdot_even_if_it_lands_inside(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    with pytest.raises(AppLabError):  # 外へ出る
        _validate_app_launch(
            IMG, 8080, (), [(f"{root}/app/../../../data", "/x")], snapshot_root=root
        )
    with pytest.raises(AppLabError):  # 解決すると内側でも `..` は拒否
        _validate_app_launch(IMG, 8080, (), [(f"{root}/app/../app", "/x")], snapshot_root=root)


def test_rejects_symlink_escape(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    secret = tmp_path / "home" / ".ssh"
    secret.mkdir(parents=True)
    (secret / "id_ed25519").write_text("SYNTHETIC-NOT-A-KEY\n", encoding="utf-8")
    (root / "app" / "keys").symlink_to(secret, target_is_directory=True)  # ディレクトリへ
    (root / "app" / "key").symlink_to(secret / "id_ed25519")  # ファイルへ
    (root / "app" / "up").symlink_to("../..", target_is_directory=True)  # 相対で外へ
    for src in (root / "app" / "keys", root / "app" / "key", root / "app" / "up"):
        with pytest.raises(AppLabError):
            _validate_app_launch(IMG, 8080, (), [(str(src), "/x")], snapshot_root=root)
    # 中間の要素がリンクでも解決して判定する
    with pytest.raises(AppLabError):
        _validate_app_launch(
            IMG, 8080, (), [(str(root / "app" / "keys" / "id_ed25519"), "/x")], snapshot_root=root
        )


def test_symlink_inside_snapshot_is_mounted_by_resolved_path(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    (root / "alias").symlink_to(root / "app", target_is_directory=True)
    args = _validate_app_launch(IMG, 8080, (), [(str(root / "alias"), "/app")], snapshot_root=root)
    # 判定した実体（解決後のパス）を渡す。リンクのまま渡さない。
    assert args == ["-v", f"{root / 'app'}:/app:ro"]


def test_rejects_non_regular_mount_sources(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    fifo = root / "app" / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(AppLabError):
        _validate_app_launch(IMG, 8080, (), [(str(fifo), "/x")], snapshot_root=root)
    sock_path = root / "s.sock"  # docker.sock のようなソケットは配下でも拒否
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.bind(str(sock_path))
        with pytest.raises(AppLabError):
            _validate_app_launch(IMG, 8080, (), [(str(sock_path), "/x")], snapshot_root=root)
    finally:
        s.close()


def test_rejects_separator_characters_in_mount_source(tmp_path: Path) -> None:
    root = _snap(tmp_path)
    odd = root / "a:b"
    odd.mkdir()
    with pytest.raises(AppLabError):  # -v の区切りに使われる
        _validate_app_launch(IMG, 8080, (), [(str(odd), "/x")], snapshot_root=root)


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


# --- docker の代役で起動手順を確かめる（AL-056・AL-068） ---------------------------------------


def _fake_docker(tmp_path: Path, *, ready: bool, image_present: bool = True) -> tuple[Path, Path]:
    """docker の代役。`image inspect` は image_present のときだけ成功、run -d は成功、
    プローブは ready のときだけ合格の目印を出す。呼び出しは記録する。
    """

    log = tmp_path / "calls.log"
    ok = "echo AEGIS_OK_BOUNDARY_HELD" if ready else "true"
    inspect_rc = 0 if image_present else 1
    fake = tmp_path / "fake-docker"
    fake.write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> "{log}"\n'
        'if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then\n'
        f"  exit {inspect_rc}\n"
        "fi\n"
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
        docker_app_lab(IMG, 8080, binary=str(fake), ready_timeout=0.2),
    ):
        entered = True
    assert not entered  # 応答しない対象は検査器に渡らない
    calls = log.read_text(encoding="utf-8").splitlines()
    assert any(c.startswith("rm -f aegis-app-target-") for c in calls)  # 破棄はされる


def test_app_lab_yields_when_target_ready(tmp_path: Path) -> None:
    from aegis_api.boundary_check import docker_app_lab

    fake, log = _fake_docker(tmp_path, ready=True)
    with docker_app_lab(IMG, 8080, binary=str(fake), ready_timeout=5) as lab:
        assert lab.port == 8080
    assert any(c.startswith("rm -f ") for c in log.read_text(encoding="utf-8").splitlines())


def test_app_lab_runs_with_pull_never_after_local_image_check(tmp_path: Path) -> None:
    from aegis_api.boundary_check import docker_app_lab

    root = _snap(tmp_path)
    fake, log = _fake_docker(tmp_path, ready=True)
    with docker_app_lab(
        IMG,
        8080,
        command=["python", "/app/serve.py"],
        mounts=[(str(root / "app"), "/app")],
        snapshot_root=root,
        binary=str(fake),
        ready_timeout=5,
    ):
        pass
    calls = log.read_text(encoding="utf-8").splitlines()
    inspect_idx = calls.index(f"image inspect --format {{{{.Id}}}} {IMG}")
    starts = [i for i, c in enumerate(calls) if c.startswith("run -d ")]
    assert len(starts) == 1 and inspect_idx < starts[0]  # 起動前にローカルの有無を確かめる
    start = calls[starts[0]].split(" ")
    # `--pull never` はイメージ参照より前（docker run のオプションとして効く位置）にある。
    assert "--pull" in start and start[start.index("--pull") + 1] == "never"
    assert start.index("--pull") < start.index(IMG)
    assert start[start.index("--network") + 1] == "none"
    assert f"{root / 'app'}:/app:ro" in start


def test_app_lab_refuses_missing_image_before_start(tmp_path: Path) -> None:
    from aegis_api.boundary_check import docker_app_lab

    fake, log = _fake_docker(tmp_path, ready=True, image_present=False)
    entered = False
    with (
        pytest.raises(AppLabImageUnavailableError, match="not present locally"),
        docker_app_lab(IMG, 8080, binary=str(fake), ready_timeout=5),
    ):
        entered = True
    assert not entered
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls == [f"image inspect --format {{{{.Id}}}} {IMG}"]  # run も pull もしない
    assert issubclass(AppLabImageUnavailableError, AppLabError)  # 起動しない側の失敗


def test_app_lab_refuses_missing_image_when_docker_unavailable(tmp_path: Path) -> None:
    from aegis_api.boundary_check import docker_app_lab

    with (
        pytest.raises(AppLabImageUnavailableError),
        docker_app_lab(IMG, 8080, binary=str(tmp_path / "no-such-docker"), ready_timeout=1),
    ):
        pass


def test_app_lab_validates_before_calling_docker(tmp_path: Path) -> None:
    from aegis_api.boundary_check import docker_app_lab

    root = _snap(tmp_path)
    fake, log = _fake_docker(tmp_path, ready=True)
    with pytest.raises(AppLabError), docker_app_lab("python:3.13-slim", 8080, binary=str(fake)):
        pass
    with (
        pytest.raises(AppLabError),
        docker_app_lab(
            IMG, 8080, mounts=[(str(tmp_path), "/x")], snapshot_root=root, binary=str(fake)
        ),
    ):
        pass
    assert not log.exists()  # docker を一度も呼ばない
