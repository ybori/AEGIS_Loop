"""AL-080 L5（AL-076 c3・c4）: ラボのマウント元の許可範囲（snapshot_root）とマウント先の制限。

- snapshot_root: システムのディレクトリ（`/etc`・`/usr` 等とその配下）・広すぎる共有の場所を
  拒否する。
  シンボリックリンクを解決した実体でも判定する。`work_dir`（`Settings.work_dir`）を渡したときは、
  解決後の snapshot_root がその配下でなければ拒否する。
- マウント先: fullmatch（`"/app\\n"` を通さない）。`/`・`/proc`・`/sys`・`/dev`・`/etc`・
  `/usr`・`/bin`・`/sbin`・`/lib*`・`/run`・`/var/run`・`/root`・`/boot`（配下・祖先も）と、
  空・`.`・`..` の要素を拒否。
Docker 非依存（起動前の検証だけ）。合成の作業領域のみ。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_api import boundary_check
from aegis_api.boundary_check import AppLabError, _validate_app_launch

pytestmark = pytest.mark.safety

_HEX = "168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
IMG = f"python@sha256:{_HEX}"


def _work(tmp_path: Path) -> tuple[Path, Path]:
    """製品の作業ディレクトリ（Settings.work_dir の代役）と、この実行の作業領域。"""

    work = tmp_path / "data" / "work"
    root = work / "lab-1" / "snapshot"
    (root / "app").mkdir(parents=True)
    (root / "app" / "serve.py").write_text("print('x')\n", encoding="utf-8")
    return work, root


# --- snapshot_root --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "wide",
    ["/etc", "/etc/ssl", "/usr", "/usr/bin", "/usr/share", "/proc", "/proc/self", "/sys", "/dev",
     "/bin", "/sbin", "/lib", "/boot", "/run", "/var/run", "/tmp", "/var", "/var/tmp", "/var/lib"],  # noqa: S108
)  # fmt: skip
def test_system_directories_are_not_accepted_as_snapshot_root(wide: str) -> None:
    """AL-076 c4: `/etc`・`/usr` を渡すとその配下をマウントできた。存在しない場合も拒否になる。"""
    with pytest.raises(AppLabError):
        _validate_app_launch(IMG, 8080, (), [(f"{wide}", "/x")], snapshot_root=wide)
    with pytest.raises(AppLabError):  # マウントが無くても根の検証はする
        _validate_app_launch(IMG, 8080, (), (), snapshot_root=wide)


def test_snapshot_root_resolving_into_a_system_directory_is_rejected(tmp_path: Path) -> None:
    work, _ = _work(tmp_path)
    (work / "sys-link").symlink_to("/usr", target_is_directory=True)
    via = work / "sys-link" / "bin"  # 自身はリンクではないが、解決すると /usr/bin
    assert not via.is_symlink() and via.resolve() == Path("/usr/bin").resolve()
    with pytest.raises(AppLabError):
        _validate_app_launch(IMG, 8080, (), [(str(via), "/x")], snapshot_root=via)
    with pytest.raises(AppLabError):
        _validate_app_launch(IMG, 8080, (), [(str(via), "/x")], snapshot_root=via, work_dir=work)


def test_dot_segments_in_snapshot_root_are_rejected(tmp_path: Path) -> None:
    work, root = _work(tmp_path)
    for given in (f"{root}/.", f"{work}/./lab-1/snapshot", f"{root}/../snapshot"):
        with pytest.raises(AppLabError):
            _validate_app_launch(IMG, 8080, (), [(str(root / "app"), "/app")], snapshot_root=given)


def test_snapshot_root_must_be_inside_work_dir_when_given(tmp_path: Path) -> None:
    work, root = _work(tmp_path)
    app = root / "app"
    ok = _validate_app_launch(
        IMG, 8080, (), [(str(app), "/app")], snapshot_root=root, work_dir=work
    )
    assert ok == ["-v", f"{app.resolve()}:/app:ro"]
    # 作業ディレクトリの外（別の場所・前方一致だけ同じ名前・データディレクトリ）
    outside = tmp_path / "elsewhere" / "snapshot"
    (outside / "app").mkdir(parents=True)
    twin = tmp_path / "data" / "work-evil" / "snapshot"
    (twin / "app").mkdir(parents=True)
    for other in (outside, twin, tmp_path / "data"):
        with pytest.raises(AppLabError):
            _validate_app_launch(
                IMG, 8080, (), [(str(other), "/app")], snapshot_root=other, work_dir=work
            )
    # 作業ディレクトリそのものは不可（実行ごとの作業領域ではない）
    with pytest.raises(AppLabError):
        _validate_app_launch(IMG, 8080, (), [(str(app), "/app")], snapshot_root=work, work_dir=work)


def test_snapshot_root_symlinked_out_of_work_dir_is_rejected(tmp_path: Path) -> None:
    work, _ = _work(tmp_path)
    outside = tmp_path / "elsewhere"
    (outside / "snapshot" / "app").mkdir(parents=True)
    (work / "lab-2").symlink_to(outside, target_is_directory=True)  # 途中の要素がリンク
    via = work / "lab-2" / "snapshot"
    assert not via.is_symlink()
    with pytest.raises(AppLabError):
        _validate_app_launch(
            IMG, 8080, (), [(str(via / "app"), "/app")], snapshot_root=via, work_dir=work
        )


def test_work_dir_itself_is_validated(tmp_path: Path) -> None:
    _, root = _work(tmp_path)
    for bad in (
        "/",
        "/etc",
        "/tmp",  # noqa: S108
        "relative/work",
        str(tmp_path / "missing"),
    ):
        with pytest.raises(AppLabError):
            _validate_app_launch(IMG, 8080, (), (), snapshot_root=root, work_dir=bad)


# --- マウント先（コンテナ内） ----------------------------------------------------------------

BAD_TARGETS = [
    "/app\n",  # AL-076 c3: `$` は末尾の改行を通した
    "/app\n/x",
    "/",
    "/proc",
    "/proc/self",
    "/sys",
    "/sys/fs/cgroup",
    "/dev",
    "/dev/shm",  # noqa: S108
    "/etc",
    "/etc/passwd",
    "/usr",
    "/usr/local/bin",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/libx32/x",
    "/run",
    "/run/secrets",
    "/var/run",
    "/var/run/docker.sock",
    "/var",  # /var/run の祖先
    "/root",
    "/root/.ssh",
    "/boot",
    "/..",
    "/app/..",
    "/app/../etc",
    "/.",
    "/app/.",
    "/./app",
    "//app",
    "/app/",
    "",
    "app",
    "/a b",
    "/a:b",
    "/a,b",
    "/app\x00",
    "/" + "a" * 256,
]


@pytest.mark.parametrize("target", BAD_TARGETS)
def test_bad_mount_targets_are_rejected(tmp_path: Path, target: str) -> None:
    work, root = _work(tmp_path)
    with pytest.raises(AppLabError):
        _validate_app_launch(
            IMG, 8080, (), [(str(root / "app"), target)], snapshot_root=root, work_dir=work
        )


@pytest.mark.parametrize("target", ["/app", "/src", "/serve.py", "/opt/app", "/var/www", "/srv/x"])
def test_ordinary_mount_targets_are_accepted(tmp_path: Path, target: str) -> None:
    work, root = _work(tmp_path)
    args = _validate_app_launch(
        IMG, 8080, (), [(str(root / "app"), target)], snapshot_root=root, work_dir=work
    )
    assert args == ["-v", f"{(root / 'app').resolve()}:{target}:ro"]


def test_container_path_regex_is_used_with_fullmatch() -> None:
    """AL-076 c3 の 4 つの値は、正規表現の段階でも、全体の検証でも通らない。"""
    for raw in ("/app\n", "/", "/proc", "/.."):
        with pytest.raises(AppLabError):
            boundary_check._checked_container_path(raw)
    assert boundary_check._CONTAINER_PATH.fullmatch("/app\n") is None
    assert boundary_check._CONTAINER_PATH.fullmatch("/") is None
    assert boundary_check._checked_container_path("/app") == "/app"
