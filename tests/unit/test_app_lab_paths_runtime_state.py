"""AL-086（AL-082 I4）: ラボの snapshot_root にコンテナ実行環境の状態と `/root` の配下を使わせない。

AL-082 I4: `_checked_area` の `_SYSTEM_TREES` に `/var/lib/containerd` 等が無く、
`work_dir` を渡さない呼び出しでは `/root` の配下も snapshot_root として受理した
（コードを読んだだけの指摘）。

- コンテナ実行環境の状態（`/var/lib/containerd`・`/var/lib/containers`・`/var/lib/kubelet` 等）は
  snapshot_root・work_dir のどちらにもできない（`/var/lib/docker` と同じ扱い）。
- `/root` とその配下は、`work_dir` を渡さない呼び出しの snapshot_root にできない。
  `work_dir` を渡す呼び出し（製品）は従来どおり: root で動かすときの既定のデータディレクトリは
  `/root` の下にあるため、work_dir 自体は `/root` の下でもよく、snapshot_root はその配下に限られる。

判定は実体の無いパスでも確かめられる純粋な関数（`_system_tree_hit`）と、実在するディレクトリでの
`_validate_app_launch` の両方で行う。Docker 非依存。書き込みは pytest の一時ディレクトリだけ。
"""

from __future__ import annotations

from contextlib import suppress
from pathlib import Path

import pytest

from aegis_api import boundary_check
from aegis_api.boundary_check import AppLabError, _validate_app_launch

pytestmark = pytest.mark.safety

_HEX = "168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
IMG = f"python@sha256:{_HEX}"

RUNTIME_STATE = [
    "/var/lib/containerd",
    "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs",
    "/var/lib/containers",
    "/var/lib/containers/storage/overlay",
    "/var/lib/kubelet",
    "/var/lib/kubelet/pods/x/volumes",
    "/var/lib/crio",
    "/var/lib/cri-o",
    "/var/lib/lxc",
    "/var/lib/lxd",
    "/var/lib/rancher",
    "/var/lib/buildkit",
    "/var/lib/nerdctl",
    "/var/lib/docker",  # 既存
    "/var/lib/docker/volumes/x/_data",  # 既存
]
ROOT_HOME = ["/root", "/root/.ssh", "/root/.local/share/aegis-loop/work/lab-1/snapshot", "/root/x"]


@pytest.mark.parametrize("path", RUNTIME_STATE)
def test_container_runtime_state_is_a_system_tree(path: str) -> None:
    assert boundary_check._system_tree_hit(Path(path), with_work_dir=False)
    assert boundary_check._system_tree_hit(Path(path), with_work_dir=True)


@pytest.mark.parametrize("path", ROOT_HOME)
def test_root_home_is_refused_without_work_dir(path: str) -> None:
    assert boundary_check._system_tree_hit(Path(path), with_work_dir=False)


def test_root_home_is_left_to_work_dir_check_when_work_dir_is_given() -> None:
    """製品（work_dir あり）の既定のデータディレクトリは、root では
    `/root/.local/share/aegis-loop`。"""
    for path in ("/root/.local/share/aegis-loop/work", "/root/.local/share/aegis-loop/work/l/s"):
        assert not boundary_check._system_tree_hit(Path(path), with_work_dir=True)


@pytest.mark.parametrize(
    "path",
    ["/var/lib/aegis/work", "/home/u/.local/share/aegis-loop/work/l", "/rootfs/x",
     "/var/lib/dockerx", "/srv/aegis/work", "/opt/aegis/work", "/tmp/pytest-of-u/x"],  # noqa: S108
)  # fmt: skip
def test_unrelated_paths_are_not_system_trees(path: str) -> None:
    assert not boundary_check._system_tree_hit(Path(path), with_work_dir=False)
    assert not boundary_check._system_tree_hit(Path(path), with_work_dir=True)


def _existing_dirs(candidates: list[str]) -> list[Path]:
    out: list[Path] = []
    for c in candidates:
        p = Path(c)
        try:
            if p.is_dir() and not p.is_symlink():
                out.append(p)
        except OSError:
            continue
    return out


def test_existing_root_home_dirs_are_refused_as_snapshot_root_without_work_dir() -> None:
    """実在する `/root` とその直下のディレクトリ（あれば）を、work_dir なしの snapshot_root
    として拒否する。

    `/root` は Linux では常に在る。直下のディレクトリは環境による（読めない場合は存在の確認で
    拒否される）。
    """
    candidates = ["/root"]
    with suppress(OSError):
        candidates += [str(p) for p in sorted(Path("/root").iterdir())[:20]]
    for p in _existing_dirs(candidates) or [Path("/root")]:
        with pytest.raises(AppLabError):
            _validate_app_launch(IMG, 8080, (), (), snapshot_root=p)
        with pytest.raises(AppLabError):
            _validate_app_launch(IMG, 8080, (), (), snapshot_root=str(p))


def test_symlink_into_root_home_is_refused(tmp_path: Path) -> None:
    """自身はリンクでなくても、解決後に `/root` の配下になる snapshot_root は拒否する。"""
    (tmp_path / "home-link").symlink_to("/root", target_is_directory=True)
    try:
        subs = [p for p in sorted(Path("/root").iterdir()) if p.is_dir() and not p.is_symlink()]
    except OSError:
        subs = []
    for sub in subs[:5]:
        via = tmp_path / "home-link" / sub.name
        assert not via.is_symlink()
        with pytest.raises(AppLabError):
            _validate_app_launch(IMG, 8080, (), (), snapshot_root=via)


def test_existing_runtime_state_dirs_are_refused() -> None:
    for p in _existing_dirs(RUNTIME_STATE):
        with pytest.raises(AppLabError):
            _validate_app_launch(IMG, 8080, (), (), snapshot_root=p)


def test_ordinary_snapshot_root_without_work_dir_is_still_accepted(tmp_path: Path) -> None:
    root = tmp_path / "lab-1" / "snapshot"
    (root / "app").mkdir(parents=True)
    args = _validate_app_launch(IMG, 8080, (), [(str(root / "app"), "/app")], snapshot_root=root)
    assert args == ["-v", f"{(root / 'app').resolve()}:/app:ro"]
