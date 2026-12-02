"""AL-081: 名前が UTF-8 でないファイルを、検査範囲の欠けとして記録する（書き出さない）。

固定の合成フィクスチャを実行時に tmp_path へ作る。木に載せる方法は 2 通り:
- Git の下位コマンド（tests.repo_support.commit_raw_paths）。ファイルシステムに依らないので
  skip しない。safety マーカーを付ける。
- ファイルシステムに実際に名前を作って `git add`。ファイルシステムが名前を拒否すれば skip する
  ので、safety マーカーは付けない（同じ性質は上の試験が skip なしで保証する）。
"""

from __future__ import annotations

import errno
import os
from pathlib import Path

import pytest

from aegis_api.snapshot import BY_DESIGN_SKIPS, export_snapshot
from tests.repo_support import commit_raw_paths, git, make_repo

UNREPRESENTABLE = "unrepresentable_filename"
SOURCE = "import os\nrun(bad())\n"
BAD_NAME = b"app/bad\xff.py"  # 0xFF は UTF-8 のどの位置にも現れない
BAD_DIR = b"pkg\xfe/mod.py"  # ディレクトリ名の側が UTF-8 でない
OVERLONG = b"app/over\xc0\xaf.py"  # 過長符号化（"/" の偽装）も UTF-8 として不正


def _all_names(root: Path) -> list[bytes]:
    """書き出し先の全エントリーの名前をバイト列で返す（str に変換しない）。"""

    out: list[bytes] = []
    for dirpath, dirnames, filenames in os.walk(os.fsencode(root)):
        out.extend(dirnames)
        out.extend(filenames)
        assert isinstance(dirpath, bytes)
    return out


def _decodable(name: bytes) -> bool:
    try:
        name.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


@pytest.mark.safety
def test_non_utf8_names_are_coverage_gaps_and_not_exported(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    make_repo(repo, {"app/ok.py": SOURCE})
    sha = commit_raw_paths(
        repo, {BAD_NAME: SOURCE.encode(), BAD_DIR: SOURCE.encode(), OVERLONG: b"x\n"}
    )
    info = export_snapshot(repo, sha, tmp_path / "snap")

    gaps = dict(info.coverage_gaps)
    assert gaps == {
        "app/bad\\xff.py": UNREPRESENTABLE,
        "pkg\\xfe/mod.py": UNREPRESENTABLE,
        "app/over\\xc0\\xaf.py": UNREPRESENTABLE,
    }
    assert UNREPRESENTABLE not in BY_DESIGN_SKIPS  # 設計上の除外（＝欠けでない）にしない
    # 書き出したのは UTF-8 の名前のファイルだけ。記録した名前も表示・保存できる文字列
    assert info.files == ["app/ok.py"]
    names = _all_names(tmp_path / "snap")
    assert all(_decodable(n) for n in names), names
    assert sorted(names) == [b"app", b"ok.py"]
    for path, _ in info.skipped:
        path.encode("utf-8")  # 孤立サロゲートを含まない（DB・JSON・レポートで落ちない）
    assert info.total_bytes == len(SOURCE.encode())


@pytest.mark.safety
def test_scanner_control_file_under_non_utf8_dir_is_still_not_exported(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    make_repo(repo, {"app/ok.py": SOURCE})
    sha = commit_raw_paths(repo, {b"cfg\xff/.semgrepignore": b"*\n"})
    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert info.files == ["app/ok.py"]
    assert len(info.skipped) == 1
    assert all(_decodable(n) for n in _all_names(tmp_path / "snap"))


@pytest.mark.safety
def test_utf8_only_repo_is_unchanged(tmp_path: Path) -> None:
    """対照: UTF-8 の名前（ASCII 以外を含む）だけなら、欠けは無く全て書き出す。"""

    repo = tmp_path / "repo"
    files = {"app/ok.py": SOURCE, "app/日本語.py": SOURCE, "docs/é.txt": "x\n"}
    sha = make_repo(repo, files)
    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert info.skipped == []
    assert info.coverage_gaps == []
    assert sorted(info.files) == sorted(files)
    for rel, content in files.items():
        assert (tmp_path / "snap" / rel).read_text(encoding="utf-8") == content


def test_non_utf8_name_created_on_filesystem_is_a_gap(tmp_path: Path) -> None:
    """作業ツリーに実際に名前を作り `git add` した場合も同じ（拒否する FS では skip）。"""

    repo = tmp_path / "repo"
    make_repo(repo, {"app/ok.py": SOURCE})
    raw = os.path.join(os.fsencode(repo), b"app", b"bad\xff.py")
    try:
        fd = os.open(raw, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except OSError as e:
        if e.errno in (errno.EILSEQ, errno.EINVAL, errno.ENOENT):
            pytest.skip(f"filesystem refuses non-UTF-8 file names ({errno.errorcode[e.errno]})")
        raise
    with os.fdopen(fd, "wb") as f:
        f.write(SOURCE.encode())
    if b"bad\xff.py" not in os.listdir(os.path.join(os.fsencode(repo), b"app")):
        pytest.skip("filesystem rewrote the non-UTF-8 file name")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "fs name")
    sha = git(repo, "rev-parse", "HEAD")

    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert info.coverage_gaps == [("app/bad\\xff.py", UNREPRESENTABLE)]
    assert info.files == ["app/ok.py"]
    assert not os.path.exists(os.path.join(os.fsencode(tmp_path / "snap"), b"app", b"bad\xff.py"))


@pytest.mark.safety
def test_codemap_diff_ignores_non_utf8_names_like_the_snapshot(tmp_path: Path) -> None:
    """再レビューの絞り込み（codemap_diff）も、書き出さない名前を地図のパスとして扱わない。"""

    from aegis_api.codemap_diff import changed_python_lines

    repo = tmp_path / "repo"
    base = make_repo(repo, {"app/ok.py": SOURCE})
    (repo / "app" / "ok.py").write_text(SOURCE + "x = 2\n", encoding="utf-8")
    git(repo, "add", "-A")
    head = commit_raw_paths(repo, {BAD_NAME: SOURCE.encode()})
    assert changed_python_lines(repo, base, head) == {"app/ok.py": [(3, 3)]}
