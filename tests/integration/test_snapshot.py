"""AL-038: 不変スナップショット書き出し（フィルター・フックを起動しない、リンク非追従）。"""

import os
from pathlib import Path

import pytest

from aegis_api.snapshot import SnapshotError, export_snapshot
from tests.repo_support import git, make_repo

pytestmark = pytest.mark.safety


def test_exports_committed_content_not_worktree(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    sha = make_repo(repo, {"app/main.py": "print('committed')\n", "README.md": "x\n"})
    # 作業ツリーを変更しても、書き出すのはコミット内容
    (repo / "app" / "main.py").write_text("print('dirty')\n")
    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert info.commit_sha == sha
    assert (tmp_path / "snap" / "app" / "main.py").read_text() == "print('committed')\n"
    assert sorted(info.files) == ["README.md", "app/main.py"]


def test_symlink_not_followed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    make_repo(repo, {"a.txt": "a\n"})
    os.symlink("/etc/passwd", repo / "leak")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "link")
    sha = git(repo, "rev-parse", "HEAD")
    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert ("leak", "symlink") in info.skipped
    assert not (tmp_path / "snap" / "leak").exists()


def test_smudge_filter_and_hooks_not_executed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    sha = make_repo(repo, {"data.txt": "payload\n", ".gitattributes": "*.txt filter=evil\n"})
    marker = tmp_path / "pwned"
    git(repo, "config", "filter.evil.smudge", f"sh -c 'touch {marker}; cat'")
    git(repo, "config", "filter.evil.process", f"sh -c 'touch {marker}'")
    git(repo, "config", "core.fsmonitor", f"sh -c 'touch {marker}'")
    hook = repo / ".git" / "hooks" / "post-checkout"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
    hook.chmod(0o755)
    export_snapshot(repo, sha, tmp_path / "snap")
    assert not marker.exists()
    # フィルターを通さない生の内容
    assert (tmp_path / "snap" / "data.txt").read_text() == "payload\n"


def test_destination_must_be_empty(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    sha = make_repo(repo)
    dest = tmp_path / "snap"
    dest.mkdir()
    (dest / "x").write_text("x")
    with pytest.raises(SnapshotError):
        export_snapshot(repo, sha, dest)


def test_invalid_revision_rejected(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    make_repo(repo)
    with pytest.raises(Exception):  # noqa: B017 - GitError（形式不正）
        export_snapshot(repo, "main", tmp_path / "snap")


def test_executable_bit_preserved(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    make_repo(repo, {"run.sh": "#!/bin/sh\necho hi\n"})
    (repo / "run.sh").chmod(0o755)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "exec")
    sha = git(repo, "rev-parse", "HEAD")
    export_snapshot(repo, sha, tmp_path / "snap")
    assert os.access(tmp_path / "snap" / "run.sh", os.X_OK)


def test_snapshot_readable_by_scanner_user_under_strict_umask(tmp_path: Path) -> None:
    """serve/worker は umask 077 で動く。検査コンテナ（別ユーザー）が読めること。"""
    import os
    import stat

    repo = tmp_path / "r"
    sha = make_repo(repo, {"app/pkg/m.py": "x = 1\n", "README.md": "r\n"})
    old = os.umask(0o077)
    try:
        dest = tmp_path / "work" / "snap"
        (tmp_path / "work").mkdir()
        export_snapshot(repo, sha, dest)
    finally:
        os.umask(old)
    assert stat.S_IMODE((tmp_path / "work").stat().st_mode) == 0o700  # 親は非公開のまま
    for p in [dest, *dest.rglob("*")]:
        mode = stat.S_IMODE(p.stat().st_mode)
        if p.is_dir():
            assert mode == 0o755, p
        else:
            assert mode & 0o444 == 0o444, p


def test_coverage_gaps_exclude_only_by_design_skips(tmp_path: Path) -> None:
    from aegis_api.snapshot import SnapshotInfo

    info = SnapshotInfo(commit_sha="a" * 40, root=tmp_path)
    info.skipped += [("l", "symlink"), (".semgrepignore", "scanner_control_file")]
    assert info.coverage_gaps == []
    info.skipped += [("big.bin", "file too large"), ("x", "snapshot size limit")]
    info.skipped += [("vendor/sub", "submodule"), ("..", "unsafe path")]
    assert [r for _, r in info.coverage_gaps] == [
        "file too large",
        "snapshot size limit",
        "submodule",
        "unsafe path",
    ]
