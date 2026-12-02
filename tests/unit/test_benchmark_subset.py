"""benchmark_oss.subset_commit: include の部分集合コミット（空文字列 = リポジトリ直下を含む）。

合成の一時 git リポジトリだけを使う（ネットワーク不要）。
"""

from __future__ import annotations

from pathlib import Path

from tests.abc_support import load_script

bo = load_script("benchmark_oss")

_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@invalid",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
}


def _repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "r"
    (repo / "pkg").mkdir(parents=True)
    (repo / "top.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "pkg" / "a.py").write_text("y = 2\n", encoding="utf-8")
    bo._git(repo, "init", "--quiet", env=_ENV)
    bo._git(repo, "add", ".", env=_ENV)
    bo._git(repo, "commit", "--quiet", "-m", "c", env=_ENV)
    return repo, bo._git(repo, "rev-parse", "HEAD")


def _files(repo: Path, rev: str) -> list[str]:
    return sorted(bo._git(repo, "ls-tree", "-r", "--name-only", rev).split())


def test_subset_with_a_prefix(tmp_path: Path) -> None:
    repo, sha = _repo(tmp_path)
    t = bo.Target("t", "https://example.invalid/r.git", sha, include=("pkg/",))
    assert _files(repo, bo.subset_commit(t, repo)) == ["pkg/a.py"]


def test_empty_include_means_the_whole_repository(tmp_path: Path) -> None:
    repo, sha = _repo(tmp_path)
    t = bo.Target("t", "https://example.invalid/r.git", sha, include=("",))
    assert _files(repo, bo.subset_commit(t, repo)) == ["pkg/a.py", "top.py"]
    assert bo.target_in_scope(t, "top.py") and bo.target_in_scope(t, "pkg/a.py")
