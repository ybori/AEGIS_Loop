"""テスト用の合成 Git リポジトリ（実行時に生成。実データは使わない）。"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "fixture",
    "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
    "GIT_COMMITTER_NAME": "fixture",
    "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
}


def git(repo: Path, *args: str) -> str:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
        env=GIT_ENV,
    ).stdout.strip()


def make_repo(path: Path, files: dict[str, str] | None = None, *, commit: bool = True) -> str:
    """リポジトリを作って HEAD の SHA を返す（commit=False なら空文字）。"""

    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q", "-b", "work")
    for rel, content in (files or {"README.md": "synthetic fixture\n"}).items():
        f = path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(content, encoding="utf-8")
    if not commit:
        return ""
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "fixture")
    return git(path, "rev-parse", "HEAD")


def commit_raw_paths(repo: Path, files: dict[bytes, bytes]) -> str:
    """名前をバイト列のまま索引に加えてコミットし、HEAD の SHA を返す（AL-081）。

    作業ツリーにファイルを作らず、Git の下位コマンド（hash-object / update-index -z）だけで
    木に載せる。ファイルシステムが UTF-8 でない名前を拒否する環境でも同じ木を作れる。
    """

    records = b""
    for raw_path, content in files.items():
        oid = subprocess.run(  # noqa: S603
            ["git", "-C", str(repo), "hash-object", "-w", "--stdin"],  # noqa: S607
            input=content,
            check=True,
            capture_output=True,
            env=GIT_ENV,
        ).stdout.strip()
        records += b"100644 " + oid + b"\t" + raw_path + b"\0"
    subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), "update-index", "--add", "-z", "--index-info"],  # noqa: S607
        input=records,
        check=True,
        capture_output=True,
        env=GIT_ENV,
    )
    git(repo, "commit", "-q", "-m", "raw paths")
    return git(repo, "rev-parse", "HEAD")
