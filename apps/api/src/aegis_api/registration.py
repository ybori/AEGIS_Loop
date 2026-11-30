"""プロジェクト登録時の対象検証（AL-006 / FR01, T01）。

- 入力はローカルの絶対パスのみ。URL・相対パス・制御文字は拒否
- シンボリックリンクを解決した実パスで、許可ルート配下かを判定
- Git リポジトリの最上位（.git ディレクトリを持つ）であること。gitfile（worktree・
  submodule）や bare リポジトリは MVP では拒否
- 最初のコミット SHA を記録する（コミットが無ければ拒否）
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from .gitsafe import GitError, resolve_commit, show_toplevel

_URLISH = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://|^[^/]+@[^/]+:")


class RegistrationError(StrEnum):
    NO_ALLOWED_ROOTS = "no_allowed_roots"
    NOT_LOCAL_PATH = "not_local_path"
    NOT_ABSOLUTE = "not_absolute"
    OUTSIDE_ALLOWED_ROOT = "outside_allowed_root"
    NOT_A_DIRECTORY = "not_a_directory"
    NOT_GIT_ROOT = "not_git_root"
    NO_COMMITS = "no_commits"


class RegistrationRejected(Exception):
    def __init__(self, code: RegistrationError) -> None:
        super().__init__(code.value)
        self.code = code


@dataclass(frozen=True)
class VerifiedTarget:
    real_path: Path
    allowed_root: Path
    head_sha: str

    @property
    def display_path(self) -> str:
        rel = self.real_path.relative_to(self.allowed_root)
        return f"{self.allowed_root.name}/{rel}" if str(rel) != "." else self.allowed_root.name


def _is_within(child: str, parent: str) -> bool:
    return os.path.commonpath([child, parent]) == parent


def verify_target(raw: str, allowed_roots: tuple[Path, ...]) -> VerifiedTarget:
    if not allowed_roots:
        raise RegistrationRejected(RegistrationError.NO_ALLOWED_ROOTS)
    if not raw or any(ord(c) < 32 for c in raw) or _URLISH.match(raw):
        raise RegistrationRejected(RegistrationError.NOT_LOCAL_PATH)
    expanded = os.path.expanduser(raw)
    if not os.path.isabs(expanded):
        raise RegistrationRejected(RegistrationError.NOT_ABSOLUTE)
    real = os.path.realpath(expanded)
    root = next(
        (r for r in (os.path.realpath(str(a)) for a in allowed_roots) if _is_within(real, r)),
        None,
    )
    if root is None:
        raise RegistrationRejected(RegistrationError.OUTSIDE_ALLOWED_ROOT)
    if not os.path.isdir(real):
        raise RegistrationRejected(RegistrationError.NOT_A_DIRECTORY)
    dotgit = os.path.join(real, ".git")
    if os.path.islink(dotgit) or not os.path.isdir(dotgit):
        raise RegistrationRejected(RegistrationError.NOT_GIT_ROOT)
    try:
        top = os.path.realpath(str(show_toplevel(Path(real))))
    except GitError as e:
        raise RegistrationRejected(RegistrationError.NOT_GIT_ROOT) from e
    if top != real:
        raise RegistrationRejected(RegistrationError.NOT_GIT_ROOT)
    try:
        sha = resolve_commit(Path(real), "HEAD")
    except GitError as e:
        raise RegistrationRejected(RegistrationError.NO_COMMITS) from e
    return VerifiedTarget(Path(real), Path(root), sha)


def registered_root_intact(root_ref: str) -> bool:
    """登録時に検証した実パスが、今もそのまま実ディレクトリの Git ルートか。

    登録後に対象（またはその親）をシンボリックリンクへすり替えて、許可ルート外・
    所有確認外のリポジトリを読ませる攻撃（TOCTOU）を、使用直前の再確認で拒否する。
    保存値は登録時の realpath なので、どこかにリンクが入れば realpath が変わる。
    """

    if not root_ref or not os.path.isabs(root_ref):
        return False
    if os.path.realpath(root_ref) != root_ref or not os.path.isdir(root_ref):
        return False
    dotgit = os.path.join(root_ref, ".git")
    return not os.path.islink(dotgit) and os.path.isdir(dotgit)
