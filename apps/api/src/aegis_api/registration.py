"""プロジェクト登録時の対象検証（AL-006 / FR01, T01）。

- 入力はローカルの絶対パスのみ。URL・相対パス・制御文字は拒否
- シンボリックリンクを解決した実パスで、許可ルート配下かを判定
- Git リポジトリの最上位（.git ディレクトリを持つ）であること。gitfile（worktree・
  submodule）や bare リポジトリは MVP では拒否
- 最初のコミット SHA を記録する（コミットが無ければ拒否）
- Git の間接参照（``commondir``・``objects/info/alternates``・``http-alternates``・``info/grafts``・
  ``.git`` 内部のシンボリックリンク）を拒否する。これらがあると、許可ルートの中の ``.git`` から
  ルートの外のリポジトリの中身を読ませられる（AL-101 G2-F1、AL-114）
- ``.git`` の下のシンボリックリンクは、場所に依らず 1 つでもあれば拒否する（``objects/<2桁>``・
  ``objects/pack``・個別のパックファイル等。AL-114 再レビュー R1-N1）。リンクを辿らずに歩き、通常
  ファイルとディレクトリ以外（FIFO・ソケット・デバイス）と、別のファイルシステム（マウント）も拒否する
- リポジトリ自身の設定（``.git/config``・``.git/config.worktree``）で、取り込み（partial clone の
  promisor remote）・転送方式の許可・コマンドの実行・外向きの接続につながるキーと、include を
  拒否する
  （R1-N2）。Git が読めない設定も拒否する（検査不能を合格にしない）
- 使用時（``registered_root_intact``）にも、間接参照がないことと、現在の ``allowed_roots`` の中に
  あることを再確認する（設定から外したルートの登録済みプロジェクトを使わせない。AL-101 G2-F2）
- ハードリンクは拒否しない（``git clone`` はローカルの複製で既定でハードリンクを使う）。
  ハードリンクは同じファイルシステムで、元のファイルを読める者だけが作れ、中身を複製するのと同じ（既知の制限）
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from .gitsafe import GitError, config_entries, git_dirs, resolve_commit, show_toplevel

_URLISH = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://|^[^/]+@[^/]+:")


class RegistrationError(StrEnum):
    NO_ALLOWED_ROOTS = "no_allowed_roots"
    NOT_LOCAL_PATH = "not_local_path"
    NOT_ABSOLUTE = "not_absolute"
    OUTSIDE_ALLOWED_ROOT = "outside_allowed_root"
    NOT_A_DIRECTORY = "not_a_directory"
    NOT_GIT_ROOT = "not_git_root"
    NO_COMMITS = "no_commits"
    GIT_INDIRECTION = "git_indirection"
    UNSAFE_GIT_CONFIG = "unsafe_git_config"


# .git の中で、別の場所のオブジェクト・参照・作業ツリーを読ませるファイル（1 つでもあれば拒否）
_INDIRECTION_FILES = (
    "commondir",
    "gitdir",
    os.path.join("objects", "info", "alternates"),
    os.path.join("objects", "info", "http-alternates"),
    os.path.join("info", "grafts"),
)
# リポジトリ自身の設定ファイル（include は展開せず、include のキー自体を拒否する）
_CONFIG_FILES = ("config", "config.worktree")
# 節ごと拒否する（取り込み・転送・認証・接続・include・upload-pack/upload-archive の上書き）
_DENY_SECTIONS = frozenset(
    {
        "include",
        "includeif",
        "protocol",
        "uploadpack",
        "uploadarchive",
        "credential",
        "url",
        "http",
        "ssh",
    }
)
# サブセクションの無いキーで拒否するもの（コマンドの実行・別の場所の参照・外向きの接続）。
# core.fsmonitor・core.hooksPath・core.sshCommand・core.pager・core.editor は拒否しない:
# gitsafe が -c（fsmonitor=false・hooksPath=/dev/null・sshCommand=false）と --no-pager・
# GIT_PAGER=cat で無効にし、読み取りのコマンドはエディタを起動しない。既存の TH07 の試験
# （test_projects.py::test_malicious_repo_config_is_not_executed）は、これらを持つリポジトリが
# 登録でき（201）、何も実行されないことを固定している
_DENY_KEYS = frozenset(
    {
        "core.gitproxy",
        "core.askpass",
        "core.worktree",
        "core.alternaterefscommand",
        "core.alternaterefsprefixes",
        "diff.external",
        "gpg.program",
        "sequence.editor",
        "extensions.partialclone",
    }
)
# remote.<名前>.<変数> で拒否する変数
# （promisor・遅延取得のフィルター・リモートヘルパー・取得の上書き）
_DENY_REMOTE_VARS = frozenset(
    {"promisor", "partialclonefilter", "vcs", "uploadpack", "receivepack", "proxy"}
)
# <節>.<サブセクション>.<変数> でコマンドを実行する変数
_DENY_SUBSECTION_VARS = {
    "filter": frozenset({"clean", "smudge", "process"}),
    "diff": frozenset({"textconv", "command"}),
    "merge": frozenset({"driver"}),
    "gpg": frozenset({"program"}),
}
# 拡張のうち受け入れるもの（それ以外は拒否。Git 自身も知らない拡張では読まない）
_ALLOWED_EXTENSIONS = frozenset({"objectformat", "worktreeconfig"})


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


def _within_allowed(real: str, allowed_roots: tuple[Path, ...]) -> str | None:
    return next(
        (r for r in (os.path.realpath(str(a)) for a in allowed_roots) if _is_within(real, r)),
        None,
    )


def _unsafe_tree(top: str) -> bool:
    """``top`` の下（top 自身を含む）をリンクを辿らずに歩き、使えないものがあれば True。

    シンボリックリンク（どこにあっても）、通常ファイルとディレクトリ以外、``top`` と別のファイル
    システム（マウント）、読めないディレクトリ（検査不能）のどれかがあれば True。
    """

    try:
        st = os.lstat(top)
    except OSError:
        return True
    if not stat.S_ISDIR(st.st_mode):
        return True
    dev = st.st_dev
    stack = [top]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    est = entry.stat(follow_symlinks=False)
                    if est.st_dev != dev:
                        return True
                    if stat.S_ISDIR(est.st_mode):
                        stack.append(entry.path)
                    elif not stat.S_ISREG(est.st_mode):
                        return True  # シンボリックリンク・FIFO・ソケット・デバイス
        except OSError:
            return True
    return False


def _unsafe_config_key(key: str, value: str | None) -> bool:
    section, _, rest = key.partition(".")
    section = section.lower()
    # サブセクションの有無は `.` の数で決める（空のサブセクション `[remote ""]` は
    # `remote..promisor` になり、サブセクション無しではない。AL-114 再々レビュー N-1）
    has_subsection = "." in rest
    subsection, _, var = rest.rpartition(".")
    var = var.lower()
    if section in _DENY_SECTIONS:
        return True
    if not has_subsection:
        if f"{section}.{var}" in _DENY_KEYS:
            return True
        if section == "extensions" and var not in _ALLOWED_EXTENSIONS:
            return True
        if section == "core" and var == "repositoryformatversion":
            return (value or "").strip() not in {"0", "1"}
        if section == "core" and var == "bare":
            return (value or "true").strip().lower() not in {"false", "no", "off", "0"}
        return False
    if section == "remote" and var in _DENY_REMOTE_VARS:
        return True
    return var in _DENY_SUBSECTION_VARS.get(section, frozenset())


def _unsafe_config(real: str, dotgit: str) -> bool:
    """リポジトリ自身の設定に、拒否するキーがあれば True。Git が読めなければ True（検査不能）。"""

    for name in _CONFIG_FILES:
        path = os.path.join(dotgit, name)
        if not os.path.lexists(path):
            continue
        try:
            entries = config_entries(Path(real), Path(path))
        except GitError:
            return True
        if any(_unsafe_config_key(k, v) for k, v in entries):
            return True
    return False


def _static_problem(real: str) -> RegistrationError | None:
    """git_dir_problem の 1〜3。Git には設定ファイルの一覧（config --list --file）だけ読ませる。"""

    dotgit = os.path.join(real, ".git")
    for rel in _INDIRECTION_FILES:
        if os.path.lexists(os.path.join(dotgit, rel)):
            return RegistrationError.GIT_INDIRECTION
    try:
        if os.lstat(dotgit).st_dev != os.lstat(real).st_dev:
            return RegistrationError.GIT_INDIRECTION
    except OSError:
        return RegistrationError.GIT_INDIRECTION
    if _unsafe_tree(dotgit):
        return RegistrationError.GIT_INDIRECTION
    if _unsafe_config(real, dotgit):
        return RegistrationError.UNSAFE_GIT_CONFIG
    return None


def _resolved_dirs_problem(real: str) -> RegistrationError | None:
    try:
        git_dir, common_dir = git_dirs(Path(real))
    except GitError:
        return RegistrationError.GIT_INDIRECTION
    expected = os.path.realpath(os.path.join(real, ".git"))
    resolved = {os.path.realpath(str(git_dir)), os.path.realpath(str(common_dir))}
    return None if resolved == {expected} else RegistrationError.GIT_INDIRECTION


def git_dir_problem(real: str) -> RegistrationError | None:
    """``real/.git`` を安全に読めないなら、その理由（fail-closed）。読めるなら None。

    1. 別の場所を参照させるファイル（commondir・alternates 等）
    2. ``.git`` の下のどこかのシンボリックリンク・通常ファイルとディレクトリ以外・別のファイル
       システム（R1-N1）。``.git`` 自身もルートと同じファイルシステムの実ディレクトリであること
    3. 取り込み・接続・コマンドの実行につながる設定と include（R1-N2）
    4. Git 自身に解決させた ``--git-dir`` と ``--git-common-dir`` が両方とも ``real/.git``
       （2 で歩いた木が、Git が読む git dir と common dir の両方であることの確認）
    1〜3 はファイルシステムと設定の一覧だけで調べ、Git に対象を読ませる前に拒否する。
    """

    return _static_problem(real) or _resolved_dirs_problem(real)


def git_indirection(real: str) -> bool:
    """``real/.git`` が別の場所の Git の中身を参照しうる・安全に読めないなら True（既定拒否）。"""

    return git_dir_problem(real) is not None


def verify_target(raw: str, allowed_roots: tuple[Path, ...]) -> VerifiedTarget:
    if not allowed_roots:
        raise RegistrationRejected(RegistrationError.NO_ALLOWED_ROOTS)
    if not raw or any(ord(c) < 32 for c in raw) or _URLISH.match(raw):
        raise RegistrationRejected(RegistrationError.NOT_LOCAL_PATH)
    expanded = os.path.expanduser(raw)
    if not os.path.isabs(expanded):
        raise RegistrationRejected(RegistrationError.NOT_ABSOLUTE)
    real = os.path.realpath(expanded)
    root = _within_allowed(real, allowed_roots)
    if root is None:
        raise RegistrationRejected(RegistrationError.OUTSIDE_ALLOWED_ROOT)
    if not os.path.isdir(real):
        raise RegistrationRejected(RegistrationError.NOT_A_DIRECTORY)
    dotgit = os.path.join(real, ".git")
    if os.path.islink(dotgit) or not os.path.isdir(dotgit):
        raise RegistrationRejected(RegistrationError.NOT_GIT_ROOT)
    # Git に対象を読ませる前に、間接参照・リンク・設定を調べる（R1-N1・R1-N2）
    problem = _static_problem(real)
    if problem is not None:
        raise RegistrationRejected(problem)
    try:
        top = os.path.realpath(str(show_toplevel(Path(real))))
    except GitError as e:
        raise RegistrationRejected(RegistrationError.NOT_GIT_ROOT) from e
    if top != real:
        raise RegistrationRejected(RegistrationError.NOT_GIT_ROOT)
    problem = _resolved_dirs_problem(real)
    if problem is not None:
        raise RegistrationRejected(problem)
    try:
        sha = resolve_commit(Path(real), "HEAD")
    except GitError as e:
        raise RegistrationRejected(RegistrationError.NO_COMMITS) from e
    return VerifiedTarget(Path(real), Path(root), sha)


def registered_root_intact(root_ref: str, allowed_roots: tuple[Path, ...]) -> bool:
    """登録時に検証した実パスが、今もそのまま実ディレクトリの Git ルートか。

    登録後に対象（またはその親）をシンボリックリンクへすり替えて、許可ルート外・
    所有確認外のリポジトリを読ませる攻撃（TOCTOU）を、使用直前の再確認で拒否する。
    保存値は登録時の realpath なので、どこかにリンクが入れば realpath が変わる。
    登録後に ``.git`` へ間接参照を足す攻撃と、設定の ``allowed_roots`` から外したルートの
    使用も拒否する（AL-114）。``allowed_roots`` が空なら常に False（既定拒否）。
    """

    if not root_ref or not os.path.isabs(root_ref):
        return False
    if os.path.realpath(root_ref) != root_ref or not os.path.isdir(root_ref):
        return False
    if _within_allowed(root_ref, allowed_roots) is None:
        return False
    dotgit = os.path.join(root_ref, ".git")
    if os.path.islink(dotgit) or not os.path.isdir(dotgit):
        return False
    return not git_indirection(root_ref)
