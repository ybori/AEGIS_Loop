"""対象リポジトリを読むための git 呼び出し（AL-006 / TH07）。

対象リポジトリの内容は未信頼。リポジトリ側の設定（フック、fsmonitor、フィルター、
pager 等）でコードが実行されないよう、次を強制する:
- システム・グローバル設定を読まない（GIT_CONFIG_NOSYSTEM, GIT_CONFIG_GLOBAL=/dev/null）
- HOME を空の一時ディレクトリにする
- core.hooksPath=/dev/null, core.fsmonitor=false, protocol.allow=never を -c で上書き
- 取り込み（partial clone の promisor remote からの遅延取得）と外向きの接続を、3 つの層で止める
  （AL-114 再レビュー R1-N2）。どれか 1 つが効かない Git でも残りで止まる:
  1. Git が知る転送方式すべての ``protocol.<名前>.allow=never`` を -c で渡す。コマンドラインの
     設定はリポジトリの設定（``.git/config``）より優先される（``protocol.allow=never`` だけでは、
     リポジトリ側の ``protocol.file.allow=always`` 等が優先されていた）
  2. ``GIT_NO_LAZY_FETCH=1``（遅延取得そのものをしない）
  3. ``GIT_ALLOW_PROTOCOL`` に、どの転送方式の名前にもならない値を入れる（設定に依らず、一覧に
     無い転送方式をすべて拒否する）。あわせて ``GIT_PROTOCOL_FROM_USER=0``・
     ``GIT_TERMINAL_PROMPT=0``
- 置き換えオブジェクト（``refs/replace``）を使わない（``GIT_NO_REPLACE_OBJECTS=1``。承認した SHA と
  別の中身を読ませない）
- 作業ツリーやインデックスを触るコマンド（status, checkout, archive 等）は使わない。
  読み取りは rev-parse / cat-file / ls-tree のみ（フィルター・フックを起動しない）。
  例外は登録の検査で使う設定ファイルの一覧（``config --no-includes --null --list --file <絶対パス>``
  の固定の形だけ。書き込み・include の展開はしない）
- シェルを介さず引数配列で実行、タイムアウト付き、環境変数は最小限
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

# fullmatch で照合する（AL-083: `$` は末尾の改行の直前にも一致するため使わない）。
_SHA = re.compile(r"[0-9a-f]{40}")
_OVERRIDES = (
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "protocol.allow=never",
    "-c",
    "core.sshCommand=false",
    "-c",
    "credential.helper=",
)
# Git が知る転送方式（git-config(1) の protocol.allow・transport.c・同梱のリモートヘルパー）。
# 一覧に漏れがあっても、GIT_ALLOW_PROTOCOL（_FETCH_ENV）が一覧外の方式をすべて拒否する。
KNOWN_PROTOCOLS = ("file", "git", "ssh", "http", "https", "ftp", "ftps", "ext", "fd", "testgit")
_PROTOCOL_OVERRIDES = tuple(
    arg for proto in KNOWN_PROTOCOLS for arg in ("-c", f"protocol.{proto}.allow=never")
)
# GIT_ALLOW_PROTOCOL の値。転送方式の名前（URL の方式名・リモートヘルパー名）は英字で始まるので、
# "-" はどの方式とも一致しない＝すべての転送方式を拒否する（リポジトリの設定より優先される）
NO_PROTOCOLS = "-"
_FETCH_ENV = {
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_ALLOW_PROTOCOL": NO_PROTOCOLS,
    "GIT_PROTOCOL_FROM_USER": "0",
}
ALLOWED_SUBCOMMANDS = frozenset({"rev-parse", "cat-file", "ls-tree"})
# 設定ファイルの一覧を読む固定の形（この後に絶対パスを 1 つだけ付ける）
_CONFIG_LIST = ("config", "--no-includes", "--null", "--list", "--file")


class GitError(RuntimeError):
    pass


def _env(home: str) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": home,
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PAGER": "cat",
        "GIT_ASKPASS": "/bin/false",
        "GIT_NO_REPLACE_OBJECTS": "1",
        **_FETCH_ENV,
    }


def _is_config_list(args: tuple[str, ...]) -> bool:
    n = len(_CONFIG_LIST)
    return (
        len(args) == n + 1
        and args[:n] == _CONFIG_LIST
        and os.path.isabs(args[n])
        and not any(ord(c) < 32 for c in args[n])
    )


def run_git(repo: Path, *args: str, stdin: bytes | None = None, timeout: int = 60) -> bytes:
    if not args or (args[0] not in ALLOWED_SUBCOMMANDS and not _is_config_list(args)):
        raise GitError("git subcommand not allowed")
    with tempfile.TemporaryDirectory(prefix="aegis-git-home-") as home:
        try:
            proc = subprocess.run(  # noqa: S603 - 固定のコマンドと検証済み引数のみ
                ["git", "--no-pager", "-C", str(repo), *_OVERRIDES, *_PROTOCOL_OVERRIDES, *args],  # noqa: S607
                input=stdin,
                capture_output=True,
                env=_env(home),
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as e:
            raise GitError("git timed out") from e
    if proc.returncode != 0:
        raise GitError(f"git {args[0]} failed (exit {proc.returncode})")
    return proc.stdout


def git_dirs(repo: Path) -> tuple[Path, Path]:
    """Git が解決した ``--git-dir`` と ``--git-common-dir``（どちらも絶対パス）。"""

    out = run_git(
        repo, "rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir"
    ).decode("utf-8", "replace")
    lines = out.splitlines()
    if len(lines) != 2 or not all(os.path.isabs(x) for x in lines):
        raise GitError("unexpected rev-parse output")
    return Path(lines[0]), Path(lines[1])


def config_entries(repo: Path, config_file: Path) -> list[tuple[str, str | None]]:
    """設定ファイル 1 つの (キー, 値) の一覧。include は展開しない（include のキーとして返す）。

    キーは Git が正規化したもの（節と変数名は小文字、サブセクションはそのまま）。値の無いキー
    （``[core] bare`` のような真偽値の省略形）は None。Git が読めない設定は GitError。
    """

    out = run_git(repo, *_CONFIG_LIST, str(config_file))
    entries: list[tuple[str, str | None]] = []
    for rec in out.split(b"\0"):
        if not rec:
            continue
        key, sep, value = rec.decode("utf-8", "replace").partition("\n")
        entries.append((key, value if sep else None))
    return entries


def show_toplevel(repo: Path) -> Path:
    out = run_git(repo, "rev-parse", "--show-toplevel").decode("utf-8", "replace").strip()
    return Path(out)


def resolve_commit(repo: Path, rev: str) -> str:
    """rev（HEAD または 40 桁 SHA）をコミット SHA に解決する。"""

    if rev != "HEAD" and not _SHA.fullmatch(rev):
        raise GitError("revision must be HEAD or a 40-hex commit sha")
    out = run_git(repo, "rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}")
    sha = out.decode("ascii", "replace").strip()
    if not _SHA.fullmatch(sha):
        raise GitError("unexpected rev-parse output")
    return sha
