"""AL-114 / T01: Git の間接参照で許可ルートの外を読ませない・設定から外したルートを使わせない。

AL-101 の AI レビュー G2-F1（high）・G2-F2（medium）の回帰試験。
リポジトリはすべて実行時に生成する合成のもの。
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from aegis_api.registration import (
    RegistrationError,
    RegistrationRejected,
    git_indirection,
    registered_root_intact,
    verify_target,
)
from tests.repo_support import git, make_repo

pytestmark = pytest.mark.safety


@pytest.fixture
def layout(tmp_path: Path) -> dict[str, Path | str]:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    secret = outside / "secret"
    sha = make_repo(secret, {"SECRET.txt": "outside-root-content\n"})
    return {"allowed": allowed, "outside": outside, "secret": secret, "secret_sha": sha}


def _commondir_abs(d: Path, secret: Path, _sha: str) -> None:
    g = d / ".git"
    g.mkdir(parents=True)
    (g / "HEAD").write_text("ref: refs/heads/work\n")
    (g / "commondir").write_text(str(secret / ".git") + "\n")


def _commondir_rel(d: Path, secret: Path, _sha: str) -> None:
    g = d / ".git"
    g.mkdir(parents=True)
    (g / "HEAD").write_text("ref: refs/heads/work\n")
    (g / "commondir").write_text(os.path.relpath(secret / ".git", g) + "\n")


def _alternates(d: Path, secret: Path, sha: str) -> None:
    make_repo(d)
    (d / ".git" / "objects" / "info" / "alternates").write_text(
        str(secret / ".git" / "objects") + "\n"
    )
    (d / ".git" / "refs" / "heads" / "work").write_text(sha + "\n")


def _http_alternates(d: Path, _secret: Path, _sha: str) -> None:
    make_repo(d)
    (d / ".git" / "objects" / "info" / "http-alternates").write_text("http://127.0.0.1:9/x\n")


def _grafts(d: Path, _secret: Path, sha: str) -> None:
    make_repo(d)
    (d / ".git" / "info").mkdir(exist_ok=True)
    (d / ".git" / "info" / "grafts").write_text(sha + "\n")


def _gitdir_file(d: Path, secret: Path, _sha: str) -> None:
    make_repo(d)
    (d / ".git" / "gitdir").write_text(str(secret / ".git") + "\n")


def _objects_link(d: Path, secret: Path, sha: str) -> None:
    make_repo(d)
    objects = d / ".git" / "objects"
    os.rename(objects, d / "objects.orig")
    os.symlink(secret / ".git" / "objects", objects)
    (d / ".git" / "refs" / "heads" / "work").write_text(sha + "\n")


def _refs_link(d: Path, secret: Path, _sha: str) -> None:
    make_repo(d)
    refs = d / ".git" / "refs"
    os.rename(refs, d / "refs.orig")
    os.symlink(secret / ".git" / "refs", refs)


CASES = {
    "commondir_abs": _commondir_abs,
    "commondir_rel": _commondir_rel,
    "alternates": _alternates,
    "http_alternates": _http_alternates,
    "grafts": _grafts,
    "gitdir_file": _gitdir_file,
    "objects_link": _objects_link,
    "refs_link": _refs_link,
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_registration_rejects_git_indirection(layout: dict[str, Path | str], case: str) -> None:
    allowed, secret, sha = (
        Path(layout["allowed"]),
        Path(layout["secret"]),
        str(layout["secret_sha"]),
    )
    target = allowed / case
    CASES[case](target, secret, sha)
    with pytest.raises(RegistrationRejected) as e:
        verify_target(str(target), (allowed,))
    # 間接参照の検出か、Git 自身が最上位と認めないか（どちらも拒否）。外の SHA を記録しない
    assert e.value.code in {RegistrationError.GIT_INDIRECTION, RegistrationError.NOT_GIT_ROOT}
    assert git_indirection(str(target)) or e.value.code is RegistrationError.NOT_GIT_ROOT


def test_plain_repo_has_no_indirection(layout: dict[str, Path | str]) -> None:
    allowed = Path(layout["allowed"])
    sha = make_repo(allowed / "app")
    assert not git_indirection(str(allowed / "app"))
    target = verify_target(str(allowed / "app"), (allowed,))
    assert target.head_sha == sha
    assert registered_root_intact(str(target.real_path), (allowed,))


@pytest.mark.parametrize("case", sorted(CASES))
def test_indirection_added_after_registration_breaks_intact(
    layout: dict[str, Path | str], case: str
) -> None:
    """登録後に .git へ間接参照を足しても、使用直前の再確認で拒否する。"""

    allowed, secret, sha = (
        Path(layout["allowed"]),
        Path(layout["secret"]),
        str(layout["secret_sha"]),
    )
    app = allowed / "app"
    make_repo(app)
    target = verify_target(str(app), (allowed,))
    assert registered_root_intact(str(target.real_path), (allowed,))
    # 登録済みの実ディレクトリの中身を、間接参照を持つものに置き換える
    os.rename(app / ".git", allowed / "old-git")
    if case in {"commondir_abs", "commondir_rel"}:
        CASES[case](app, secret, sha)
    else:
        scratch = allowed.parent / f"scratch-{case}"
        CASES[case](scratch, secret, sha)
        os.rename(scratch / ".git", app / ".git")
    assert not registered_root_intact(str(target.real_path), (allowed,))


def test_intact_requires_current_allowed_roots(
    layout: dict[str, Path | str], tmp_path: Path
) -> None:
    """設定の allowed_roots から外したルートの登録済みプロジェクトは使わせない（G2-F2）。"""

    allowed = Path(layout["allowed"])
    app = allowed / "app"
    make_repo(app)
    target = verify_target(str(app), (allowed,))
    root_ref = str(target.real_path)
    assert registered_root_intact(root_ref, (allowed,))
    other = tmp_path / "other"
    other.mkdir()
    assert not registered_root_intact(root_ref, (other,))
    assert not registered_root_intact(root_ref, ())


def test_core_worktree_outside_still_rejected(layout: dict[str, Path | str]) -> None:
    """既存の拒否（core.worktree を外へ向ける）が変わらないこと。"""

    allowed, secret = Path(layout["allowed"]), Path(layout["secret"])
    app = allowed / "wt"
    make_repo(app)
    git(app, "config", "core.worktree", str(secret))
    with pytest.raises(RegistrationRejected):
        verify_target(str(app), (allowed,))
