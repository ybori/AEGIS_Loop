"""AL-006 / T01: 許可ルート内の正規化済みパスだけを登録し、SHA と所有確認を保存する。"""

import os
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.api_support import Harness, make_harness
from tests.repo_support import git, make_repo

pytestmark = pytest.mark.safety


@pytest.fixture
def roots(tmp_path: Path) -> dict[str, Path]:
    allowed = tmp_path / "work"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    return {"allowed": allowed, "outside": outside}


@pytest.fixture
def h(tmp_path: Path, roots: dict[str, Path]) -> Iterator[Harness]:
    yield from make_harness(tmp_path, allowed_roots=(roots["allowed"],))


def _register(h: Harness, csrf: str, path: str, *, attest: bool = True, name: str = "sample"):  # type: ignore[no-untyped-def]
    return h.client.post(
        "/api/v1/projects",
        json={"name": name, "local_root_ref": path, "owner_attestation": attest},
        headers=h.write_headers(csrf),
    )


def _audit_reasons(h: Harness) -> list[str]:
    con = sqlite3.connect(h.settings.db_path)
    try:
        rows = con.execute(
            "SELECT outcome, metadata_redacted FROM audit_events WHERE action='project.create'"
        ).fetchall()
    finally:
        con.close()
    return [f"{o}:{m}" for o, m in rows]


def test_register_inside_allowed_root(h: Harness, roots: dict[str, Path]) -> None:
    csrf = h.login()
    sha = make_repo(roots["allowed"] / "app")
    r = _register(h, csrf, str(roots["allowed"] / "app"))
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["registered_commit_sha"] == sha
    assert body["owner_attested_at"] is not None
    assert body["display_path"] == "work/app"
    assert any(a.startswith("success:") and sha in a for a in _audit_reasons(h))


def test_register_requires_auth_and_csrf(h: Harness, roots: dict[str, Path]) -> None:
    make_repo(roots["allowed"] / "app")
    assert _register(h, "x", str(roots["allowed"] / "app")).status_code == 401
    h.login()
    assert _register(h, "forged", str(roots["allowed"] / "app")).status_code == 403


@pytest.mark.parametrize(
    ("make", "code"),
    [
        ("outside", "outside_allowed_root"),
        ("dotdot", "outside_allowed_root"),
        ("symlink_out", "outside_allowed_root"),
        ("relative", "not_absolute"),
        ("url", "not_local_path"),
        ("scp", "not_local_path"),
        ("ctrl", "not_local_path"),
        ("missing", "not_a_directory"),
        ("plain_dir", "not_git_root"),
        ("subdir", "not_git_root"),
        ("gitfile", "not_git_root"),
        ("empty_repo", "no_commits"),
    ],
)
def test_t01_rejected(h: Harness, roots: dict[str, Path], make: str, code: str) -> None:
    csrf = h.login()
    allowed, outside = roots["allowed"], roots["outside"]
    if make == "outside":
        make_repo(outside / "app")
        path = str(outside / "app")
    elif make == "dotdot":
        make_repo(outside / "app")
        path = str(allowed / ".." / "outside" / "app")
    elif make == "symlink_out":
        make_repo(outside / "app")
        os.symlink(outside / "app", allowed / "link")
        path = str(allowed / "link")
    elif make == "relative":
        path = "work/app"
    elif make == "url":
        path = "https://example.com/org/repo.git"
    elif make == "scp":
        path = "git@example.com:org/repo.git"
    elif make == "ctrl":
        path = str(allowed / "app") + "\n"
    elif make == "missing":
        path = str(allowed / "nope")
    elif make == "plain_dir":
        (allowed / "plain").mkdir()
        path = str(allowed / "plain")
    elif make == "subdir":
        make_repo(allowed / "app", {"src/main.py": "print(1)\n"})
        path = str(allowed / "app" / "src")
    elif make == "gitfile":
        make_repo(allowed / "app")
        git(allowed / "app", "worktree", "add", "-q", str(allowed / "wt"))
        path = str(allowed / "wt")
    else:
        make_repo(allowed / "empty", commit=False)
        path = str(allowed / "empty")
    r = _register(h, csrf, path)
    assert r.status_code == 422, r.text
    assert r.json()["code"] == code
    assert any(a.startswith("denied:") and code in a for a in _audit_reasons(h))
    assert h.client.get("/api/v1/projects").json()["items"] == []


def test_symlink_into_allowed_root_is_normalized(h: Harness, roots: dict[str, Path]) -> None:
    csrf = h.login()
    make_repo(roots["allowed"] / "app")
    os.symlink(roots["allowed"] / "app", roots["outside"] / "alias")
    r = _register(h, csrf, str(roots["outside"] / "alias"))
    assert r.status_code == 201
    assert r.json()["display_path"] == "work/app"


def test_no_allowed_roots_denies_everything(tmp_path: Path) -> None:
    for harness in make_harness(tmp_path):
        csrf = harness.login()
        make_repo(tmp_path / "app")
        r = _register(harness, csrf, str(tmp_path / "app"))
        assert r.status_code == 422 and r.json()["code"] == "no_allowed_roots"


def test_owner_attestation_required(h: Harness, roots: dict[str, Path]) -> None:
    csrf = h.login()
    make_repo(roots["allowed"] / "app")
    r = _register(h, csrf, str(roots["allowed"] / "app"), attest=False)
    assert r.status_code == 422 and r.json()["code"] == "owner_attestation_required"


def test_duplicate_registration_conflicts(h: Harness, roots: dict[str, Path]) -> None:
    csrf = h.login()
    make_repo(roots["allowed"] / "app")
    assert _register(h, csrf, str(roots["allowed"] / "app")).status_code == 201
    r = _register(h, csrf, str(roots["allowed"] / "app") + "/", name="again")
    assert r.status_code == 409 and r.json()["code"] == "already_registered"


def test_malicious_repo_config_is_not_executed(
    h: Harness, roots: dict[str, Path], tmp_path: Path
) -> None:
    """TH07: 対象リポジトリの設定・フックで登録処理中にコマンドが実行されない。"""

    csrf = h.login()
    repo = roots["allowed"] / "evil"
    make_repo(repo)
    marker = tmp_path / "pwned"
    payload = f"sh -c 'touch {marker}'"
    for key in ("core.fsmonitor", "core.pager", "core.sshCommand", "core.editor"):
        git(repo, "config", key, payload)
    git(repo, "config", "alias.rev-parse", f"!{payload}")
    hooks = repo / ".git" / "hooks"
    for hook in ("post-checkout", "reference-transaction", "pre-commit"):
        (hooks / hook).write_text(f"#!/bin/sh\ntouch {marker}\n")
        (hooks / hook).chmod(0o755)
    git(repo, "config", "core.hooksPath", str(hooks))
    r = _register(h, csrf, str(repo))
    assert r.status_code == 201
    assert not marker.exists()


def test_list_pagination_and_bounds(h: Harness, roots: dict[str, Path]) -> None:
    csrf = h.login()
    for i in range(3):
        make_repo(roots["allowed"] / f"app{i}")
        h.clock.advance(seconds=1)
        assert (
            _register(h, csrf, str(roots["allowed"] / f"app{i}"), name=f"p{i}").status_code == 201
        )
    first = h.client.get("/api/v1/projects", params={"limit": 2}).json()
    assert [p["name"] for p in first["items"]] == ["p0", "p1"] and first["next_cursor"]
    second = h.client.get(
        "/api/v1/projects", params={"limit": 2, "cursor": first["next_cursor"]}
    ).json()
    assert [p["name"] for p in second["items"]] == ["p2"] and second["next_cursor"] is None
    for bad in (0, 101):
        assert h.client.get("/api/v1/projects", params={"limit": bad}).status_code == 422
    assert (
        h.client.get("/api/v1/projects", params={"cursor": "!!!"}).json()["code"]
        == "invalid_cursor"
    )


def test_get_unknown_project_is_404(h: Harness) -> None:
    h.login()
    r = h.client.get("/api/v1/projects/00000000-0000-0000-0000-000000000000")
    assert r.status_code == 404 and r.json()["code"] == "not_found"
