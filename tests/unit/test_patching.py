"""AL-020 / T10: 差分検証（禁止パス・サイズ上限・リネーム/追加削除・テスト弱体化）。"""

import pytest

from aegis_core.patching import (
    DEFAULT_MAX_CHANGED_LINES,
    PatchRejected,
    patch_digest,
    validate_patch,
)

pytestmark = pytest.mark.safety


def _diff(path: str = "app/tasks.py", added: int = 2, removed: int = 1) -> str:
    hunk = f"@@ -{int(removed > 0)},{removed} +{int(added > 0)},{added} @@"
    lines = [f"diff --git a/{path} b/{path}", "--- a/" + path, "+++ b/" + path, hunk]
    lines += ["-old line"] * removed
    lines += ["+new line"] * added
    return "\n".join(lines) + "\n"


def test_valid_patch() -> None:
    s = validate_patch(_diff())
    assert s.files == ("app/tasks.py",) and s.added_lines == 2 and s.removed_lines == 1
    assert len(s.digest) == 64


def test_digest_stable_across_crlf() -> None:
    assert patch_digest(_diff()) == patch_digest(_diff().replace("\n", "\r\n"))


@pytest.mark.parametrize(
    "path",
    [
        "tests/test_x.py",
        ".github/workflows/ci.yml",
        "config/scanners.lock.json",
        "pyproject.toml",
        "uv.lock",
        "conftest.py",
        "app/.env",
        "migrations/0001.py",
        "infra/compose.yml",
        "../escape.py",
        "/abs/path.py",
        "requirements.txt",
    ],
)
def test_forbidden_paths_rejected(path: str) -> None:
    with pytest.raises(PatchRejected) as ei:
        validate_patch(_diff(path))
    assert ei.value.code in {"forbidden_path", "rename_not_allowed"}


def test_empty_patch_rejected() -> None:
    with pytest.raises(PatchRejected) as ei_empty:
        validate_patch("   ")
    assert ei_empty.value.code == "empty_patch"


def test_rename_rejected() -> None:
    diff = "diff --git a/app/a.py b/app/b.py\nrename from app/a.py\nrename to app/b.py\n"
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    assert ei.value.code == "rename_not_allowed"


def test_new_file_rejected() -> None:
    diff = (
        "diff --git a/app/new.py b/app/new.py\nnew file mode 100644\n"
        "--- /dev/null\n+++ b/app/new.py\n@@ -0,0 +1 @@\n+x\n"
    )
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    assert ei.value.code == "add_delete_not_allowed"


def test_too_large_rejected() -> None:
    with pytest.raises(PatchRejected) as ei:
        validate_patch(_diff(added=DEFAULT_MAX_CHANGED_LINES + 1, removed=0))
    assert ei.value.code == "too_large"


def test_too_many_files_rejected() -> None:
    diff = "".join(_diff(f"app/f{i}.py") for i in range(11))
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    assert ei.value.code == "too_many_files"


@pytest.mark.parametrize(
    "bad", ["+    @pytest.mark.skip", "+    assert True", "+x  # noqa", "+    xfail()"]
)
def test_test_weakening_rejected(bad: str) -> None:
    diff = (
        f"diff --git a/app/x.py b/app/x.py\n--- a/app/x.py\n+++ b/app/x.py\n@@ -1 +1,2 @@\n{bad}\n"
    )
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    assert ei.value.code == "test_weakening"


# AL-030 F3/F4/F5 の回帰


def test_header_path_mismatch_rejected() -> None:
    # diff --git は許可ファイル、+++ が禁止パスを指す差分を拒否する（F3）
    diff = (
        "diff --git a/app/ok.py b/app/ok.py\n--- a/app/ok.py\n"
        "+++ b/tests/test_secret.py\n@@ -1 +1 @@\n-x\n+y\n"
    )
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    assert ei.value.code == "forbidden_path"


@pytest.mark.parametrize(
    "path",
    [
        ".gitlab-ci.yml",
        ".circleci/config.yml",
        "Jenkinsfile",
        "deploy/prod.sh",
        ".pre-commit-config.yaml",
    ],
)
def test_other_ci_paths_forbidden(path: str) -> None:
    # F4: GitHub 以外の CI/デプロイも禁止
    diff = f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-x\n+y\n"
    with pytest.raises(PatchRejected):
        validate_patch(diff)


@pytest.mark.parametrize(
    "bad", ["+    @pytest.mark.SKIP", "+  SKIPIF", "+    .mark.skipif(True)", "+X  # NOQA"]
)
def test_weakening_case_insensitive(bad: str) -> None:
    # F5: 大文字でも弱体化を検出
    diff = (
        f"diff --git a/app/x.py b/app/x.py\n--- a/app/x.py\n+++ b/app/x.py\n@@ -1 +1,2 @@\n{bad}\n"
    )
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    assert ei.value.code == "test_weakening"
