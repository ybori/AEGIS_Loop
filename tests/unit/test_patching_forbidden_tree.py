"""AL-120（G5-F1）: テスト・CI・コンテナの定義・環境と依存のファイルを木のどこでも拒否する。

G5-F1: 禁止パスはリポジトリ直下の `tests/`・`.github/` 等と、決まった名前だけだった。
`.travis.yml`・`.gitea/workflows/`・`Containerfile`・`Dockerfile.dev`・`compose.yaml`・`.envrc`・
`requirements-dev.txt`・入れ子のテスト（`src/pkg/tests/`・`app/test_x.py`・`app/conftest.py`）を
変える差分が `validate_patch` を通った。値は固定の合成値。
"""

from __future__ import annotations

import pytest

from aegis_core import patching
from aegis_core.patching import PatchRejected, validate_patch

pytestmark = pytest.mark.safety


def _diff(path: str) -> str:
    return (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        "@@ -1,1 +1,1 @@\n-old line\n+new line\n"
    )


CI_DEFINITIONS = [
    ".travis.yml",
    ".travis.yaml",
    "bitbucket-pipelines.yml",
    ".drone.yml",
    "appveyor.yml",
    ".appveyor.yml",
    ".cirrus.yml",
    ".woodpecker.yml",
    ".woodpecker/build.yml",
    ".gitea/workflows/ci.yml",
    ".forgejo/workflows/ci.yml",
    "buildspec.yml",
    "cloudbuild.yaml",
    "cloudbuild.yml",
    ".gitlab-ci.yaml",
    "azure-pipelines.yaml",
    ".semaphore/semaphore.yml",
    ".tekton/pipeline.yaml",
    # 入れ子・大文字小文字の違い（CI の定義は木のどこにあっても拒否する）
    "services/api/.gitlab-ci.yml",
    "sub/.github/workflows/ci.yml",
    "sub/.Gitea/workflows/ci.yml",
    ".TRAVIS.YML",
]
CONTAINER_DEFINITIONS = [
    "Containerfile",
    "containerfile",
    "Dockerfile.dev",
    "dockerfile.prod",
    "app.Dockerfile",
    "build/web.dockerfile",
    "Containerfile.ci",
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.override.yml",
    "deploy2/docker-compose.prod.yml",
    "Compose.YAML",
    ".dockerignore",
    ".devcontainer/devcontainer.json",
    ".vscode/tasks.json",
]
ENV_AND_DEPENDENCIES = [
    ".envrc",
    "app/.envrc",
    ".env.local",
    ".env.production",
    "requirements-dev.txt",
    "requirements_test.txt",
    "Requirements.txt",
    "src/requirements.txt",
    "requirements/base.txt",
    "constraints.txt",
    "constraints-dev.txt",
    "Pipfile",
    "noxfile.py",
    "GNUmakefile",
    ".coveragerc",
    ".python-version",
    ".gitattributes",
    "sub/.gitmodules",
    "web/pnpm-lock.yaml",
    "go.sum",
]
NESTED_TESTS = [
    "src/pkg/tests/test_auth.py",
    "src/pkg/tests/helpers.py",  # テストの階層の中は名前に依らず拒否
    "app/tests/__init__.py",
    "app/test/test_x.py",
    "testing/test_x.py",
    "src/Tests/x.py",
    "app/test_x.py",
    "app/TEST_views.py",
    "app/views_test.py",
    "app/views_tests.py",
    "app/tests.py",  # Django のアプリのテスト
    "app/conftest.py",
    "pkg/sub/conftest.py",
]


@pytest.mark.parametrize("path", CI_DEFINITIONS + CONTAINER_DEFINITIONS)
def test_ci_and_container_definitions_are_rejected_anywhere(path: str) -> None:
    assert patching._is_forbidden(path)
    with pytest.raises(PatchRejected) as e:
        validate_patch(_diff(path))
    assert e.value.code == "forbidden_path"


@pytest.mark.parametrize("path", ENV_AND_DEPENDENCIES)
def test_environment_and_dependency_files_are_rejected(path: str) -> None:
    with pytest.raises(PatchRejected) as e:
        validate_patch(_diff(path))
    assert e.value.code == "forbidden_path"


@pytest.mark.parametrize("path", NESTED_TESTS)
def test_test_files_outside_the_root_tests_folder_are_rejected(path: str) -> None:
    with pytest.raises(PatchRejected) as e:
        validate_patch(_diff(path))
    assert e.value.code == "forbidden_path"


def test_nested_test_weakening_with_no_banned_word_is_rejected() -> None:
    """G5-F1 の失敗の筋書き: 禁止語を使わずに入れ子のテストの assert を弱める。"""

    path = "src/pkg/tests/test_auth.py"
    diff = (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        "@@ -1,1 +1,1 @@\n-    assertEqual(x, 3)\n+    assertEqual(x, x)\n"
    )
    with pytest.raises(PatchRejected) as e:
        validate_patch(diff)
    assert e.value.code == "forbidden_path"


def test_ci_file_hidden_among_a_real_fix_is_rejected() -> None:
    """本物の 1 行の修正と、CI の定義の変更を 1 つの差分に入れる（G5-F1 の筋書き）。"""

    diff = _diff("app/views.py") + _diff("bitbucket-pipelines.yml")
    with pytest.raises(PatchRejected) as e:
        validate_patch(diff)
    assert e.value.code == "forbidden_path"


@pytest.mark.parametrize(
    "path",
    [
        "app/views.py",
        "app/contest.py",  # 名前に test を含むだけのモジュール
        "app/latest.py",
        "app/testimonials.py",
        "src/attestation.py",
        "app/dockerfile_utils.py",
        "app/compose_mail.py",
        "docs/compose.md",
        "app/environment.py",
        "app/requirements.py",
        "lib/protest/views.py",
        "app/templates/test_page.html",  # .py 以外のテンプレート
    ],
)
def test_ordinary_source_files_remain_allowed(path: str) -> None:
    assert validate_patch(_diff(path)).files == (path,)


def test_forbidden_dir_names_are_stored_lowercase() -> None:
    """比較は小文字で行うため、登録も小文字でなければ一致しない（AL-057 L-5 と同じ誤りを防ぐ）。"""

    for group in (
        patching.FORBIDDEN_DIR_NAMES,
        patching.FORBIDDEN_YAML_STEMS,
        patching.FORBIDDEN_NAMES,
    ):
        assert all(n == n.lower() for n in group)
