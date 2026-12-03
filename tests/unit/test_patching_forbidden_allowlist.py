"""AL-120 再レビュー（R4-N1・R4-N4）: 差分で変えてよいファイルを許可の一覧にする。

R4-N1（medium）: 拒否の一覧（deny-list）を広げた後も、同じ種類の CI・Git のフック・コンテナ・依存の
定義でよく使われる名前（`jenkins/Jenkinsfile.release`・`.gitlab-ci/x.yml`・`action.yml`・
`.husky/pre-commit`・`Dockerfile-dev`・`dev-requirements.txt`・`requirements.in`・`go.mod` 等）が
`validate_patch` を通った。名前を足すだけでは同じ種類が残るので、変えてよいファイルの種類
（ソースの拡張子）を許可の一覧にし、それ以外は `forbidden_path` で拒否する。従来の拒否の規則は
そのまま残す。値は固定の合成値（再レビューの探り `p1_paths.py` の全パスと、その変形）。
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


def _assert_rejected(path: str) -> None:
    assert patching._is_forbidden(path), path
    with pytest.raises(PatchRejected) as e:
        validate_patch(_diff(path))
    assert e.value.code == "forbidden_path", path


# R4-N1 に挙がったパス（再レビューの報告の「再現」）
R4_N1 = [
    # CI の定義
    "Jenkinsfile.release",
    "Jenkinsfile.groovy",
    "jenkins/Jenkinsfile.release",
    ".jenkins/pipeline.groovy",
    ".gitlab-ci/x.yml",
    "gitlab-ci.yml",
    "action.yml",
    "action.yaml",
    "sub/action.yml",
    ".buildkite.yml",
    "buildkite.yml",
    ".drone.jsonnet",
    ".drone.star",
    "Taskfile.yml",
    "justfile",
    "Earthfile",
    "skaffold.yaml",
    # Git のフック
    ".husky/pre-commit",
    ".githooks/pre-commit",
    # コンテナ
    "Dockerfile-dev",
    "Dockerfile_dev",
    "docker-bake.hcl",
    "podman-compose.yml",
    "compose.json",
    # 依存の一覧
    "dev-requirements.txt",
    "requirements-dev.in",
    "requirements.in",
    "go.mod",
    "Gemfile",
    "Cargo.toml",
    "composer.json",
    "environment.yml",
]

# R4-N4（low）に挙がったパス
R4_N4 = [
    "MANIFEST.in",
    "codecov.yml",
    ".pre-commit-hooks.yaml",
    "mypy.ini",
    ".flake8",
    "ruff.toml",
    ".flaskenv",
    ".env-dev",
    ".env_dev",
    "BSDmakefile",
    "build.mk",
    ".semgrep/rules.yml",
    ".bandit",
    "bandit.yaml",
    ".secrets.baseline",
    # 末尾の点・空白（Windows では取り除かれて別の名前と同じファイルになる）と大文字小文字の畳み込み
    "app/tests./x.py",
    "app/tests /x.py",
    "app/test_x.py.",
    ".travis.yml.",
    "ſecurity_tests/x.py",
    "app/teſts/x.py",
    "app/ｔests/x.py",
    "app/test_x.ｐy",
    "Ｄockerfile",
]

# 再レビューの探り（p1_paths.py）のうち、修正前に受け付けていたもので、修正後は拒否するもの
# （R4-N1・R4-N4 と重なるものを含む）
PROBE_PREVIOUSLY_ACCEPTED = [
    "Jenkinsfile.groovy",
    "jenkins/Jenkinsfile.release",
    ".jenkins/pipeline.groovy",
    "codecov.yml",
    ".codecov.yml",
    ".pre-commit-hooks.yaml",
    "action.yml",
    "action.yaml",
    "sub/action.yml",
    ".gitlab-ci/x.yml",
    "gitlab-ci.yml",
    "buildkite.yml",
    ".buildkite.yml",
    "pipeline.yml",
    ".drone.jsonnet",
    ".drone.star",
    "Taskfile.yml",
    "justfile",
    "Justfile",
    ".justfile",
    "Rakefile",
    "build.gradle",
    "pom.xml",
    "BUILD",
    "BUILD.bazel",
    "WORKSPACE",
    "Earthfile",
    "skaffold.yaml",
    "Tiltfile",
    "netlify.toml",
    "vercel.json",
    "renovate.json",
    ".renovaterc",
    "dependabot.yml",
    "mergify.yml",
    ".mergify.yml",
    "Procfile",
    "fly.toml",
    "app.yaml",
    "serverless.yml",
    "Vagrantfile",
    "Makefile.am",
    "build.mk",
    "BSDmakefile",
    "mypy.ini",
    ".flake8",
    "ruff.toml",
    ".ruff.toml",
    "pytest.toml",
    "app/testcases/foo.py",
    "app/spec/foo_spec.py",
    "app/tests_x.py",
    "app/unit_tests/foo.py",
    "app/integration_test/foo.py",
    "app/__tests__/a.js",
    "app/a.test.js",
    "app/a.spec.ts",
    "app/test_x.pyi",
    "app/test_x.pyw",
    "app/test_x.py.orig",
    "app/fixtures/x.py",
    "Dockerfile-dev",
    "Dockerfile_dev",
    "dev.docker-compose.yml",
    "podman-compose.yml",
    "compose.json",
    "docker-compose.json",
    "docker-bake.hcl",
    "docker-bake.json",
    ".env-dev",
    ".env_dev",
    ".envrc.local",
    ".flaskenv",
    "env.sh",
    ".profile",
    ".bashrc",
    ".devcontainer.json",
    ".idea/workspace.xml",
    ".tool-versions",
    ".nvmrc",
    ".node-version",
    "runtime.txt",
    "requirements.in",
    "dev-requirements.txt",
    "requirements-dev.in",
    "reqs.txt",
    "Cargo.toml",
    "Gemfile",
    "go.mod",
    "bun.lockb",
    "composer.json",
    "environment.yml",
    "conda.yaml",
    "hatch.toml",
    "pdm.toml",
    "uv.toml",
    "pip.ini",
    ".pydistutils.cfg",
    ".netrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".githooks/pre-commit",
    ".husky/pre-commit",
    ".mailmap",
    "CODEOWNERS",
    "docs/CODEOWNERS",
    ".semgrep/rules.yml",
    "trivy.yml",
    ".trivy.yaml",
    ".bandit",
    "bandit.yaml",
    ".snyk",
    ".secrets.baseline",
    "sonar-project.properties",
    "ſecurity_tests/x.py",
    "app/teſts/x.py",
    "app/ｔests/x.py",
    "app/test_x.ｐy",
    "Ｄockerfile",
    "app/tests./x.py",
    "app/tests /x.py",
    "app/test_x.py.",
    ".travis.yml.",
    ".travis.yml~",
    ".travis.yml.bak",
]

# 探りのうち、修正前から拒否していたもの（修正後も拒否のまま。規則を緩めていないことの確認）
PROBE_PREVIOUSLY_REJECTED = [
    ".travis.yml",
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
    ".gitlab-ci.yaml",
    ".tekton/pipeline.yaml",
    ".semaphore/semaphore.yml",
    "azure-pipelines.yaml",
    "Containerfile",
    "Dockerfile.dev",
    "app.Dockerfile",
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.override.yml",
    "GNUmakefile",
    "noxfile.py",
    ".envrc",
    ".env.local",
    ".npmrc",
    ".pypirc",
    "pip.conf",
    ".vscode/settings.json",
    ".devcontainer/devcontainer.json",
    ".gitattributes",
    ".gitmodules",
    "requirements-dev.txt",
    "requirements/base.txt",
    "constraints.txt",
    "Pipfile",
    "pnpm-lock.yaml",
    "go.sum",
    "app/tests/test_x.py",
    "src/tests/test_x.py",
    "app/test_x.py",
    "testing/test_x.py",
    "Jenkinsfile",
    "ci/Jenkinsfile",
    "app/Jenkinsfile",
    ".github/actions/x/action.yml",
    ".gitlab/ci.yml",
    ".circleci/config.yml",
    ".buildkite/pipeline.yml",
    "bitbucket-pipelines.yaml",
    ".github/dependabot.yml",
    "makefile",
    "app/Makefile",
    "sub/GNUmakefile",
    "tox.ini",
    "pytest.ini",
    "app/pytest.ini",
    "app/tox.ini",
    "setup.cfg",
    "app/setup.cfg",
    "pyproject.toml",
    "app/pyproject.toml",
    "conftest.py",
    "app/conftest.py",
    "app/pkg/conftest.py",
    "app/noxfile.py",
    ".coveragerc",
    "app/.coveragerc",
    "testing/conftest.py",
    "testing/x_test.py",
    "app/Test_X.py",
    "app/TEST_X.PY",
    "app/x_TEST.py",
    "app/tests.py",
    "app/test.py",
    "app/x_tests.py",
    "app/test_.py",
    "fixtures/x.py",
    "Dockerfile",
    "dockerfile",
    "dev.Dockerfile",
    "Dockerfile.",
    "app/dockerfile",
    "docker/Dockerfile",
    "Containerfile.ci",
    "compose.override.yaml",
    "compose-dev.yml",
    "docker-compose-dev.yml",
    "docker-compose.prod.yml",
    ".env",
    "app/.env",
    "app/.env.production",
    ".env.example",
    ".devcontainer/Dockerfile",
    ".vscode/tasks.json",
    ".python-version",
    "app/.python-version",
    "requirements.txt",
    "requirements_dev.txt",
    "Requirements.txt",
    "constraints-dev.txt",
    "requirements/dev.in",
    "Pipfile.lock",
    "poetry.lock",
    "uv.lock",
    "pdm.lock",
    "Cargo.lock",
    "Gemfile.lock",
    "package.json",
    "app/package.json",
    "yarn.lock",
    "setup.py",
    "app/setup.py",
    ".pip/pip.conf",
    "pip/pip.conf",
    ".git/config",
    "app/.git/hooks/pre-commit",
    ".gitignore",
    "app/.gitignore",
    ".github/CODEOWNERS",
    "sitecustomize.py",
    "usercustomize.py",
    "x.pth",
    "app/x.PTH",
    "pprint.py",
    "json/__init__.py",
    "site.py",
    ".semgrepignore",
    "app/.semgrepignore",
    ".semgrep.yml",
    ".gitleaks.toml",
    ".gitleaksignore",
    ".trivyignore",
    "trivy.yaml",
    "Tests/test_x.py",
    "app/TESTS/x.py",
    "app/Test/x.py",
    "DOCKERFILE",
    ".TRAVIS.YML",
    ".travis.YAML",
]


@pytest.mark.parametrize("path", R4_N1)
def test_r4_n1_paths_are_rejected(path: str) -> None:
    _assert_rejected(path)


@pytest.mark.parametrize("path", R4_N4)
def test_r4_n4_paths_are_rejected(path: str) -> None:
    _assert_rejected(path)


@pytest.mark.parametrize("path", PROBE_PREVIOUSLY_ACCEPTED)
def test_probe_paths_that_were_accepted_are_now_rejected(path: str) -> None:
    _assert_rejected(path)


@pytest.mark.parametrize("path", PROBE_PREVIOUSLY_REJECTED)
def test_probe_paths_that_were_rejected_stay_rejected(path: str) -> None:
    _assert_rejected(path)


# 変形: 大文字・小文字・混在（大文字小文字を区別しないファイルシステムでは同じファイル）
@pytest.mark.parametrize("path", R4_N1 + R4_N4 + PROBE_PREVIOUSLY_ACCEPTED)
@pytest.mark.parametrize("how", ["upper", "swapcase", "title"])
def test_case_variants_are_rejected(path: str, how: str) -> None:
    _assert_rejected(getattr(path, how)())


# 変形: 入れ子（CI・フック・コンテナ・依存の定義は木のどこにあっても拒否する）
NESTED_BASES = [
    "services/api/",
    "a/b/c/",
    "Docs/",
]
NESTABLE = [p for p in R4_N1 + R4_N4 if not p.startswith(("app/", "ſ"))]


@pytest.mark.parametrize("path", NESTABLE)
@pytest.mark.parametrize("base", NESTED_BASES)
def test_nested_variants_are_rejected(path: str, base: str) -> None:
    _assert_rejected(base + path)


# 変形: 区切り（`.`・`-`・`_`）と前後の語。名前の形の家族ごと拒否する
@pytest.mark.parametrize(
    "path",
    [
        f"{prefix}{stem}{sep}{suffix}"
        for stem in ("Dockerfile", "Containerfile", "Jenkinsfile", "Makefile", "Gemfile")
        for sep in (".", "-", "_")
        for prefix, suffix in (("", "dev"), ("", "ci"), ("dev-", "x"), ("", "release.groovy"))
    ]
    + [
        f"{prefix}{stem}{tail}.{ext}"
        for stem in ("requirements", "constraints")
        for prefix in ("", "dev-", "dev_", "test.")
        for tail in ("", "-dev", "_dev", ".dev", "/base")
        for ext in ("txt", "in", "TXT", "In")
    ]
    + [
        f"{d}/{name}"
        for d in (
            ".husky",
            ".githooks",
            "githooks",
            "git-hooks",
            ".git/hooks",
            "jenkins",
            ".jenkins",
        )
        for name in ("pre-commit", "pre-push", "commit-msg", "pre-commit.py", "Jenkinsfile")
    ]
    + [
        f"{d}{name}.{ext}"
        for d in ("", "sub/", ".github/actions/x/", "tools/ci/")
        for name in ("action", "Action", "ACTION")
        for ext in ("yml", "yaml", "YML")
    ]
    + [
        f".gitlab-ci{tail}"
        for tail in ("/x.yml", "/deploy.yaml", ".yml", ".yaml", "-x.yml", "/sub/x.yml", ".d/x.yml")
    ],
)
def test_separator_and_family_variants_are_rejected(path: str) -> None:
    _assert_rejected(path)


# 環境・依存・ビルド・静的検査の設定（拡張子のないもの・設定の拡張子のもの）
@pytest.mark.parametrize(
    "path",
    [
        "app/.env.dev",
        "app/dev.env",
        "app/.envrc",
        "app/.flaskenv",
        "app/settings.env",
        "codecov.yaml",
        "app/codecov.yml",
        "setup.cfg",
        "tox.ini",
        "noxfile.py",
        "app/Makefile",
        "lib/rules.mk",
        "Cargo.toml",
        "app/Gemfile",
        "Gemfile.lock",
        "package.json",
        "web/package-lock.json",
        "go.mod",
        "svc/go.mod",
        "pyproject.toml",
        "app/mypy.ini",
        ".pylintrc",
        "pylintrc",
        ".editorconfig",
        "lefthook.yml",
        ".lefthook.yml",
        "CMakeLists.txt",
        "meson.build",
        "SConstruct",
        "build.sh",
        "scripts/deploy.sh",
        "scripts/run.ps1",
        "scripts/run.bat",
        "app/settings.yaml",
        "app/config.json",
        "app/settings.toml",
        "app/app.ini",
        "app/app.cfg",
        # テキストの依存の一覧・pytest が既定で集める doctest（test*.txt）・ビルドと実行環境の定義
        "app/base-requirements.txt",
        "requirements/prod.txt",
        "deps/test-constraints.txt",
        "reqs.txt",
        "dev-reqs.txt",
        "app/test_api.txt",
        "docs/testing.txt",
        "runtime.txt",
        "CMakeLists.txt",
    ],
)
def test_environment_build_and_tool_config_are_rejected(path: str) -> None:
    _assert_rejected(path)


# 許可の一覧の中の拡張子でも、ツールが規約で実行する・テストとして集める Python のファイルは拒否する
@pytest.mark.parametrize(
    "path",
    [
        "fabfile.py",
        "app/fabfile.py",
        "dodo.py",
        "pavement.py",
        "hatch_build.py",
        "gunicorn.conf.py",
        "deploy/gunicorn.conf.py",
        "docs/conf.py",
        "doc/conf.py",
        "app/test_x.pyi",
        "app/tests_x.py",
        "app/x_spec.py",
        "app/conftest.pyi",
        "app/__tests__/x.py",
        "app/spec/x.py",
        "app/specs/x.py",
        "app/testcases/x.py",
        "app/testsuite/x.py",
        "app/unit_tests/x.py",
        "app/integration-tests/x.py",
        "app/my_test_utils/x.py",
        "app/test-data/x.py",
        "app/fixtures/x.py",
        "app/Fixtures/x.py",
        # 隠しディレクトリ・隠しファイル（ツールの設定の置き場）
        ".hidden/x.py",
        "app/.hidden/x.py",
        "app/.x.py",
        ".py",
        ".claude/commands/x.md",
        ".cursor/rules/x.md",
        # AI のエージェントへの指示のファイル（開発者の端末で自動で読まれる）
        "AGENTS.md",
        "app/AGENTS.md",
        "CLAUDE.md",
        "CLAUDE.local.md",
        "GEMINI.md",
    ],
)
def test_conventional_tooling_and_test_files_with_source_extensions_are_rejected(
    path: str,
) -> None:
    _assert_rejected(path)


# 普通のソースのファイルは従来どおり受け付ける（探りの対照と、既存の試験の対照）
@pytest.mark.parametrize(
    "path",
    [
        "app/views.py",
        "src/pkg/mod.py",
        "app/x.py",
        "app/tasks.py",
        "app/models/user.py",
        "app/__init__.py",
        "app/__main__.py",
        "app/types.pyi",
        "app/contest.py",
        "app/latest.py",
        "app/testimonials.py",
        "src/attestation.py",
        "src/TestUtils.py",
        "lib/protest/views.py",
        "app/dockerfile_utils.py",
        "app/compose_mail.py",
        "app/environment.py",
        "app/requirements.py",
        "app/actions.py",
        "app/hooks/user.py",
        "README.md",
        "docs/index.md",
        "docs/compose.md",
        "app/templates/index.html",
        "app/templates/test_page.html",
        "app/templates/base.htm",
        "app/templates/mail.jinja",
        "app/templates/mail.jinja2",
        "lib/core.txt",
        "email/templates/welcome.txt",
        "docs/notes.txt",
        "App/Views.PY",
    ],
)
def test_ordinary_source_files_are_accepted(path: str) -> None:
    assert not patching._is_forbidden(path), path
    assert validate_patch(_diff(path)).files == (path,)


def test_disallowed_kind_hidden_among_a_real_fix_is_rejected() -> None:
    """R4-N1 の筋書き: 本物の 1 行の修正に、CI の定義の変更を混ぜる。"""

    for other in ("jenkins/Jenkinsfile.release", ".gitlab-ci/deploy.yml", "action.yml"):
        with pytest.raises(PatchRejected) as e:
            validate_patch(_diff("app/views.py") + _diff(other))
        assert e.value.code == "forbidden_path", other


@pytest.mark.parametrize("path", ["Jenkinsfile.release", "go.mod", ".husky/pre-commit", "x.yml"])
def test_parse_patch_also_rejects_disallowed_kinds(path: str) -> None:
    """適用器・行の対応が使う解析も、許可の一覧の外を拒否する（検証と同じ判定）。"""

    with pytest.raises(PatchRejected) as e:
        patching.parse_patch(_diff(path))
    assert e.value.code == "forbidden_path"


def test_allowed_extensions_are_source_kinds_only() -> None:
    """許可の一覧は小文字で、設定・依存・ビルド・スクリプトの拡張子を含まない。

    `txt` は含む（既存の試験が `lib/core.txt` 等を普通のファイルとして求める）。
    依存の一覧・doctest の `.txt` は名前の形で拒否する
    （`test_environment_build_and_tool_config_are_rejected`）。
    """

    allowed = patching.ALLOWED_SOURCE_EXTENSIONS
    assert all(e == e.lower() and "." not in e for e in allowed)
    for ext in (
        "yml",
        "yaml",
        "json",
        "toml",
        "ini",
        "cfg",
        "conf",
        "in",
        "lock",
        "sh",
        "bash",
        "ps1",
        "bat",
        "cmd",
        "mk",
        "groovy",
        "gradle",
        "hcl",
        "jsonnet",
        "star",
        "env",
        "pth",
        "xml",
        "properties",
        "js",
        "ts",
        "mjs",
        "cjs",
        "pyw",
        "pyc",
        "",
    ):
        assert ext not in allowed, ext


# AL-120 再々レビュー（2026-12-03）の N1・N2（low）: 規約で実行・読み込みされる名前の漏れと、
# パッケージのメタデータ（`*.egg-info/entry_points.txt` に `[pytest11]` を足すと pytest が
# プラグインとして読み込む）
RRR_N1_N2 = [
    "toxfile.py",
    "app/toxfile.py",
    "tasks.py",
    "Tasks.py",
    "docs/source/conf.py",
    "doc/src/conf.py",
    "Docs/Source/conf.py",
    "hooks/pre_gen_project.py",
    "hooks/post_gen_project.py",
    "hooks/pre_prompt.py",
    "{{cookiecutter.name}}/hooks/post_gen_project.py",
    "packages.txt",
    "apt.txt",
    "bindep.txt",
    "binder/apt.txt",
    "AGENT.md",
    "app/agent.md",
    "app.egg-info/entry_points.txt",
    "src/app.egg-info/entry_points.txt",
    "app.egg-info/top_level.txt",
    "app-1.0.dist-info/entry_points.txt",
    "app-1.0.dist-info/METADATA.txt",
    "lib/entry_points.txt",
]


@pytest.mark.parametrize("path", RRR_N1_N2)
def test_rereview2_conventional_names_and_package_metadata_are_rejected(path: str) -> None:
    _assert_rejected(path)
    with pytest.raises(PatchRejected) as e:
        patching.parse_patch(_diff(path))
    assert e.value.code == "forbidden_path"


@pytest.mark.parametrize(
    "path",
    [
        # Celery・Django の `tasks.py` はアプリの普通のモジュール（invoke が読むのは直下だけ）
        "app/tasks.py",
        "proj/orders/tasks.py",
        # 文書の外の `conf.py`・`hooks/` の普通のモジュール
        "app/conf.py",
        "app/hooks/post_save.py",
        "docs/source/index.md",
        "app/packages_view.py",
    ],
)
def test_rereview2_ordinary_lookalikes_stay_accepted(path: str) -> None:
    assert not patching._is_forbidden(path), path
    assert validate_patch(_diff(path)).files == (path,)
