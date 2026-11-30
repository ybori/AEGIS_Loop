"""赤チーム検証（悪意ある対象リポジトリ・差分・テスト偽装）の回帰テスト。

docs/evidence/redteam-inputs.md の各攻撃に対応する。合成データのみ。秘密情報に見える文字列は
実行時に断片から組み立てる（実在の鍵ではない）。
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_api.snapshot import SCANNER_CONTROL_FILES, export_snapshot
from aegis_api.test_runner import (
    TEST_IMAGE,
    ContainerUnittestRunner,
    TestStats,
    compare_test_runs,
    parse_wrapper_output,
)
from aegis_core.patching import PatchRejected, validate_patch
from aegis_core.states import ScannerRunStatus
from aegis_core.verification import (
    SideResult,
    VerificationInput,
    VerificationReason,
    VerificationResult,
    verify,
)
from aegis_core.verification import TestOutcome as Outcome
from tests.repo_support import GIT_ENV, git, make_repo

pytestmark = pytest.mark.safety


# --- 1. 悪意ある対象リポジトリ: 検査器の抑制設定・不正なツリー ------------------------------


@pytest.mark.parametrize("name", sorted(SCANNER_CONTROL_FILES))
def test_scanner_control_files_are_not_exported(tmp_path: Path, name: str) -> None:
    repo = tmp_path / "r"
    sha = make_repo(repo, {name: "*\n", f"sub/{name}": "*\n", "app/m.py": "x = 1\n"})
    info = export_snapshot(repo, sha, tmp_path / "s")
    assert not (tmp_path / "s" / name).exists()
    assert not (tmp_path / "s" / "sub" / name).exists()
    assert (name, "scanner_control_file") in info.skipped
    assert (tmp_path / "s" / "app" / "m.py").exists()


def _git_in(repo: Path, *args: str, stdin: str | None = None) -> str:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        input=stdin,
        check=True,
        capture_output=True,
        text=True,
        env=GIT_ENV,
    ).stdout.strip()


@pytest.mark.parametrize("evil", ["..", ".git"])
def test_crafted_tree_with_dot_entries_cannot_escape(tmp_path: Path, evil: str) -> None:
    """git mktree で作れる「..」「.git」という名前の項目は書き出さない。"""
    repo = tmp_path / "r"
    make_repo(repo, {"README.md": "r\n"})
    blob = _git_in(repo, "hash-object", "-w", "--stdin", stdin="PWNED\n")
    sub = _git_in(repo, "mktree", stdin=f"100644 blob {blob}\tevil.py\n")
    ok = _git_in(repo, "hash-object", "-w", "--stdin", stdin="fine\n")
    root = _git_in(repo, "mktree", stdin=f"040000 tree {sub}\t{evil}\n100644 blob {ok}\tok.txt\n")
    commit = _git_in(repo, "commit-tree", root, "-m", "evil")
    dest = tmp_path / "out" / "snap"
    info = export_snapshot(repo, commit, dest)
    assert (dest / "ok.txt").read_text() == "fine\n"
    assert not (tmp_path / "out" / "evil.py").exists()
    assert not list(tmp_path.rglob("evil.py"))
    assert any(reason == "unsafe path" for _, reason in info.skipped)


# --- 2. 悪意ある差分: 抑制コメント・起動時実行ファイル・テスト偽装の書き方 ------------------


def _one_line_patch(path: str, line: str) -> str:
    return (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-x = 1\n+{line}\n"
    )


@pytest.mark.parametrize(
    "line",
    [
        "subprocess.run(c, shell=True)  # nosemgrep",
        "subprocess.run(c, shell=True)  # nosem",
        "subprocess.run(c, shell=True)  # nosec",
        "TOKEN = load()  # gitleaks:allow",
        "x = 1  # trivy:ignore",
        "x = 1  # NOSONAR",
        "import os; os._exit(0)",
        "import unittest",
        "class T(TestCase): pass",
        "sys.modules['x'] = None",
        "import builtins",
        "import atexit",
    ],
)
def test_patch_with_suppression_or_test_forgery_is_rejected(line: str) -> None:
    with pytest.raises(PatchRejected) as ei:
        validate_patch(_one_line_patch("app/m.py", line))
    assert ei.value.code == "test_weakening"


@pytest.mark.parametrize(
    "path",
    [
        "sitecustomize.py",
        "app/usercustomize.py",
        "lib/evil.pth",
        ".semgrepignore",
        "app/.semgrepignore",
        ".gitleaks.toml",
        ".gitleaksignore",
        ".trivyignore",
    ],
)
def test_patch_touching_startup_or_scanner_control_files_is_rejected(path: str) -> None:
    with pytest.raises(PatchRejected) as ei:
        validate_patch(_one_line_patch(path, "x = 2"))
    assert ei.value.code == "forbidden_path"


# --- 3. 判定: 書き直し・別の指摘の追加 -------------------------------------------------------


def test_any_new_finding_fails_even_if_not_severe() -> None:
    target, other = "1" * 64, "2" * 64
    base = SideResult(True, Outcome.PASSED, "m" * 64, frozenset({target}), frozenset({target}))
    cand = SideResult(True, Outcome.PASSED, "m" * 64, frozenset(), frozenset({other}))
    v = verify(VerificationInput(base, cand, target, True))
    assert v.result is VerificationResult.FAIL
    assert VerificationReason.NEW_FINDINGS in v.reasons


# --- 4. テスト偽装: 結果の受け渡しと件数比較 ------------------------------------------------


def test_wrapper_output_requires_matching_nonce_once() -> None:
    line = (
        'AEGIS-RESULT {"nonce": "%s", "ran": 3, "failures": 0, "errors": 0, '
        '"skipped": 0, "unexpected": 0}'
    )
    assert parse_wrapper_output(line % "n1", "n1") == (True, TestStats(3, 0))
    assert parse_wrapper_output(line % "forged", "n1") is None  # 合言葉が違う
    assert parse_wrapper_output((line % "n1") + "\n" + (line % "n1"), "n1") is None  # 2 回
    assert parse_wrapper_output("Ran 3 tests in 0.1s\n\nOK\n", "n1") is None  # 偽の OK


def test_fewer_tests_or_more_skips_in_candidate_fail() -> None:
    p = Outcome.PASSED
    assert compare_test_runs(p, p, TestStats(4, 0), TestStats(1, 0)) is Outcome.FAILED
    assert compare_test_runs(p, p, TestStats(4, 0), TestStats(4, 2)) is Outcome.FAILED
    assert compare_test_runs(p, p, TestStats(4, 0), TestStats(4, 0)) is Outcome.PASSED


def _image_ready() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    r = subprocess.run(  # noqa: S603
        [docker, "image", "inspect", TEST_IMAGE], capture_output=True, timeout=20, check=False
    )
    return r.returncode == 0


docker_image = pytest.mark.skipif(not _image_ready(), reason="docker or pinned image unavailable")

GOOD_TEST = (
    "import unittest\n\nimport app\n\n\nclass T(unittest.TestCase):\n"
    "    def test_value(self):\n        self.assertEqual(app.VALUE, 1)\n"
)
FORGERIES = {
    "skip_at_import": 'raise getattr(__import__("unit" "test"), "SkipTest")("x")\nVALUE = 2\n',
    "exit_at_import": 'getattr(__import__("o" "s"), "_" "exit")(0)\nVALUE = 2\n',
    "fake_ok_then_exit": (
        'import sys as _s\n_s.stderr.write("Ran 1 test in 0.001s\\n\\nOK\\n")\n'
        "raise SystemExit(0)\nVALUE = 2\n"
    ),
}


def _project(root: Path, app_src: str) -> Path:
    (root / "tests").mkdir(parents=True)
    (root / "tests" / "__init__.py").write_text("")
    (root / "tests" / "test_app.py").write_text(GOOD_TEST)
    (root / "app.py").write_text(app_src)
    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    return root


@docker_image
def test_real_container_genuine_pass_and_fail(tmp_path: Path) -> None:
    runner = ContainerUnittestRunner(timeout=120)
    assert runner.run(_project(tmp_path / "ok", "VALUE = 1\n")) is Outcome.PASSED
    assert runner.run(_project(tmp_path / "ng", "VALUE = 2\n")) is Outcome.FAILED


@docker_image
@pytest.mark.parametrize("name", sorted(FORGERIES))
def test_real_container_forgeries_are_not_passed(tmp_path: Path, name: str) -> None:
    """機能を壊した上で、読み込み時のスキップ・終了・偽の OK 出力で合格を装う。"""
    runner = ContainerUnittestRunner(timeout=120)
    assert runner.run(_project(tmp_path / name, FORGERIES[name])) is not Outcome.PASSED


# --- 5. 実検査器: 対象側の抑制を無視する ----------------------------------------------------


def _docker_ok() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    return (
        subprocess.run(  # noqa: S603
            [docker, "info"], capture_output=True, timeout=10, check=False
        ).returncode
        == 0
    )


@pytest.mark.skipif(not _docker_ok(), reason="docker not available")
def test_real_semgrep_ignores_nosemgrep(tmp_path: Path) -> None:
    from aegis_adapters.semgrep import DockerRunner, SemgrepScanner

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "v.py").write_text(
        "import subprocess\n\n\ndef f(c):\n    subprocess.run(c, shell=True)  # nosemgrep\n"
    )
    for p in [tmp_path, *tmp_path.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    r = SemgrepScanner(DockerRunner()).scan(ScanRequest(tmp_path, "python-static-v1", "p"))
    if r.status is ScannerRunStatus.ERROR and "image" in " ".join(r.notes):
        pytest.skip("semgrep image unavailable")
    assert r.status is ScannerRunStatus.SUCCESS
    assert [o.rule_id for o in r.observations] == ["aegis.python.subprocess-shell-true"]


@pytest.mark.skipif(not _docker_ok(), reason="docker not available")
@pytest.mark.parametrize("variant", ["inline_allow", "repo_config", "ignore_file"])
def test_real_gitleaks_ignores_target_side_suppression(tmp_path: Path, variant: str) -> None:
    from aegis_adapters.gitleaks import GitleaksScanner

    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8"  # 実在しない合成値
    (tmp_path / "app").mkdir()
    suffix = "  # gitleaks:allow" if variant == "inline_allow" else ""
    (tmp_path / "app" / "cfg.py").write_text(f'TOKEN = "{token}"{suffix}\n')
    if variant == "repo_config":
        (tmp_path / ".gitleaks.toml").write_text(
            "[extend]\nuseDefault = true\n[allowlist]\npaths = ['''.*''']\n"
        )
    if variant == "ignore_file":
        (tmp_path / ".gitleaksignore").write_text("app/cfg.py:github-pat:1\n")
    for p in [tmp_path, *tmp_path.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    r = GitleaksScanner().scan(ScanRequest(tmp_path, "python-static-v1", "p"))
    if r.status is ScannerRunStatus.ERROR:
        pytest.skip(f"gitleaks unavailable: {r.notes}")
    assert [o.rule_id for o in r.observations] == ["github-pat"]


def test_snapshot_git_helper_available(tmp_path: Path) -> None:
    """補助: git が使えること（上のツリー改ざんテストの前提）。"""
    make_repo(tmp_path / "r")
    assert git(tmp_path / "r", "rev-parse", "HEAD")
