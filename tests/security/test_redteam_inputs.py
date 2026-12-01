"""赤チーム検証（悪意ある対象リポジトリ・差分・テスト偽装）の回帰テスト。

docs/evidence/redteam-inputs.md の各攻撃に対応する。合成データのみ。秘密情報に見える文字列は
実行時に断片から組み立てる（実在の鍵ではない）。
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from aegis_api.snapshot import SCANNER_CONTROL_FILES, export_snapshot
from aegis_api.test_runner import (
    TestStats,
    compare_test_runs,
    parse_wrapper_output,
)
from aegis_core.patching import PatchRejected, validate_patch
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


def test_snapshot_git_helper_available(tmp_path: Path) -> None:
    """補助: git が使えること（上のツリー改ざんテストの前提）。"""
    make_repo(tmp_path / "r")
    assert git(tmp_path / "r", "rev-parse", "HEAD")
