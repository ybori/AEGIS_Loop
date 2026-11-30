"""AL-038: 厳密な差分適用器。git の生成した差分と同じ結果になり、不一致は拒否する。"""

import subprocess
from pathlib import Path

import pytest

from aegis_core.applier import ApplyError, apply_patch
from aegis_core.patching import PatchRejected
from tests.repo_support import GIT_ENV

pytestmark = pytest.mark.safety


def _git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(  # noqa: S603
        ["git", *(["-C", str(cwd)] if cwd else []), *args],  # noqa: S607
        check=True,
        env=GIT_ENV,
        capture_output=True,
        text=True,
    ).stdout


def _git_diff(tmp: Path, path: str, before: str, after: str) -> str:
    """実際の git に差分を作らせる（適用器を git の出力で検証するため）。"""
    repo = tmp / "g"
    (repo / path).parent.mkdir(parents=True, exist_ok=True)
    _git("init", "-q", str(repo))
    (repo / path).write_text(before)
    _git("add", "-A", cwd=repo)
    _git("commit", "-q", "-m", "b", cwd=repo)
    (repo / path).write_text(after)
    return _git("diff", cwd=repo)


CASES = [
    ("simple", "a\nb\nc\n", "a\nB\nc\n"),
    ("insert", "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n", "1\n2\nnew\n3\n4\n5\n6\n7\n8\n9\n10\n"),
    (
        "two_hunks",
        "".join(f"l{i}\n" for i in range(30)),
        "".join(("X\n" if i in (2, 25) else f"l{i}\n") for i in range(30)),
    ),
    ("delete_line", "a\nb\nc\nd\n", "a\nc\nd\n"),
    ("no_newline_end", "a\nb", "a\nc"),
    ("add_newline_end", "a\nb", "a\nb\n"),
]


@pytest.mark.parametrize(("name", "before", "after"), CASES)
def test_matches_git(tmp_path: Path, name: str, before: str, after: str) -> None:
    diff = _git_diff(tmp_path, "app/m.py", before, after)
    snap = tmp_path / "snap" / "app"
    snap.mkdir(parents=True)
    (snap / "m.py").write_text(before)
    changed = apply_patch(tmp_path / "snap", diff)
    assert changed == ["app/m.py"]
    assert (snap / "m.py").read_text() == after, name


def test_context_mismatch_rejected(tmp_path: Path) -> None:
    diff = _git_diff(tmp_path, "app/m.py", "a\nb\nc\n", "a\nB\nc\n")
    snap = tmp_path / "snap" / "app"
    snap.mkdir(parents=True)
    (snap / "m.py").write_text("a\nDIFFERENT\nc\n")
    with pytest.raises(ApplyError) as ei:
        apply_patch(tmp_path / "snap", diff)
    assert ei.value.code == "context_mismatch"
    assert (snap / "m.py").read_text() == "a\nDIFFERENT\nc\n"  # 変更されていない


def test_atomic_when_second_file_fails(tmp_path: Path) -> None:
    snap = tmp_path / "snap" / "app"
    snap.mkdir(parents=True)
    (snap / "a.py").write_text("x\n")
    (snap / "b.py").write_text("y\n")
    diff = (
        "diff --git a/app/a.py b/app/a.py\n--- a/app/a.py\n+++ b/app/a.py\n@@ -1 +1 @@\n-x\n+X\n"
        "diff --git a/app/b.py b/app/b.py\n--- a/app/b.py\n+++ b/app/b.py\n"
        "@@ -1 +1 @@\n-WRONG\n+Y\n"
    )
    with pytest.raises(ApplyError):
        apply_patch(tmp_path / "snap", diff)
    assert (snap / "a.py").read_text() == "x\n"  # 1 件目も書かれていない


def test_forbidden_path_rejected_before_apply(tmp_path: Path) -> None:
    (tmp_path / "snap" / "tests").mkdir(parents=True)
    (tmp_path / "snap" / "tests" / "t.py").write_text("x\n")
    diff = (
        "diff --git a/tests/t.py b/tests/t.py\n--- a/tests/t.py\n+++ b/tests/t.py\n"
        "@@ -1 +1 @@\n-x\n+y\n"
    )
    with pytest.raises(PatchRejected):
        apply_patch(tmp_path / "snap", diff)


def test_symlink_target_rejected(tmp_path: Path) -> None:
    snap = tmp_path / "snap" / "app"
    snap.mkdir(parents=True)
    outside = tmp_path / "outside.py"
    outside.write_text("x\n")
    (snap / "m.py").symlink_to(outside)
    diff = "diff --git a/app/m.py b/app/m.py\n--- a/app/m.py\n+++ b/app/m.py\n@@ -1 +1 @@\n-x\n+y\n"
    with pytest.raises(ApplyError) as ei:
        apply_patch(tmp_path / "snap", diff)
    assert ei.value.code == "symlink_target"
    assert outside.read_text() == "x\n"


def test_missing_file_rejected(tmp_path: Path) -> None:
    (tmp_path / "snap").mkdir()
    diff = (
        "diff --git a/app/none.py b/app/none.py\n--- a/app/none.py\n+++ b/app/none.py\n"
        "@@ -1 +1 @@\n-x\n+y\n"
    )
    with pytest.raises(ApplyError) as ei:
        apply_patch(tmp_path / "snap", diff)
    assert ei.value.code == "missing_file"


@pytest.mark.parametrize("seed", range(25))
def test_line_map_matches_git_diff(tmp_path: Path, seed: int) -> None:
    """適用後→適用前の行対応: 対応行は同じ内容、単調増加、追加行だけが None。"""
    import random

    from aegis_core.applier import line_maps

    rng = random.Random(seed)  # noqa: S311 - テスト用の決定的な乱数
    before = [f"line{i}" for i in range(rng.randint(5, 60))]
    after = list(before)
    for _ in range(rng.randint(1, 6)):
        op = rng.choice(["ins", "del", "mod"])
        i = rng.randrange(len(after) + (op == "ins"))
        if op == "ins":
            after.insert(i, f"new{rng.random()}")
        elif op == "del" and len(after) > 1 and i < len(after):
            del after[i]
        elif i < len(after):
            after[i] = f"mod{rng.random()}"
    if after == before:
        after.append("tail")
    diff = _git_diff(tmp_path, "app/m.py", "\n".join(before) + "\n", "\n".join(after) + "\n")
    lm = line_maps(diff)["app/m.py"]
    mapped = [lm.to_old(n) for n in range(1, len(after) + 1)]
    olds = [o for o in mapped if o is not None]
    assert olds == sorted(set(olds))
    for n, o in enumerate(mapped, start=1):
        if o is not None:
            assert after[n - 1] == before[o - 1]
    added = sum(1 for ln in diff.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
    assert mapped.count(None) == added
    # ハンク外の行（ファイル末尾より後ろ）も差分の行数差で対応する
    assert lm.to_old(len(after) + 10) == len(before) + 10
