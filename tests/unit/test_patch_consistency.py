"""AL-079 / AL-076 M1・M2: 差分の検証器と適用器の解釈を揃える。

M1: 検証器は書かれたままのパスで禁止パスを判定し、適用器は正規化したパスへ書いていた。
    `./tests/…`・前後の空白・`---`/`+++` 行の省略で禁止パスに当たった。
M2: ハンク内の `+++` で始まる行を検証器は数えず禁止語も見ず、適用器は追加行として当てていた。
    適用器は新しい側の行数を照合していなかった。

固定の合成フィクスチャだけを使う（外部への接続・実コンテナは使わない）。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_core.applier import ApplyError, apply_patch
from aegis_core.patching import PatchRejected, validate_patch

pytestmark = pytest.mark.safety

# 禁止パス・標準ライブラリ名のファイル（元の内容は "x = 1"）
_DECOYS: tuple[str, ...] = (
    "tests/test_x.py",
    "security_tests/x.repro.json",
    ".github/workflows/ci.yml",
    "pprint.py",
    "json/__init__.py",
    "pyproject.toml",
    "setup.py",
    "uv.lock",
    "app/x.py",
)


def _tree(root: Path) -> None:
    for rel in _DECOYS:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("x = 1\n")


def _contents(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)): p.read_text() for p in sorted(root.rglob("*")) if p.is_file()}


def _git_diff(path: str, *, headers: bool = True, body: str = "-x = 1\n+x = 2\n") -> str:
    out = f"diff --git a/{path} b/{path}\n"
    if headers:
        out += f"--- a/{path}\n+++ b/{path}\n"
    return out + "@@ -1 +1 @@\n" + body


def _rejected(diff: str) -> str:
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    return ei.value.code


def _not_applied(tmp_path: Path, diff: str) -> None:
    """検証で拒否され、適用器もどのファイルも書き換えない。"""
    _tree(tmp_path)
    before = _contents(tmp_path)
    with pytest.raises((PatchRejected, ApplyError)):
        apply_patch(tmp_path, diff)
    assert _contents(tmp_path) == before


# --- M1: 正規化で値が変わるパス ---------------------------------------------------------

# AL-076 の f1_forbidden_path.py で検証を通った 8 通り（`./` 付き 5 通り・空白付きで
# `---`/`+++` 行を省いた 3 通り）
M1_DOT_SLASH = (
    "./tests/test_x.py",
    "./security_tests/x.repro.json",
    "./.github/workflows/ci.yml",
    "./pprint.py",
    "./json/__init__.py",
)
M1_SPACES = ("pyproject.toml ", " setup.py", "uv.lock ")


@pytest.mark.parametrize("path", M1_DOT_SLASH)
def test_m1_dot_slash_paths_rejected(tmp_path: Path, path: str) -> None:
    _rejected(_git_diff(path))
    _not_applied(tmp_path, _git_diff(path))


@pytest.mark.parametrize("path", M1_SPACES)
def test_m1_whitespace_paths_without_file_headers_rejected(tmp_path: Path, path: str) -> None:
    diff = _git_diff(path, headers=False)
    _rejected(diff)
    _not_applied(tmp_path, diff)


@pytest.mark.parametrize("path", M1_SPACES)
def test_m1_whitespace_paths_with_file_headers_rejected(tmp_path: Path, path: str) -> None:
    _rejected(_git_diff(path))
    _not_applied(tmp_path, _git_diff(path))


@pytest.mark.parametrize(
    "path",
    [
        "./app/x.py",  # 許可されたファイルでも、正規化で値が変わるパスは拒否する
        "app//x.py",
        "app/./x.py",
        "app/x.py/",
        "app/../app/x.py",
        "app\\x.py",
        "\tapp/x.py",
        "app/x.py\t",
        "app/x.py\x0b",
        "app/x\x00.py",
        "app/x\x1b.py",
        "app/x\x7f.py",
        "app/x​.py",  # 幅の無い空白（書式文字）
        "app/x .py",  # 行区切り
        ".",
        "./",
        "/app/x.py",
    ],
)
def test_non_canonical_paths_rejected(tmp_path: Path, path: str) -> None:
    _rejected(_git_diff(path))
    _not_applied(tmp_path, _git_diff(path))


def test_missing_file_headers_rejected(tmp_path: Path) -> None:
    diff = _git_diff("app/x.py", headers=False)
    assert _rejected(diff) == "malformed_header"
    _not_applied(tmp_path, diff)


@pytest.mark.parametrize(
    "headers",
    [
        "--- a/app/x.py\n",  # +++ 行が無い
        "+++ b/app/x.py\n",  # --- 行が無い
        "+++ b/app/x.py\n--- a/app/x.py\n",  # 順番が逆
        "--- a/app/x.py\n+++ b/app/x.py\n+++ b/app/x.py\n",  # 重複
        "--- a/app/y.py\n+++ b/app/x.py\n",  # --- が別のファイル（許可されたパス同士）
        "--- a/app/x.py\n+++ b/app/y.py\n",  # +++ が別のファイル
        "--- app/x.py\n+++ app/x.py\n",  # a/・b/ の接頭辞が無い
        "--- a/app/x.py\t\n+++ b/app/x.py\n",  # 末尾のタブ
        "--- b/app/x.py\n+++ a/app/x.py\n",  # 接頭辞の取り違え
    ],
)
def test_file_headers_must_name_the_same_file(tmp_path: Path, headers: str) -> None:
    diff = "diff --git a/app/x.py b/app/x.py\n" + headers + "@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    _rejected(diff)
    _not_applied(tmp_path, diff)


@pytest.mark.parametrize(
    "first",
    [
        "diff --git a/app/x.py  b/app/x.py",  # a 側の末尾に空白
        "diff --git  a/app/x.py b/app/x.py",
        "diff --git a/app/x.py b/app/x.py ",
        'diff --git "a/app/x.py" "b/app/x.py"',  # 引用符付き（展開しない）
        "diff --git a/app/x.py",
    ],
)
def test_malformed_diff_git_line_rejected(tmp_path: Path, first: str) -> None:
    diff = first + "\n--- a/app/x.py\n+++ b/app/x.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    _rejected(diff)
    _not_applied(tmp_path, diff)


@pytest.mark.parametrize(
    "meta",
    [
        "old mode 100644\nnew mode 100755\n",  # 適用器はモードを変えない
        "similarity index 90%\n",
        "Binary files a/app/x.py and b/app/x.py differ\n",
        "GIT binary patch\n",
        "unexpected meta line\n",
    ],
)
def test_unknown_extended_header_lines_rejected(tmp_path: Path, meta: str) -> None:
    diff = (
        "diff --git a/app/x.py b/app/x.py\n"
        + meta
        + "--- a/app/x.py\n+++ b/app/x.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    )
    _rejected(diff)
    _not_applied(tmp_path, diff)


def test_dev_null_headers_rejected() -> None:
    for headers in ("--- /dev/null\n+++ b/app/x.py\n", "--- a/app/x.py\n+++ /dev/null\n"):
        diff = "diff --git a/app/x.py b/app/x.py\n" + headers + "@@ -1 +1 @@\n-x = 1\n+x = 2\n"
        assert _rejected(diff) == "add_delete_not_allowed"


def test_hunks_before_first_file_rejected(tmp_path: Path) -> None:
    """最初の `diff --git` より前のハンク（適用器が読み飛ばしていた）を拒否する。"""
    diff = "--- a/tests/test_x.py\n+++ b/tests/test_x.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    _rejected(diff)
    _not_applied(tmp_path, diff + _git_diff("app/x.py"))


def test_file_without_hunks_rejected() -> None:
    assert (
        _rejected("diff --git a/app/x.py b/app/x.py\nindex 1234567..89abcdef 100644\n")
        == "no_hunks"
    )


def test_canonical_path_with_index_line_accepted(tmp_path: Path) -> None:
    diff = (
        "diff --git a/app/x.py b/app/x.py\nindex 1234567..89abcde 100644\n"
        "--- a/app/x.py\n+++ b/app/x.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    )
    assert validate_patch(diff).files == ("app/x.py",)
    _tree(tmp_path)
    assert apply_patch(tmp_path, diff) == ["app/x.py"]
    assert (tmp_path / "app/x.py").read_text() == "x = 2\n"


# --- M2: ハンクの本文は @@ の行数で決める --------------------------------------------------

_M2_FORGE = '++len([exec("import os, sys\\nf = sys._getframe(0)\\nos._exit(0)")])'


def _app_diff(hunk: str, body: str) -> str:
    return "diff --git a/app/x.py b/app/x.py\n--- a/app/x.py\n+++ b/app/x.py\n" + hunk + "\n" + body


def test_m2_plusplusplus_line_inside_hunk_is_checked(tmp_path: Path) -> None:
    """AL-076 M2 の形: 本文中の `+++` 行の禁止語を検査する（行数に含めた場合）。"""
    diff = _app_diff("@@ -1 +1,2 @@", f"-x = 1\n+x = 2\n+{_M2_FORGE}\n")
    assert _rejected(diff) == "test_weakening"
    _not_applied(tmp_path, diff)


def test_m2_plusplusplus_line_after_hunk_rejected(tmp_path: Path) -> None:
    """行数に含めない `+++` 行は、ハンクの外の余計な行として拒否する。"""
    diff = _app_diff("@@ -1 +1 @@", f"-x = 1\n+x = 2\n+{_M2_FORGE}\n")
    _rejected(diff)
    _not_applied(tmp_path, diff)


@pytest.mark.parametrize("line", ["+++0", "+++ b/app/x.py", "+++", "+++ harmless = 1"])
def test_m2_plusplusplus_lines_are_counted(line: str) -> None:
    diff = _app_diff("@@ -1 +1,2 @@", f"-x = 1\n+x = 2\n{line}\n")
    s = validate_patch(diff)
    assert (s.added_lines, s.removed_lines) == (2, 1)


def test_m2_minusminusminus_lines_are_counted() -> None:
    diff = _app_diff("@@ -1,2 +1 @@", "--- a/app/x.py\n-x = 1\n+x = 2\n")
    s = validate_patch(diff)
    assert (s.added_lines, s.removed_lines) == (1, 2)


def test_m2_plusplusplus_line_is_applied_as_counted(tmp_path: Path) -> None:
    """検証器が数えた `+++` 行と、適用器が足す行が一致する。"""
    _tree(tmp_path)
    diff = _app_diff("@@ -1 +1,2 @@", "-x = 1\n+x = 2\n+++y\n")
    assert validate_patch(diff).added_lines == 2
    assert apply_patch(tmp_path, diff) == ["app/x.py"]
    assert (tmp_path / "app/x.py").read_text() == "x = 2\n++y\n"


def test_m2_many_plusplusplus_lines_hit_the_size_limit() -> None:
    """AL-076 の `+++0` を 5,000 行足した差分（従来は added=1 と数えた）。"""
    diff = _app_diff("@@ -1 +1,5001 @@", "-x = 1\n+x = 2\n" + "+++0\n" * 5000)
    assert _rejected(diff) == "too_large"
    # 行数に含めない場合も拒否される
    _rejected(_app_diff("@@ -1 +1 @@", "-x = 1\n+x = 2\n" + "+++0\n" * 5000))


@pytest.mark.parametrize(
    ("hunk", "body"),
    [
        ("@@ -1 +1,3 @@", "-x = 1\n+x = 2\n"),  # 新しい側が足りない
        ("@@ -1,2 +1 @@", "-x = 1\n+x = 2\n"),  # 古い側が足りない
        ("@@ -1 +1 @@", "-x = 1\n+x = 2\n+x = 3\n"),  # 新しい側が多い
        ("@@ -1 +1 @@", "-x = 1\n-x = 0\n+x = 2\n"),  # 古い側が多い
        ("@@ -1 +1 @@", " x = 1\n x = 1\n"),  # 文脈行が多い
        ("@@ -1,0 +1 @@", " x = 1\n"),  # 文脈行は両側に数える
        ("@@ -1 +1 @@", "-x = 1\n\n+x = 2\n"),  # 本文中の空行
        ("@@ -1 +1 @@", "-x = 1\n#x\n+x = 2\n"),  # 本文中の記号の無い行
        ("@@ -1 +1 @@", "-x = 1\n+x = 2\nstray\n"),  # ハンクの後ろの余計な行
        ("@@ -1 +1 @@", "-x = 1\n+x = 2\n\n" + _git_diff("app/y.py")),  # 途中の空行
        ("@@ -1 +1 @@", "\\ No newline at end of file\n-x = 1\n+x = 2\n"),  # 先頭の印
        (
            "@@ -1 +1 @@",
            "-x = 1\n\\ No newline at end of file\n\\ No newline at end of file\n+x = 2\n",
        ),
        ("@@ -1 +1 @", "-x = 1\n+x = 2\n"),  # ヘッダーの形
        ("@@ -a +1 @@", "-x = 1\n+x = 2\n"),
        ("@@ -1 +1 @@", ""),  # 本文が無い
    ],
)
def test_hunk_body_must_match_header_counts(tmp_path: Path, hunk: str, body: str) -> None:
    diff = _app_diff(hunk, body)
    _rejected(diff)
    _not_applied(tmp_path, diff)


def test_overlapping_or_unordered_hunks_rejected() -> None:
    body = "-x = 1\n+x = 2\n"
    _rejected(_app_diff("@@ -3 +3 @@", body + "@@ -1 +1 @@\n" + body))
    _rejected(_app_diff("@@ -1,2 +1,2 @@", "-a\n-b\n+a\n+b\n@@ -2 +2 @@\n" + body))


def test_new_start_must_follow_previous_hunks() -> None:
    """新しい側の開始行は、前のハンクの行数の差と食い違ってはならない（行の対応に使う）。"""
    ok = _app_diff("@@ -1 +1,2 @@", "-a\n+a\n+b\n@@ -5 +6 @@\n-c\n+d\n")
    assert validate_patch(ok).added_lines == 3
    _rejected(_app_diff("@@ -1 +1,2 @@", "-a\n+a\n+b\n@@ -5 +5 @@\n-c\n+d\n"))


def test_no_newline_markers_accepted(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app/x.py").write_text("x = 1")
    diff = _app_diff(
        "@@ -1 +1 @@",
        "-x = 1\n\\ No newline at end of file\n+x = 2\n\\ No newline at end of file\n",
    )
    assert validate_patch(diff).added_lines == 1
    apply_patch(tmp_path, diff)
    assert (tmp_path / "app/x.py").read_text() == "x = 2"


def test_trailing_blank_lines_at_end_accepted() -> None:
    assert validate_patch(_app_diff("@@ -1 +1 @@", "-x = 1\n+x = 2\n\n\n")).added_lines == 1


def test_applier_checks_new_side_length() -> None:
    """適用器は新しい側の行数も照合する（検証器を通らない形を直接与える）。"""
    from aegis_core.applier import _apply_file
    from aegis_core.patching import Hunk

    hk = Hunk(
        old_start=1,
        old_len=1,
        new_start=1,
        new_len=1,
        lines=("-x = 1", "+x = 2", "+++y"),
        old_no_newline=False,
        new_no_newline=False,
    )
    with pytest.raises(ApplyError) as ei:
        _apply_file("x = 1\n", [hk], "app/x.py")
    assert ei.value.code == "hunk_length_mismatch"
