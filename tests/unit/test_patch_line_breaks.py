"""AL-084 / AL-082 F1・F3・I1・I3: 差分の行の定義・互換文字の禁止語・制御文字・空のファイル。

F1: 差分の行の中の単独の CR（`\\r`）を、検証器・適用器・`LineMap` は行の中の文字、
    Python と Bandit は改行として数えていた。コメント行に隠したコード・行数の上限の数え漏れ・
    行番号のずれ（verified の誤判定）・適用器による対象ファイルの改行の書き換え
    （ハンクの外のバイトの変更）が起きた。
F3: 禁止語を全角などの NFKC 互換文字で書くと検査を通り、Python は同じ識別子として実行した。
I1: 追加行に双方向制御文字・制御文字を書けた。
I3: 空のファイルへの正当な「改行なし」の追加を、適用器が拒否していた。

固定の合成フィクスチャだけを使う（外部への接続・実コンテナは使わない）。
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from aegis_core.applier import ApplyError, apply_patch, line_maps
from aegis_core.patching import PatchRejected, validate_patch
from tests.repo_support import GIT_ENV

pytestmark = pytest.mark.safety

# Python の `str.splitlines` が改行として扱う文字のうち、`\n`・`\r\n` 以外
# （差分の行の中では拒否する）
LINE_BREAKS = ("\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")


def _hdr(path: str = "app/x.py") -> str:
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"


def _code(diff: str) -> str:
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    return ei.value.code


def _tree(root: Path, files: dict[str, bytes]) -> None:
    for rel, data in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(data)


def _bytes(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()
    }


def _not_applied(root: Path, files: dict[str, bytes], diff: str) -> str:
    """適用器が拒否し、どのファイルのバイト列も変えない。拒否の code を返す。"""

    _tree(root, files)
    before = _bytes(root)
    with pytest.raises((PatchRejected, ApplyError)) as ei:
        apply_patch(root, diff)
    assert _bytes(root) == before
    return str(ei.value.code)  # type: ignore[union-attr]


def _applied(root: Path, rel: str, data: bytes, diff: str) -> bytes:
    _tree(root, {rel: data})
    assert apply_patch(root, diff) == [rel]
    return (root / rel).read_bytes()


# --- F1: 差分の行の中の改行文字 ------------------------------------------------------------


def _diff_with_break(kind: str, brk: str) -> tuple[bytes, str]:
    """(対象ファイル, 差分)。kind の行（追加・削除・文脈）に brk を含む。"""

    if kind == "added":
        return b"x = 1\n", _hdr() + f"@@ -1 +1,2 @@\n x = 1\n+# note{brk}y = 2\n"
    data = f"x = 1\ny = 2{brk}z\n".encode()
    if kind == "removed":
        return data, _hdr() + f"@@ -1,2 +1 @@\n x = 1\n-y = 2{brk}z\n"
    return data, _hdr() + f"@@ -1,2 +1,2 @@\n-x = 1\n+x = 3\n y = 2{brk}z\n"


@pytest.mark.parametrize("brk", LINE_BREAKS, ids=[f"U+{ord(c):04X}" for c in LINE_BREAKS])
@pytest.mark.parametrize("kind", ["added", "removed", "context"])
def test_line_break_inside_a_diff_line_is_rejected(tmp_path: Path, kind: str, brk: str) -> None:
    data, diff = _diff_with_break(kind, brk)
    assert _code(diff) == "line_break_in_line"
    _not_applied(tmp_path, {"app/x.py": data}, diff)
    # 差分全体を CRLF にしても同じ（CRLF → LF の正規化は残すが、単独の文字は残る）
    assert _code(diff.replace("\n", "\r\n")) == "line_break_in_line"


@pytest.mark.parametrize("brk", LINE_BREAKS, ids=[f"U+{ord(c):04X}" for c in LINE_BREAKS])
def test_line_break_in_hunk_header_is_rejected(brk: str) -> None:
    diff = _hdr() + f"@@ -1 +1 @@ def f():{brk}pass\n-x = 1\n+x = 2\n"
    assert _code(diff) == "line_break_in_line"


def test_line_break_after_crlf_normalisation_is_rejected() -> None:
    # `\r\r\n` は CRLF → LF の後も `\r` が残る
    assert _code(_hdr() + "@@ -1 +1 @@\r\n-x = 1\r\n+x = 2\r\r\n") == "line_break_in_line"
    # 差分の末尾の単独の CR
    assert _code(_hdr() + "@@ -1 +1 @@\n-x = 1\n+x = 2\r") == "line_break_in_line"


def test_al082_f1_hidden_code_after_comment_is_rejected(tmp_path: Path) -> None:
    """AL-082 の最小の再現: `# comment\\r` の後ろの文を Python は実行する。"""

    hidden = "# harmless comment\rimport os; print('HIDDEN')"
    diff = _hdr("app.py") + f"@@ -1 +1,2 @@\n x = 1\n+{hidden}\n"
    # Python は `\r` を改行とし、2 つ目の文を実行する（脅威の前提の確認。実行はしない）
    assert compile(hidden, "<f1>", "exec").co_names == ("os", "print")
    assert _code(diff) == "line_break_in_line"
    _not_applied(tmp_path, {"app.py": b"x = 1\n"}, diff)


def test_line_limit_counts_python_lines(tmp_path: Path) -> None:
    """`\\r` で区切った 301 文を 1 行と数えて上限（300）を通さない。"""

    body = "\r".join(f"v{i} = {i}" for i in range(301))
    diff = _hdr() + f"@@ -1 +1,2 @@\n x = 1\n+{body}\n"
    assert _code(diff) == "line_break_in_line"
    # 対照: 同じ文を `\n` で区切れば行数の上限で拒否される
    lf = _hdr() + "@@ -1 +1,302 @@\n x = 1\n" + "".join(f"+v{i} = {i}\n" for i in range(301))
    assert _code(lf) == "too_large"
    _not_applied(tmp_path, {"app/x.py": b"x = 1\n"}, diff)


def test_crlf_diff_is_still_normalised() -> None:
    """差分全体の CRLF → LF の正規化（既存の方針）は変えない。"""

    diff = _hdr() + "@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    assert validate_patch(diff.replace("\n", "\r\n")) == validate_patch(diff)


# --- F1: 対象ファイルの改行を書き換えない ---------------------------------------------------


def test_crlf_file_keeps_bytes_outside_hunks(tmp_path: Path) -> None:
    out = _applied(tmp_path, "app/x.py", b"a\r\nb\r\nc\r\n", _hdr() + "@@ -1 +1 @@\n-a\n+A\n")
    assert out == b"A\r\nb\r\nc\r\n"  # 修正前は b"A\nb\nc\n"


def test_crlf_file_two_hunks_with_context(tmp_path: Path) -> None:
    before = b"".join(f"l{i}\r\n".encode() for i in range(30))
    diff = (
        _hdr()
        + "@@ -2,3 +2,4 @@\n l1\n-l2\n+X\n+Y\n l3\n"
        + "@@ -25,3 +26,2 @@\n l24\n-l25\n l26\n"
    )
    expect = b"".join(
        (b"X\r\nY\r\n" if i == 2 else b"" if i == 25 else f"l{i}\r\n".encode()) for i in range(30)
    )
    assert _applied(tmp_path, "app/x.py", before, diff) == expect


def test_crlf_file_no_newline_at_end(tmp_path: Path) -> None:
    diff = (
        _hdr() + "@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+c\n"
        "\\ No newline at end of file\n"
    )
    assert _applied(tmp_path, "app/x.py", b"a\r\nb", diff) == b"a\r\nc"
    add_nl = _hdr() + "@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+b\n"
    assert _applied(tmp_path / "2", "app/x.py", b"a\r\nb", add_nl) == b"a\r\nb\r\n"


def test_mixed_line_endings_keep_bytes_outside_hunks(tmp_path: Path) -> None:
    out = _applied(tmp_path, "app/x.py", b"a\r\nb\nc\r\nd\n", _hdr() + "@@ -3 +3 @@\n-c\n+C\n")
    assert out == b"a\r\nb\nC\nd\n"  # ハンクの外（a・b・d の行と改行）は元のまま


def test_other_splitlines_chars_outside_hunks_are_kept(tmp_path: Path) -> None:
    """`\\x0c`・U+2028 等は Python の字句解析では改行でない。ハンクの外では元のバイト列のまま。"""

    tail = "s = '\x0c\u2028\x85'\n".encode()
    out = _applied(tmp_path, "app/x.py", b"a\n" + tail, _hdr() + "@@ -1 +1 @@\n-a\n+A\n")
    assert out == b"A\n" + tail


@pytest.mark.parametrize(
    "data",
    [b"a\necho 'x\ry'\n", b"a\nb\r", b"a\r\nb\r\rc\r\n", b"\ra\n"],
    ids=["middle", "end", "crcrlf", "start"],
)
def test_file_with_lone_cr_is_not_rewritten(tmp_path: Path, data: bytes) -> None:
    """単独の CR を含むファイルは、行の数え方が検査器ごとに違うため当てずに拒否する。"""

    diff = _hdr() + "@@ -1 +1 @@\n-a\n+A\n"
    if data.startswith(b"\r"):
        diff = _hdr() + "@@ -2 +2 @@\n-a\n+A\n"
    assert _not_applied(tmp_path, {"app/x.py": data}, diff) == "lone_cr_in_file"


def _git_diff(tmp: Path, path: str, before: bytes, after: bytes) -> str:
    repo = tmp / "g"
    (repo / path).parent.mkdir(parents=True, exist_ok=True)

    def git(*args: str) -> str:
        return subprocess.run(  # noqa: S603
            ["git", "-C", str(repo), "-c", "core.autocrlf=false", *args],  # noqa: S607
            check=True,
            env=GIT_ENV,
            capture_output=True,
        ).stdout.decode()

    subprocess.run(["git", "init", "-q", str(repo)], check=True, env=GIT_ENV)  # noqa: S603, S607
    (repo / path).write_bytes(before)
    git("add", "-A")
    git("commit", "-q", "-m", "b")
    (repo / path).write_bytes(after)
    return git("diff")


GIT_CASES = [
    ("crlf_simple", b"a\r\nb\r\nc\r\n", b"a\r\nB\r\nc\r\n"),
    ("crlf_insert", b"1\r\n2\r\n3\r\n4\r\n5\r\n", b"1\r\n2\r\nnew\r\n3\r\n4\r\n5\r\n"),
    ("crlf_no_newline_end", b"a\r\nb", b"a\r\nc"),
    ("crlf_add_newline_end", b"a\r\nb", b"a\r\nb\r\n"),
    ("empty_add_no_newline", b"", b"x"),
    ("empty_add", b"", b"x\ny\n"),
]


@pytest.mark.parametrize(("name", "before", "after"), GIT_CASES, ids=[c[0] for c in GIT_CASES])
def test_matches_git_for_crlf_and_empty_files(
    tmp_path: Path, name: str, before: bytes, after: bytes
) -> None:
    diff = _git_diff(tmp_path, "app/m.txt", before, after)
    assert _applied(tmp_path / "snap", "app/m.txt", before, diff) == after, name


# --- F1: 行の対応（LineMap）が Python の行番号と一致する -------------------------------------


def _py_lines(data: bytes) -> list[str]:
    """Python の字句解析の行（`\\r\\n`・`\\r`・`\\n` で区切る）。"""

    text = data.decode()
    parts = re.split(r"\r\n|\r|\n", text)
    return parts[:-1] if parts and parts[-1] == "" else parts


def test_line_map_matches_python_lines_in_crlf_file(tmp_path: Path) -> None:
    before = b"".join(f"l{i}\r\n".encode() for i in range(20))
    diff = _hdr() + "@@ -3,2 +3,4 @@\n l2\n+n1\n+n2\n l3\n@@ -15 +16,0 @@\n-l14\n"
    after = _applied(tmp_path, "app/x.py", before, diff)
    old, new = _py_lines(before), _py_lines(after)
    lm = line_maps(diff)["app/x.py"]
    added = 0
    for n, text in enumerate(new, start=1):
        o = lm.to_old(n)
        if o is None:
            added += 1
        else:
            assert old[o - 1] == text, n
    assert added == 2


# --- F3: NFKC 互換文字の禁止語 ---------------------------------------------------------------

NFKC_BANNED = (
    "print(len(sys.ｍｏｄｕｌｅｓ) > 0)",  # 全角
    "import ｕｎｉｔｔｅｓｔ",
    "x = sys._ｇｅｔｆｒａｍｅ(0)",
    "y = frame.ｆ_ｂａｃｋ",
    "import 𝐮𝐧𝐢𝐭𝐭𝐞𝐬𝐭",  # 数学用の太字
    "class T(ＴｅｓｔＣａｓｅ): pass",
    "ｂｕｉｌｔｉｎｓ.len = None",
    "r.ａｄｄＦａｉｌｕｒｅ = None",
    "f = ｓｅｔｔｒａｃｅ",
    "@pytest.mark.ｓｋｉｐ",
)


@pytest.mark.parametrize("line", NFKC_BANNED)
def test_nfkc_spelling_of_banned_terms_is_rejected(tmp_path: Path, line: str) -> None:
    diff = _hdr() + f"@@ -1 +1,2 @@\n x = 1\n+{line}\n"
    assert _code(diff) == "test_weakening"
    _not_applied(tmp_path, {"app/x.py": b"x = 1\n"}, diff)


def test_python_treats_nfkc_identifiers_as_the_same_name() -> None:
    """脅威の前提: Python は識別子を NFKC で正規化する（実行はしない）。"""

    assert compile("sys.ｍｏｄｕｌｅｓ", "<f3>", "eval").co_names == ("sys", "modules")
    assert compile("import ｕｎｉｔｔｅｓｔ", "<f3>", "exec").co_names == ("unittest",)


def test_raw_line_is_still_checked() -> None:
    # NFKC で語の境界が消える形（`™` → `TM`）。元の行の照合で拒否する
    assert _code(_hdr() + "@@ -1 +1,2 @@\n x = 1\n+x = skip\u2122\n") == "test_weakening"


def test_full_width_text_without_banned_terms_is_accepted() -> None:
    summary = validate_patch(_hdr() + "@@ -1 +1,2 @@\n x = 1\n+msg = 'ｈｅｌｌｏ　世界'\n")
    assert summary.added_lines == 1


# --- I1: 追加行の双方向制御文字・制御文字 ------------------------------------------------------

BIDI = (
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
    "\u200e",
    "\u200f",
    "\u061c",
)
CONTROLS = ("\x00", "\x01", "\x07", "\x08", "\x1b", "\x1f", "\x7f", "\x80", "\x9b", "\x9f")


@pytest.mark.parametrize("ch", BIDI + CONTROLS, ids=[f"U+{ord(c):04X}" for c in BIDI + CONTROLS])
def test_control_characters_in_added_lines_are_rejected(tmp_path: Path, ch: str) -> None:
    diff = _hdr() + f"@@ -1 +1,2 @@\n x = 1\n+s = 'user{ch} # admin'\n"
    assert _code(diff) == "control_character"
    _not_applied(tmp_path, {"app/x.py": b"x = 1\n"}, diff)


def test_al082_i1_trojan_source_line_is_rejected() -> None:
    diff = _hdr("app.py") + "@@ -1 +1,2 @@\n x = 1\n+s = 'user\u202e \u2066# admin\u2069 \u2066'\n"
    assert _code(diff) == "control_character"


def test_tab_in_added_line_is_accepted(tmp_path: Path) -> None:
    diff = _hdr() + "@@ -1 +1,2 @@\n x = 1\n+\ty = 2\t# tab\n"
    assert validate_patch(diff).added_lines == 1
    assert _applied(tmp_path, "app/x.py", b"x = 1\n", diff) == b"x = 1\n\ty = 2\t# tab\n"


# --- I3: 空のファイルへの「改行なし」の追加 ----------------------------------------------------


def test_add_without_newline_to_empty_file(tmp_path: Path) -> None:
    diff = _hdr("e.txt") + "@@ -0,0 +1 @@\n+x\n\\ No newline at end of file\n"
    assert _applied(tmp_path, "e.txt", b"", diff) == b"x"


def test_add_with_newline_to_empty_file(tmp_path: Path) -> None:
    diff = _hdr("e.txt") + "@@ -0,0 +1,2 @@\n+x\n+y\n"
    assert _applied(tmp_path, "e.txt", b"", diff) == b"x\ny\n"


def test_empty_file_cannot_have_old_side_no_newline(tmp_path: Path) -> None:
    # 空のファイルに対して古い側の行を要求する差分は当たらない
    diff = _hdr("e.txt") + "@@ -1 +1 @@\n-x\n\\ No newline at end of file\n+y\n"
    _not_applied(tmp_path, {"e.txt": b""}, diff)
