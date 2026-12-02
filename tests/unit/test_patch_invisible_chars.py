"""AL-098 / AL-094 I1: 追加行の見えない文字（不可視の識別子文字・幅の無い書式文字）の拒否。

U+3164 等のハングルの埋め字は Python の識別子に使え、人の承認の画面では見えない名前の
変数を作れる。U+200B・U+2060・U+FEFF・U+00AD 等の幅の無い書式文字（一般カテゴリ Cf）も見えない。
AL-084 の制御文字・双方向制御文字の拒否（`control_character`）はそのまま残し、これらは
`invisible_character` で拒否する。固定の合成フィクスチャだけを使う。
"""

from __future__ import annotations

import sys
import unicodedata
from pathlib import Path

import pytest

from aegis_core.applier import ApplyError, apply_patch
from aegis_core.patching import PatchRejected, validate_patch

pytestmark = pytest.mark.safety

CODE = "invisible_character"
HANGUL_FILLERS = ("\u3164", "\u115f", "\u1160", "\uffa0")
ZERO_WIDTH = (
    "\u200b",
    "\u200c",
    "\u200d",
    "\u2060",
    "\u2061",
    "\u2062",
    "\u2063",
    "\u2064",
    "\ufeff",
    "\u00ad",
    "\u180e",
    "\u034f",  # 結合書記素接合子（Mn だが Default_Ignorable_Code_Point）
    "\ufe0f",  # 異体字セレクタ
    "\U000e0001",  # タグ文字
    "\U000e0100",
    "\u2065",  # 未割り当てだが Default_Ignorable_Code_Point
)


def _hdr(path: str = "app/x.py") -> str:
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"


def _code(diff: str) -> str:
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    return ei.value.code


def _added(line: str) -> str:
    return _hdr() + f"@@ -1 +1,2 @@\n x = 1\n+{line}\n"


def test_python_accepts_a_hangul_filler_as_an_identifier() -> None:
    """脅威の前提: 見えない名前の変数を作れる（実行はしない）。"""

    code = compile("\u3164 = 41\nx = \u3164 + 1\n", "<i1>", "exec")
    # 識別子は NFKC で U+1160（これも見えない埋め字）になる
    assert unicodedata.normalize("NFKC", "\u3164") == "\u1160"
    assert code.co_names == ("\u1160", "x")


@pytest.mark.parametrize(
    "ch", HANGUL_FILLERS + ZERO_WIDTH, ids=[f"U+{ord(c):04X}" for c in HANGUL_FILLERS + ZERO_WIDTH]
)
def test_invisible_characters_in_added_lines_are_rejected(tmp_path: Path, ch: str) -> None:
    diff = _added(f"y{ch} = x + 1")
    assert _code(diff) == CODE
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "x.py").write_bytes(b"x = 1\n")
    with pytest.raises((PatchRejected, ApplyError)):
        apply_patch(tmp_path, diff)
    assert (tmp_path / "app" / "x.py").read_bytes() == b"x = 1\n"


@pytest.mark.parametrize("where", ("start", "comment", "string"))
def test_position_in_the_line_does_not_matter(where: str) -> None:
    line = {
        "start": "\u200by = 2",
        "comment": "y = 2  # note\u2060",
        "string": "y = 'a\u3164b'",
    }[where]
    assert _code(_added(line)) == CODE


def test_every_format_character_is_rejected() -> None:
    """Unicode の一般カテゴリ Cf の全ての文字（双方向制御文字は従来どおり control_character）。"""

    accepted = []
    for cp in range(sys.maxunicode + 1):
        ch = chr(cp)
        if unicodedata.category(ch) != "Cf":
            continue
        try:
            validate_patch(_added(f"y = 'a{ch}b'"))
        except PatchRejected as e:
            assert e.code in (CODE, "control_character", "line_break_in_line"), (hex(cp), e.code)
        else:
            accepted.append(hex(cp))
    assert accepted == []


def test_bidi_controls_keep_their_al084_code() -> None:
    assert _code(_added("s = 'user\u202e # admin'")) == "control_character"
    assert _code(_added("s = '\x07'")) == "control_character"


def test_visible_non_ascii_text_is_still_accepted() -> None:
    for line in (
        "msg = 'ｈｅｌｌｏ　世界'",
        "name = 'Ελληνικά'",
        "s = '한국어'",  # ハングルの音節（埋め字ではない）
        "s = 'é'",  # 合成済みの文字
        "\ty = 2\t# tab",
    ):
        assert validate_patch(_added(line)).added_lines == 1, line


def test_invisible_characters_in_context_lines_are_unchanged_behaviour(tmp_path: Path) -> None:
    # 文脈行・削除行は従来どおり検査しない（既存のファイルを直す差分を作れなくしない）
    data = "x\u200b = 1\ny = 2\n".encode()
    diff = _hdr() + "@@ -1,2 +1,2 @@\n x\u200b = 1\n-y = 2\n+y = 3\n"
    assert validate_patch(diff).added_lines == 1
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "x.py").write_bytes(data)
    apply_patch(tmp_path, diff)
    assert (tmp_path / "app" / "x.py").read_bytes() == "x\u200b = 1\ny = 3\n".encode()


def test_leading_bom_is_allowed_only_on_line_1_when_kept() -> None:
    # 1 行目の先頭の BOM を保ったまま 1 行目を直す差分は通る。2 行目以降の BOM は見えない文字
    keep = _hdr() + "@@ -1 +1 @@\n-\ufeffx = 1\n+\ufeffx = 2\n"
    assert validate_patch(keep).added_lines == 1
    assert _code(_hdr() + "@@ -1 +1,2 @@\n x = 1\n+\ufeffy = 2\n") == CODE
