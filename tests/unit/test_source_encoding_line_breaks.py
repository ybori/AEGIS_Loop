"""AL-120（G5-F2 / G7-F1）: 符号化の宣言の判定を、Python の字句解析と同じ改行で行う。

Python の字句解析は `\\n`・`\\r\\n`・単独の `\\r` を行の終わりとし、2 行目の宣言（PEP 263）に従う。
`tokenize.detect_encoding` に `\\n` だけで区切った行を渡すと、
`b"\\r# coding: raw_unicode_escape\\n"` を 1 つの空行と見て宣言を見落とし、utf-8 と
判定していた（Python は宣言に従い、コメントの中の `\\u000a` の後ろを文として実行する）。

ここでは固定の合成のバイト列だけを使う。Python が宣言に従うかは、`compile`（実行しない）で
作ったコードの名前に、隠した文の名前が現れるかで確かめる（判定の正しさの基準）。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_core.applier import ApplyError, apply_patch
from aegis_core.patching import PatchRejected, validate_patch
from aegis_core.source_encoding import (
    NON_UTF8_ENCODING,
    declares_utf8,
    non_utf8_python_source,
)

pytestmark = pytest.mark.safety

# raw_unicode_escape で読むと `\u000a` が改行になり、`hidden` が文になる
RAW_TAIL = b"x = 1  # note\\u000ahidden = 2\n"
# utf_7 で読むと `+AAo-` が改行になる
UTF7_TAIL = b"x = 1  # note+AAo-hidden = 2\n"
BOM = b"\xef\xbb\xbf"

# Python が宣言に従う（隠れた文が現れる）形。どれも欠け（utf-8 ではない）にしなければならない
HONOURED = {
    "lone_cr_before_cookie": b"\r# -*- coding: raw_unicode_escape -*-\n" + RAW_TAIL,
    "spaces_lone_cr_before_cookie": b"  \r# -*- coding: raw_unicode_escape -*-\n" + RAW_TAIL,
    "form_feed_lone_cr_before_cookie": b"\x0c\r# coding: utf_7\n" + UTF7_TAIL,
    "comment_lone_cr_cookie": b"#!/usr/bin/env python3\r# coding: raw_unicode_escape\n" + RAW_TAIL,
    "cookie_ends_with_lone_cr": b"# coding: raw_unicode_escape\r" + RAW_TAIL,
    "crlf_then_cookie": b"#!/usr/bin/env python3\r\n# coding: raw_unicode_escape\r\n" + RAW_TAIL,
    "form_feed_before_cookie": b"\x0c# coding: raw_unicode_escape\n" + RAW_TAIL,
    "form_feed_line_then_cookie": b"\x0c\n# coding: raw_unicode_escape\n" + RAW_TAIL,
    "lone_cr_only_line_endings": b"\r# coding: raw_unicode_escape\r"
    + RAW_TAIL.replace(b"\n", b"\r"),
}


def _python_honours(data: bytes) -> bool:
    """Python 自身がこのバイト列を宣言に従って読み、隠れた文を見るか（実行はしない）。"""

    try:
        code = compile(data, "<fixture>", "exec", dont_inherit=True)
    except SyntaxError:
        return False
    return "hidden" in code.co_names


@pytest.mark.parametrize("name", sorted(HONOURED))
def test_fixture_is_honoured_by_python(name: str) -> None:
    """前提の確認: Python はどの形でも宣言に従い、隠れた文を読む。"""

    assert _python_honours(HONOURED[name])


@pytest.mark.parametrize("name", sorted(HONOURED))
def test_declares_utf8_matches_python_line_breaks(name: str) -> None:
    assert not declares_utf8(HONOURED[name])


@pytest.mark.parametrize("name", sorted(HONOURED))
def test_snapshot_gap_check_records_the_file(tmp_path: Path, name: str) -> None:
    p = tmp_path / "m.py"
    p.write_bytes(HONOURED[name])
    assert non_utf8_python_source(p, "app/m.py")


@pytest.mark.parametrize(
    "data",
    [
        BOM + b"# coding: latin-1\nx = 1\n",  # BOM と UTF-8 以外の宣言（Python は拒否する）
        BOM + b"\r# coding: latin-1\nx = 1\n",
        BOM + b"#!/usr/bin/env python3\r\n# coding: raw_unicode_escape\r\nx = 1\r\n",
        BOM + b"\x0c# coding: utf_7\nx = 1\n",
    ],
)
def test_bom_combined_with_a_non_utf8_cookie_is_a_gap(tmp_path: Path, data: bytes) -> None:
    assert not declares_utf8(data)
    p = tmp_path / "m.py"
    p.write_bytes(data)
    assert non_utf8_python_source(p, "app/m.py")


@pytest.mark.parametrize(
    "data",
    [
        b"x = 1\n# coding: raw_unicode_escape\n" + RAW_TAIL,
        b"x = 1\r# coding: raw_unicode_escape\n" + RAW_TAIL,
        b"import os\r\n# -*- coding: latin-1 -*-\r\nx = 1\r\n",
    ],
)
def test_any_non_utf8_cookie_on_the_first_two_lines_is_a_gap(tmp_path: Path, data: bytes) -> None:
    """1 行目がコードなら Python は 2 行目の宣言を使わないが、欠けの判定は安全側に倒す。"""

    p = tmp_path / "m.py"
    p.write_bytes(data)
    assert non_utf8_python_source(p, "app/m.py")


@pytest.mark.parametrize(
    "data",
    [
        b"x = 1\n",
        b"\rx = 1\n",  # 宣言の無い単独の CR は宣言の判定の対象外
        b"\r# -*- coding: utf-8 -*-\nx = 1\n",
        BOM
        + b"\r# coding: utf-8\r\nx = 1\r\n",  # BOM には utf-8 と書く（別名 utf8 は Python が拒否）
        b"# one\r# two\r# coding: latin-1\n",  # 3 行目（Python も宣言として読まない）
        b"# one\r\n# two\r\n# coding: latin-1\r\n",
        "# 日本語\rx = 'ü'\n".encode(),
    ],
)
def test_files_without_a_non_utf8_cookie_are_not_gaps(tmp_path: Path, data: bytes) -> None:
    assert declares_utf8(data)
    p = tmp_path / "m.py"
    p.write_bytes(data)
    assert not non_utf8_python_source(p, "app/m.py")


def test_cookie_after_a_long_first_line_is_found(tmp_path: Path) -> None:
    """1 行目が読み込みの単位より長くても、2 行目の宣言を見落とさない（読みを打ち切らない）。"""

    data = b"#" + b"x" * 200_000 + b"\r# coding: raw_unicode_escape\n" + RAW_TAIL
    assert _python_honours(data)
    assert not declares_utf8(data)
    p = tmp_path / "m.py"
    p.write_bytes(data)
    assert non_utf8_python_source(p, "app/m.py")


def test_cr_at_a_chunk_boundary_is_one_line_end(tmp_path: Path) -> None:
    """`\\r\\n` が読み込みの単位の境目で分かれても、1 つの改行として数える。"""

    from aegis_core import source_encoding

    first = b"#" + b"x" * (source_encoding._CHUNK - 2) + b"\r"
    assert len(first) == source_encoding._CHUNK
    # `\r` と `\n` を別の改行と数えると、宣言は 3 行目になり見落とす
    data = first + b"\n# coding: latin-1\nx = 1\n"
    assert not declares_utf8(data)
    p = tmp_path / "m.py"
    p.write_bytes(data)
    assert non_utf8_python_source(p, "app/m.py")


def test_validator_rejects_a_diff_that_puts_a_lone_cr_before_a_cookie() -> None:
    """差分の検証は行の中の単独の CR を拒否する（AL-084）。宣言を隠す形も通らない。"""

    path = "app/m.py"
    diff = (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        "@@ -1,1 +1,1 @@\n-# header\n+\r# -*- coding: raw_unicode_escape -*-\n"
    )
    with pytest.raises(PatchRejected) as e:
        validate_patch(diff)
    assert e.value.code == "line_break_in_line"


def test_applier_rejects_a_target_with_a_hidden_cookie(tmp_path: Path) -> None:
    """適用器も同じ判定を使う（宣言の判定で先に拒否する。単独の CR の拒否は多層防御）。"""

    (tmp_path / "app").mkdir()
    target = tmp_path / "app" / "m.py"
    target.write_bytes(HONOURED["lone_cr_before_cookie"])
    diff = (
        "diff --git a/app/m.py b/app/m.py\n--- a/app/m.py\n+++ b/app/m.py\n"
        "@@ -3,1 +3,1 @@\n-x\n+y\n"
    )
    with pytest.raises(ApplyError) as e:
        apply_patch(tmp_path, diff)
    assert e.value.code == NON_UTF8_ENCODING
    assert target.read_bytes() == HONOURED["lone_cr_before_cookie"]
