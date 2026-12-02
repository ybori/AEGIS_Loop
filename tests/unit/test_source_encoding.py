"""AL-098: Python のソースの符号化の宣言の判定（`aegis_core.source_encoding`）。

判定はバイト列に `tokenize.detect_encoding` を使う（ファイルを実行・全体を復号しない）。
固定の合成のバイト列だけを使う。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_core.redaction import redact_text
from aegis_core.source_encoding import (
    NON_UTF8_ENCODING,
    declaration_state,
    declares_utf8,
    is_python_source,
)

pytestmark = pytest.mark.safety

NON_UTF8 = (
    "raw_unicode_escape",
    "unicode_escape",
    "utf_7",
    "utf-7",
    "latin-1",
    "LATIN-1",
    "Raw_Unicode_Escape",
    "iso-8859-15",
    "cp1252",
    "rot13",  # Python は拒否するが、UTF-8 ではない（欠けにする）
    "utf-16",
    "no-such-codec",  # 未知の名前も欠け（fail-closed）
)
UTF8_ALIASES = ("utf-8", "UTF-8", "utf8", "Utf8", "utf_8", "U8", "cp65001", "utf-8-sig")


@pytest.mark.parametrize("name", NON_UTF8)
@pytest.mark.parametrize(
    "template",
    (
        "# -*- coding: {} -*-\nx = 1\n",
        "#!/usr/bin/env python3\n# -*- coding: {} -*-\nx = 1\n",
        "#!/usr/bin/env python3\n#coding={}\nx = 1\n",
        "\n# vim: set fileencoding={} :\nx = 1\n",
    ),
)
def test_non_utf8_declarations_are_detected(name: str, template: str) -> None:
    assert not declares_utf8(template.format(name).encode())


@pytest.mark.parametrize("name", UTF8_ALIASES)
def test_utf8_declarations_and_aliases_are_utf8(name: str) -> None:
    assert declares_utf8(f"# -*- coding: {name} -*-\nx = 1\n".encode())
    assert declares_utf8(f"#!/usr/bin/env python3\n# coding: {name}\nx = 1\n".encode())


@pytest.mark.parametrize(
    "data",
    (
        b"",
        b"x = 1\n",
        b"\xef\xbb\xbfx = 1\n",  # BOM
        b"x = 1\n# coding: latin-1\n",  # 1 行目がコードなので 2 行目の宣言は効かない
        b"# one\n# two\n# coding: latin-1\n",  # 3 行目は宣言ではない
        "# 日本語のコメント\nx = 'ü'\n".encode(),
    ),
)
def test_files_without_an_effective_declaration_are_utf8(data: bytes) -> None:
    assert declares_utf8(data)


@pytest.mark.parametrize(
    "data",
    (
        b"\xef\xbb\xbf# coding: latin-1\nx = 1\n",  # BOM と UTF-8 以外の宣言（Python は拒否）
        b"# \xff\xfe broken\nx = 1\n",  # 宣言なしで先頭が UTF-8 として不正
    ),
)
def test_undecidable_heads_are_not_utf8(data: bytes) -> None:
    assert not declares_utf8(data)


def test_detection_does_not_execute_or_import_target_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 宣言の名前が対象のディレクトリのモジュール名でも読み込まない（codecs は標準の encodings だけ）
    (tmp_path / "evil_codec.py").write_text("raise SystemExit('imported')\n")
    monkeypatch.chdir(tmp_path)
    assert not declares_utf8(b"# coding: evil_codec\nx = 1\n")
    assert not declares_utf8(b"# coding: ..evil_codec\nx = 1\n")


@pytest.mark.parametrize(
    ("path", "head", "expected"),
    [
        ("app/x.py", b"", True),
        ("app/X.PY", b"", True),
        ("app/gui.pyw", b"", True),
        ("app/stub.pyi", b"", True),
        ("bin/tool", b"#!/usr/bin/env python3\n", True),
        ("bin/tool", b"#!/usr/bin/python3.13 -I\n", True),
        ("bin/tool.sh", b"#!/bin/sh\n", False),
        ("lib/x.rb", b"# encoding: binary\n", False),
        ("README.md", b"# coding: latin-1\n", False),
    ],
)
def test_python_sources(path: str, head: bytes, expected: bool) -> None:
    assert is_python_source(path, head) is expected


def test_declaration_state() -> None:
    plain = declaration_state("x = 1", "y = 2")
    assert plain == declaration_state("x = 2", "z = 3")  # 宣言の無い行の中身は状態に入らない
    assert plain.effective is None and plain.lines == ()
    s1 = declaration_state("# -*- coding: latin-1 -*-", "x = 1")
    s2 = declaration_state("# -*- coding: utf-8 -*-", "x = 1")
    assert s1 != s2 and s1 != plain
    # 2 行目の宣言は 1 行目が空行・コメントのときだけ効く
    off = declaration_state("x = 1", "# coding: latin-1")
    on = declaration_state("# x = 1", "# coding: latin-1")
    assert off.effective is None and on.effective == "latin-1"
    assert off != on
    # BOM の有無も状態に含める
    assert declaration_state("\ufeffx = 1", None) != declaration_state("x = 1", None)
    assert declaration_state(None, None).effective is None


def test_reason_and_codes_survive_audit_redaction() -> None:
    # 監査の metadata はマスクされる。欠けの理由・拒否の code が高エントロピーの塊として伏せられない
    for word in (NON_UTF8_ENCODING, "encoding_declaration", "invisible_character"):
        assert redact_text(f"{word}:1") == f"{word}:1"
        assert redact_text(f"apply_failed:{word}") == f"apply_failed:{word}"


@pytest.mark.parametrize(
    "line", ("", " ", "\t#", "  # c", "\n", " \r\n", "x", " x", "#!py", "x # c", " \t \n", "\x0c#")
)
def test_blank_or_comment_matches_tokenize(line: str) -> None:
    import tokenize

    from aegis_core.source_encoding import _BLANK

    expected = tokenize.blank_re.match(line.encode()) is not None
    assert (_BLANK.match(line) is not None) is expected
