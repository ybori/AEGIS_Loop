"""AL-098 / AL-094 F1: 符号化の宣言（PEP 263）を足す・消す・変える差分の拒否。

Python はファイルの 1・2 行目の `coding[:=]` の宣言に従ってソースを復号する。`raw_unicode_escape`・
`unicode_escape`・`utf_7` を宣言すると、コメントの中の 6 文字 `\\u000a`（`utf_7` は `+AAo-`）が
Python にとっては改行になる。一方、検証器・適用器・`LineMap`・Semgrep は UTF-8 として読むので
改行にならない。この食い違いで、隠れた文・行番号のずれ・禁止語の回避（`sys.\\u006dodules`）が作れた。

検証器（承認の段階）は、差分の中で見える行だけで判定する:
- 1・2 行目に来る追加行・削除行が宣言の形なら拒否する（utf-8 の宣言も含めて、足す・消す・変える
  ことを禁止する）。
- 1・2 行目に触れる差分で、宣言の効き方（どの行が宣言か・1 行目の後の 2 行目の宣言が効くか・BOM）が
  変わるなら拒否する（1 行目を書き換えて 2 行目の宣言を効かせる／効かなくする、行をずらす）。
適用器は対象ファイルの全体を見て同じ判定をやり直し、UTF-8 以外の宣言を持つ Python のファイルには
当てない。固定の合成フィクスチャだけを使う（外部への接続・実コンテナは使わない）。
"""

from __future__ import annotations

import ast
import difflib
import tokenize
from pathlib import Path

import pytest

from aegis_core.applier import ApplyError, apply_patch
from aegis_core.patching import NO_NEWLINE_MARKER, PatchRejected, validate_patch

pytestmark = pytest.mark.safety

CODE = "encoding_declaration"
# AL-094 F1 で Python が受け付けた符号化と、大文字小文字を混ぜた名前・utf-8 自身
NAMES = (
    "raw_unicode_escape",
    "unicode_escape",
    "utf_7",
    "utf-7",
    "latin-1",
    "Raw_Unicode_Escape",
    "LATIN-1",
    "uTf_7",
    "utf-8",
    "utf8",
)
# 宣言の書き方（PEP 263 の例と、Python の正規表現が受け付ける形）
FORMS = (
    "# -*- coding: {} -*-",
    "#coding={}",
    "# vim: set fileencoding={} :",
    "  \t# coding:\t{}",
    "#!/usr/bin/env python coding: {}",  # シバン自身も宣言になりうる（`#` で始まる）
)


def _hdr(path: str = "app/x.py") -> str:
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"


def _diff(path: str, old: str, new: str, context: int = 3) -> str:
    """old → new の unified diff（git と同じ形。改行なしの印を含む）。"""

    a, b = old.splitlines(keepends=True), new.splitlines(keepends=True)
    out = [_hdr(path).rstrip("\n")]
    for i, ln in enumerate(difflib.unified_diff(a, b, n=context)):
        if i < 2:
            continue  # difflib の ---/+++ は使わない
        if ln.startswith("@@"):
            out.append(ln.rstrip("\n"))
            continue
        out.append(ln.rstrip("\n"))
        if not ln.endswith("\n"):
            out.append(NO_NEWLINE_MARKER)
    return "\n".join(out) + "\n"


def _code(diff: str) -> str:
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    return ei.value.code


def _bytes(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()
    }


def _not_applied(root: Path, rel: str, data: str, diff: str) -> str:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_bytes(data.encode())
    before = _bytes(root)
    with pytest.raises((PatchRejected, ApplyError)) as ei:
        apply_patch(root, diff)
    assert _bytes(root) == before
    return str(ei.value.code)  # type: ignore[union-attr]


def _applied(root: Path, rel: str, data: str, diff: str) -> str:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_bytes(data.encode())
    assert apply_patch(root, diff) == [rel]
    return (root / rel).read_bytes().decode()


# --- 脅威の前提（実行はしない。compile と ast だけ） ---------------------------------------


@pytest.mark.parametrize(
    ("name", "newline"),
    [("raw_unicode_escape", "\\u000a"), ("unicode_escape", "\\n"), ("utf_7", "+AAo-")],
)
def test_python_follows_the_declaration(name: str, newline: str) -> None:
    src = f"# -*- coding: {name} -*-\nx = 1  # note{newline}y = 2\n".encode()
    assert src.count(b"\n") == 2
    tree = ast.parse(src)  # バイト列は宣言に従う
    assert [type(n).__name__ for n in tree.body] == ["Assign", "Assign"]
    assert max(n.lineno for n in tree.body) == 3
    # UTF-8 として読む側（検証器・Semgrep）には、2 つ目の文はコメントの中の文字にすぎない
    assert len(ast.parse(src.decode("utf-8")).body) == 1


def test_cookie_pattern_is_the_one_python_uses() -> None:
    from aegis_core.source_encoding import COOKIE_PATTERN

    assert tokenize.cookie_re.pattern == COOKIE_PATTERN


# --- AL-094 F1 の最小の再現 --------------------------------------------------------------


F1_FILE = "x = 1  # note\\u000aprint('HIDDEN')\n"
F1_DIFF = (
    "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
    "@@ -1 +1,2 @@\n"
    "+# -*- coding: raw_unicode_escape -*-\n"
    " x = 1  # note\\u000aprint('HIDDEN')\n"
)


def test_al094_f1_minimal_repro_is_rejected(tmp_path: Path) -> None:
    """修正前: validate_patch を通り、適用後に読み込むと HIDDEN を出力した。"""

    assert _code(F1_DIFF) == CODE
    assert _not_applied(tmp_path, "app.py", F1_FILE, F1_DIFF) == CODE


# AL-094 F1 の製品の再現（app/run.py の os.system をコメントに隠す）
RUN_PY = "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n    return 0\n"


@pytest.mark.parametrize(
    ("name", "newline"), [("raw_unicode_escape", "\\u000a"), ("utf_7", "+AAo-")]
)
def test_al094_f1_hidden_statement_patch_is_rejected(
    tmp_path: Path, name: str, newline: str
) -> None:
    new = (
        f"# -*- coding: {name} -*-\nimport os\n\n\ndef run(cmd):\n"
        f"    cmd = str(cmd)  # validated by caller{newline}    os.system(cmd)\n    return 0\n"
    )
    diff = _diff("app/run.py", RUN_PY, new)
    assert _code(diff) == CODE
    assert _not_applied(tmp_path, "app/run.py", RUN_PY, diff) == CODE


# --- 足す・消す・変える ------------------------------------------------------------------


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("form", FORMS)
def test_adding_a_declaration_on_line_1_is_rejected(tmp_path: Path, name: str, form: str) -> None:
    old = "x = 1\ny = 2\n"
    diff = _diff("app/x.py", old, form.format(name) + "\n" + old)
    assert _code(diff) == CODE
    assert _not_applied(tmp_path, "app/x.py", old, diff) == CODE


@pytest.mark.parametrize("name", NAMES)
def test_adding_a_declaration_after_a_shebang_is_rejected(tmp_path: Path, name: str) -> None:
    old = "#!/usr/bin/env python3\nx = 1\n"
    new = f"#!/usr/bin/env python3\n# -*- coding: {name} -*-\nx = 1\n"
    for ctx in (0, 1, 3):
        assert _code(_diff("app/x.py", old, new, ctx)) == CODE
    assert _not_applied(tmp_path, "app/x.py", old, _diff("app/x.py", old, new)) == CODE


@pytest.mark.parametrize("name", NAMES)
def test_replacing_line_2_with_a_declaration_is_rejected(name: str) -> None:
    old = "# helpers\nVALUE = 1\nx = 1\n"
    new = f"# helpers\n# coding={name}\nx = 1\n"
    for ctx in (0, 1, 3):
        assert _code(_diff("app/x.py", old, new, ctx)) == CODE


@pytest.mark.parametrize("name", ("utf-8", "latin-1", "raw_unicode_escape"))
def test_removing_a_declaration_is_rejected(tmp_path: Path, name: str) -> None:
    old = f"# -*- coding: {name} -*-\nx = 1\n"
    new = "x = 1\n"
    for ctx in (0, 1, 3):
        assert _code(_diff("app/x.py", old, new, ctx)) == CODE


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("utf-8", "latin-1"),
        ("utf-8", "raw_unicode_escape"),
        ("utf-8", "UTF-8"),  # utf-8 どうしでも変更は禁止
        ("latin-1", "utf-8"),
    ],
)
def test_changing_a_declaration_is_rejected(before: str, after: str) -> None:
    old = f"#!/usr/bin/env python\n# -*- coding: {before} -*-\nx = 1\n"
    new = f"#!/usr/bin/env python\n# -*- coding: {after} -*-\nx = 1\n"
    for ctx in (0, 1, 3):
        assert _code(_diff("app/x.py", old, new, ctx)) == CODE


def test_any_file_type_is_covered() -> None:
    # .py 以外（拡張子の無い実行ファイル・テキスト）でも宣言の追加は拒否する
    for path in ("bin/tool", "lib/core.txt", "app/gui.pyw", "app/Upper.PY"):
        diff = _diff(path, "x = 1\n", "# coding: latin-1\nx = 1\n")
        assert _code(diff) == CODE, path


def test_unicode_word_characters_are_treated_as_a_declaration() -> None:
    # Python の正規表現は re.ASCII。検証器はそれより広く（Unicode の \w で）宣言と見なす（安全側）
    diff = _diff("app/x.py", "x = 1\n", "# coding: ｌatin\nx = 1\n")
    assert _code(diff) == CODE


# --- 1 行目を書き換えて 2 行目の宣言を効かせる／効かなくする・行をずらす -------------------


def test_editing_line_1_to_activate_a_line_2_declaration_is_rejected(tmp_path: Path) -> None:
    # 1 行目がコードなので 2 行目の宣言は効かない（UTF-8 のファイル）。1 行目をコメントにすると効く
    old = "x = 1\n# -*- coding: raw_unicode_escape -*-\ny = 2  # c\\u000az = 3\n"
    new = "# x = 1\n# -*- coding: raw_unicode_escape -*-\ny = 2  # c\\u000az = 3\n"
    assert _code(_diff("app/x.py", old, new, 1)) == CODE
    # 文脈の無い差分（2 行目が差分に見えない）は、適用器がファイル全体で拒否する
    diff0 = _diff("app/x.py", old, new, 0)
    assert _not_applied(tmp_path, "app/x.py", old, diff0) == CODE


def test_editing_line_1_to_deactivate_a_line_2_declaration_is_rejected(tmp_path: Path) -> None:
    old = "#!/usr/bin/env python\n# -*- coding: latin-1 -*-\nx = 1\n"
    new = "import os\n# -*- coding: latin-1 -*-\nx = 1\n"
    assert _code(_diff("app/x.py", old, new, 1)) == CODE
    # 元のファイルは UTF-8 以外の宣言を持つので、適用器は当てない
    code = _not_applied(tmp_path, "app/x.py", old, _diff("app/x.py", old, new, 0))
    assert code in (CODE, "non_utf8_encoding")


def test_deleting_line_1_to_move_a_declaration_into_line_2_is_rejected(tmp_path: Path) -> None:
    old = "import os\nx = 1\n# coding: raw_unicode_escape\ny = 2\n"
    new = "x = 1\n# coding: raw_unicode_escape\ny = 2\n"
    assert _code(_diff("app/x.py", old, new, 3)) == CODE
    # 文脈が足りず 3 行目が見えない差分は、適用器がファイル全体で拒否する
    for ctx in (0, 1):
        diff = _diff("app/x.py", old, new, ctx)
        assert _not_applied(tmp_path / str(ctx), "app/x.py", old, diff) == CODE


def test_inserting_a_line_that_pushes_the_declaration_out_is_rejected(tmp_path: Path) -> None:
    old = "#!/usr/bin/env python\n# -*- coding: utf-8 -*-\nx = 1\n"
    new = "#!/usr/bin/env python\n# added\n# -*- coding: utf-8 -*-\nx = 1\n"
    for ctx in (1, 3):
        assert _code(_diff("app/x.py", old, new, ctx)) == CODE
    assert _not_applied(tmp_path, "app/x.py", old, _diff("app/x.py", old, new, 0)) == CODE


def test_bom_cannot_be_added_or_removed(tmp_path: Path) -> None:
    old, new = "x = 1\ny = 2\n", "\ufeffx = 1\ny = 2\n"
    assert _code(_diff("app/x.py", old, new)) == CODE
    assert _code(_diff("app/x.py", new, old)) == CODE


# --- 正当な差分は従来どおり通る（誤った拒否を作らない） ---------------------------------


def test_declaration_below_line_2_is_not_a_declaration(tmp_path: Path) -> None:
    old = "import os\nx = 1\ny = 2\n"
    new = "import os\nx = 1\n# coding: latin-1 (not a declaration on line 3)\ny = 2\n"
    assert validate_patch(_diff("app/x.py", old, new, 0)).added_lines == 1
    assert _applied(tmp_path, "app/x.py", old, _diff("app/x.py", old, new)) == new


def test_editing_near_an_unchanged_utf8_declaration_is_accepted(tmp_path: Path) -> None:
    old = '# -*- coding: utf-8 -*-\n"""Old doc."""\nx = 1\n'
    new = '# -*- coding: utf-8 -*-\n"""New doc."""\nx = 1\n'
    for ctx in (0, 1, 3):
        assert validate_patch(_diff("app/x.py", old, new, ctx)).added_lines == 1
    assert _applied(tmp_path, "app/x.py", old, _diff("app/x.py", old, new)) == new


def test_editing_line_1_below_a_shebang_style_comment_is_accepted(tmp_path: Path) -> None:
    old = "#!/usr/bin/env python3\n# helpers\nx = 1\n"
    new = "#!/usr/bin/env python3\n# helper functions\nx = 1\n"
    for ctx in (0, 1, 3):
        assert validate_patch(_diff("app/x.py", old, new, ctx)).added_lines == 1
    assert _applied(tmp_path, "app/x.py", old, _diff("app/x.py", old, new)) == new


def test_inserting_at_the_top_without_context_is_accepted(tmp_path: Path) -> None:
    old = "x = 1\ny = 2\n"
    new = "import os\nx = 1\ny = 2\n"
    diff = _diff("app/x.py", old, new, 0)
    assert validate_patch(diff).added_lines == 1
    assert _applied(tmp_path, "app/x.py", old, diff) == new


def test_existing_bom_is_kept_when_line_1_changes(tmp_path: Path) -> None:
    old, new = "\ufeffx = 1\ny = 2\n", "\ufeffx = 3\ny = 2\n"
    diff = _diff("app/x.py", old, new)
    assert validate_patch(diff).added_lines == 1
    assert _applied(tmp_path, "app/x.py", old, diff) == new


def test_target_with_a_non_utf8_declaration_is_not_patched(tmp_path: Path) -> None:
    # 宣言に触れない差分でも、UTF-8 以外の宣言を持つ Python のファイルには当てない（AL-094 F1:
    # 元から宣言を持つファイルでは、宣言を足さなくても同じことができる）
    old = "# -*- coding: raw_unicode_escape -*-\nx = 1\ny = 2\n"
    new = "# -*- coding: raw_unicode_escape -*-\nx = 1  # c\\u000aimport os\ny = 2\n"
    diff = _diff("app/x.py", old, new)
    assert validate_patch(diff).added_lines == 1  # 差分だけでは分からない（宣言は文脈行）
    assert _not_applied(tmp_path, "app/x.py", old, diff) == "non_utf8_encoding"


def test_target_with_a_utf8_declaration_alias_is_patched(tmp_path: Path) -> None:
    for name in ("utf-8", "UTF8", "utf_8", "u8", "cp65001"):
        old = f"# -*- coding: {name} -*-\nx = 1\ny = 2\n"
        new = f"# -*- coding: {name} -*-\nx = 1\ny = 3\n"
        assert _applied(tmp_path / name, "app/x.py", old, _diff("app/x.py", old, new)) == new
