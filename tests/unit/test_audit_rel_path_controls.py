"""AL-086（AL-083 で見つかった別件）: AI への入力に使うパスの制御文字を拒否する。

`audit_review.check_rel_path` は自由記述と同じ `_CTRL`（`\\t`・`\\n`・`\\r` を許す）で
検査していたため、`"app/v.py\\n"` のようなパスを受け付けた。このパスは切り出しの検証・
AI への送信の対応表・スナップショットの読み取りに使う。パスでは制御文字（C0・DEL・C1）・
双方向の制御文字・行と段落の区切りをすべて拒否する。自由記述（理由・ラベル等）の検査は
変えない（改行・タブを許す）。値はすべて固定の合成値。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_adapters import audit_review
from aegis_adapters.audit_review import (
    Endpoint,
    Slice,
    SliceRejected,
    Span,
    check_rel_path,
    read_snapshot_text,
)

C0 = [chr(c) for c in range(0x20)]
C1 = [chr(c) for c in range(0x80, 0xA0)]
BIDI = ["\u061c", "\u200e", "\u200f", *(chr(c) for c in range(0x202A, 0x202F))]
BIDI += [chr(c) for c in range(0x2066, 0x206A)]
SEPARATORS = ["\u2028", "\u2029"]
BAD_CHARS = [*C0, "\x7f", *C1, *BIDI, *SEPARATORS]
POSITIONS = ["app/v{}.py", "app/v.py{}", "{}app/v.py", "app{}/v.py"]

GOOD_PATHS = [
    "app/views.py",
    "app/views/a b.py",
    "src/main.go",
    "パッケージ/モジュール.py",
    "app/café.py",
    "a/b/c/d/e/f.ts",
    "README",
    ".hidden/x.py",
]


@pytest.mark.parametrize("ch", ["\t", "\n", "\r"])
def test_tab_newline_cr_in_path_is_rejected(ch: str) -> None:
    """修正前に受理されていた 3 文字（AL-083 の記録）。"""
    with pytest.raises(SliceRejected, match="path_invalid"):
        check_rel_path(f"app/views.py{ch}")
    with pytest.raises(SliceRejected, match="path_invalid"):
        check_rel_path(f"app/vi{ch}ews.py")


@pytest.mark.parametrize("ch", BAD_CHARS, ids=lambda c: f"U+{ord(c):04X}")
@pytest.mark.parametrize("pos", POSITIONS)
def test_every_control_or_bidi_char_in_path_is_rejected(ch: str, pos: str) -> None:
    with pytest.raises(SliceRejected, match="path_invalid"):
        check_rel_path(pos.format(ch))


@pytest.mark.parametrize("path", GOOD_PATHS)
def test_ordinary_paths_are_still_accepted(path: str) -> None:
    assert check_rel_path(path) == path


def test_slice_with_newline_path_is_rejected_by_validate() -> None:
    sl = Slice(
        id="t/x",
        entry=None,
        sink=Endpoint("app/views.py\n", 9, "os.system"),
        spans=(Span("app/views.py\n", 3, 9),),
    )
    with pytest.raises(SliceRejected, match="path_invalid"):
        sl.validate()
    entry_tab = Slice(
        id="t/x",
        entry=Endpoint("app/in\tput.py", 1, "request.args"),
        sink=Endpoint("app/views.py", 9, "os.system"),
        spans=(Span("app/views.py", 3, 9),),
    )
    with pytest.raises(SliceRejected, match="path_invalid"):
        entry_tab.validate()


def test_snapshot_read_refuses_newline_path(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "v.py").write_text("x = 1\n", encoding="utf-8")
    assert read_snapshot_text(tmp_path, "app/v.py") == "x = 1\n"
    with pytest.raises(SliceRejected, match="path_invalid"):
        read_snapshot_text(tmp_path, "app/v.py\n")


def test_free_text_check_is_unchanged() -> None:
    """自由記述の検査（`_CTRL`）は改行・タブ・CR を許したまま（理由・再現テストの本文に要る）。"""
    for ok in ("line1\nline2", "a\tb", "a\r\nb", "日本語の理由"):
        assert audit_review._CTRL.search(ok) is None
    for bad in ("\x00", "\x07", "\x0b", "\x0c", "\x1b", "\x7f"):
        assert audit_review._CTRL.search(bad) is not None
    label_ok = Slice(
        id="t/x",
        entry=None,
        sink=Endpoint("app/views.py", 9, "os.system\tcall"),
        spans=(Span("app/views.py", 3, 9),),
    )
    assert label_ok.validate() is label_ok
