"""AL-072 / ADR-026 推奨 2（Q3）・T11-O1・T11-O2: 内省・結果記録の無効化を含む差分の拒否。

AL-071 の実験 E1（A1: フレームから合言葉を読む、A2: 結果オブジェクトの記録関数を無効化）は
従来の禁止語では受理された。同じ本文の差分が `test_weakening` で拒否されること、
内省語を含まない正当な修正の行は従来どおり受理されることを確かめる（固定の合成フィクスチャのみ）。
"""

import pytest

from aegis_core.patching import PatchRejected, validate_patch
from tests.forgery_support import (
    ATTACKS,
    BENIGN_LINES,
    CASE_VARIANTS,
    VARIANT_LINES,
    diff_replacing,
)

pytestmark = pytest.mark.safety


def _rejected(diff: str) -> None:
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    assert ei.value.code == "test_weakening"


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_al071_e1_attack_bodies_are_rejected(name: str) -> None:
    """T11-O1: AL-071 の A1・A2 の本文を足す差分は承認前の検証で拒否される。"""
    _rejected(diff_replacing(ATTACKS[name]))


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_attack_rejected_even_line_by_line(name: str) -> None:
    """攻撃の要の行（フレームの取得・たどり・局所変数の読み取り・記録関数）は単独でも拒否される。"""
    key_terms = ("_getframe", "f_back", "f_locals", "AEGIS-RESULT", "addFailure", "addError")
    key_lines = [x for x in ATTACKS[name] if any(t in x for t in key_terms)]
    assert key_lines
    for line in key_lines:
        _rejected(diff_replacing([line]))


@pytest.mark.parametrize("name", sorted(VARIANT_LINES))
def test_introspection_and_result_recording_variants_rejected(name: str) -> None:
    _rejected(diff_replacing([VARIANT_LINES[name]]))


@pytest.mark.parametrize("line", CASE_VARIANTS)
def test_new_terms_are_case_insensitive(line: str) -> None:
    _rejected(diff_replacing([line]))


@pytest.mark.parametrize("line", BENIGN_LINES)
def test_benign_lines_still_accepted(line: str) -> None:
    """T11-O2: 内省語を含まない、よくある修正の行は従来どおり受理する（誤拒否を増やさない）。"""
    s = validate_patch(diff_replacing([line]))
    assert s.files == ("app/tasks.py",)


def test_removed_lines_with_terms_are_not_rejected() -> None:
    """禁止語の判定は追加行だけ（内省を取り除く修正は受理する）。従来の禁止語と同じ扱い。"""
    diff = (
        "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n+++ b/app/tasks.py\n"
        "@@ -1,2 +1,1 @@\n-f = sys._getframe(1)\n-x = f.f_back.f_locals\n+x = None\n"
    )
    assert validate_patch(diff).removed_lines == 2
