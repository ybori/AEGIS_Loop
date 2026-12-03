"""AL-123: AL-072 の誤拒否の測定（scripts/al072_false_reject.py）の試験。

固定の合成データのみ。

測定の前提（禁止語の分け方・製品の正規表現の差し替えと復元・差分の作り方）が崩れていないことを確かめる。
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

from aegis_core import patching

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def mod() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "al072_false_reject", ROOT / "scripts" / "al072_false_reject.py"
    )
    assert spec is not None and spec.loader is not None
    m = importlib.util.module_from_spec(spec)
    # dataclass は読み込み中のモジュールを sys.modules から引く
    sys.modules[spec.name] = m
    spec.loader.exec_module(m)
    return m


def test_split_terms_matches_al072(mod: ModuleType) -> None:
    old, added = mod.split_terms()
    assert added[0] == r"\b_getframe" and len(added) == 25
    assert old + added == list(patching._WEAKEN_TERMS)
    assert r"\bunittest\b" in old and r"\b__import__\b" in added


def test_split_terms_refuses_changed_list(mod: ModuleType) -> None:
    with pytest.raises(SystemExit):
        mod.split_terms((r"\bskip\b",))
    with pytest.raises(SystemExit):
        mod.split_terms((r"\bskip\b", r"\b_getframe"))


def test_patched_pattern_changes_verdict_and_is_restored(mod: ModuleType) -> None:
    old, added = mod.split_terms()
    diff = mod.make_diff("app/x.py", "a = 1\n", "import sys\na = sys._getframe(0)\n")
    saved = patching._TEST_WEAKENING
    with mod.weakening_pattern(mod.compile_terms(old)):
        assert mod.rejection_code(diff) is None
    with mod.weakening_pattern(mod.compile_terms(old + added)):
        assert mod.rejection_code(diff) == "test_weakening"
    assert patching._TEST_WEAKENING is saved
    # 差し替えない状態（製品の今の語）でも拒否される
    assert mod.rejection_code(diff) == "test_weakening"


def test_pattern_restored_after_exception(mod: ModuleType) -> None:
    saved = patching._TEST_WEAKENING
    with pytest.raises(RuntimeError), mod.weakening_pattern(mod.compile_terms([r"x"])):
        raise RuntimeError
    assert patching._TEST_WEAKENING is saved


def test_line_hits_uses_nfkc(mod: ModuleType) -> None:
    _, added = mod.split_terms()
    pat = mod.compile_terms(added)
    assert mod.line_hits(pat, "+x = sys.ｆ_back")  # 全角は NFKC で f_back になる
    assert not mod.line_hits(pat, "+x = feedback")


def test_make_diff_is_accepted_for_plain_fix(mod: ModuleType) -> None:
    diff = mod.make_diff("app/x.py", "def f(a):\n    return eval(a)\n", "def f(a):\n    return a\n")
    assert diff.startswith("diff --git a/app/x.py b/app/x.py\n--- a/app/x.py\n+++ b/app/x.py\n@@")
    assert mod.rejection_code(diff) is None


def test_measurement_runs_on_fixed_fixtures(mod: ModuleType) -> None:
    pairs = mod.measure_pairs()
    assert len(pairs) == len(mod.pair_names()) >= 8
    corpus = mod.measure_corpus()
    assert corpus.files > 0 and corpus.lines > 0
    assert corpus.new_only_hit_files <= corpus.files
