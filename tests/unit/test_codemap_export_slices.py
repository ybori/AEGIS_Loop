"""コードの地図 → AI レビュー入力の書き出し（scripts/codemap_export_slices.py）の対応表。"""

from __future__ import annotations

import importlib.util
import itertools
import sys
from pathlib import Path
from types import ModuleType

from aegis_adapters.audit_review import HYPOTHESIS_CLASSES
from aegis_adapters.codemap import SINK_KINDS

ROOT = Path(__file__).resolve().parents[2]


def _load() -> ModuleType:
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location(
        "codemap_export_slices", ROOT / "scripts" / "codemap_export_slices.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_kind_hint_covers_every_sink_kind_exactly() -> None:
    mod = _load()
    assert set(mod.KIND_HINT) == set(SINK_KINDS)


def test_kind_hint_values_are_allowed_classes() -> None:
    mod = _load()
    for v in mod.KIND_HINT.values():
        assert v is None or v in HYPOTHESIS_CLASSES


def test_file_windows_respect_review_limits() -> None:
    from aegis_adapters.audit_review import MAX_INPUT_CODE_CHARS, MAX_SPAN_LINES

    mod = _load()
    text = "\n".join(("x" * (i % 200 + 1)) for i in range(1, 2001))
    wins = mod.file_windows(text)
    assert wins[0][0] == 1 and wins[-1][1] == 2000
    for (_a, b), (c, _d) in itertools.pairwise(wins):
        assert c == b + 1  # 連続・重なりなし
    lines = text.splitlines()
    for a, b in wins:
        assert b - a + 1 <= MAX_SPAN_LINES
        numbered = "\n".join(f"{n}: {lines[n - 1]}" for n in range(a, b + 1))
        assert len(numbered) <= MAX_INPUT_CODE_CHARS


def test_file_pass_ranks_and_respects_budget(tmp_path: Path) -> None:
    mod = _load()
    (tmp_path / "pkg").mkdir()
    for name, n in (("auth.py", 50), ("util.py", 40), ("views.py", 30)):
        (tmp_path / "pkg" / name).write_text("pass\n" * n, encoding="utf-8")
    modules = [("pkg/auth.py", 50), ("pkg/util.py", 40), ("pkg/views.py", 30)]
    out = mod.file_pass("t", tmp_path, modules, {"pkg/views.py": 2}, budget=85)
    paths = [s["sink"]["path"] for s in out]
    # auth（語 1 つ = 5 点）→ views（危険な呼び出し 2）。util は 0 点なので読まない。
    assert paths == ["pkg/auth.py", "pkg/views.py"]
    assert all(s["id"].startswith("t/file-") and s["class_hint"] is None for s in out)
    out2 = mod.file_pass("t", tmp_path, modules, {"pkg/views.py": 2}, budget=60)
    assert [s["sink"]["path"] for s in out2] == ["pkg/auth.py"]
