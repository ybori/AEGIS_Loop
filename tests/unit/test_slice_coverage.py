"""切り出しの網羅率（scripts/slice_coverage.py）の数え方。固定の合成データのみ。"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

from aegis_adapters.audit_review import load_slices_json

ROOT = Path(__file__).resolve().parents[2]


def _load() -> ModuleType:
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location(
        "slice_coverage", ROOT / "scripts" / "slice_coverage.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _slice(sid: str, path: str, start: int, end: int) -> dict[str, object]:
    return {
        "id": sid,
        "entry": None,
        "sink": {"path": path, "line": start, "label": "file-window"},
        "spans": [[path, start, end]],
        "class_hint": None,
    }


def test_coverage_is_exact_per_location_and_any_per_advisory() -> None:
    mod = _load()
    bo = mod.bo
    slices = load_slices_json(
        {
            "slices": [
                _slice("a/1", "x.py", 10, 20),
                _slice("a/2", "x.py", 15, 30),  # 重なり: 行数は和集合で数える
                _slice("b/1", "y.py", 1, 5),
            ]
        }
    )
    truths = [
        bo.Truth("a", "x.py", 20, "sql-injection", True, advisory="A1"),
        bo.Truth("a", "x.py", 31, "sql-injection", True, advisory="A1"),  # 範囲外（許容幅なし）
        bo.Truth("b", "z.py", 3, "xss", False, advisory="B1"),  # 別ファイル
        bo.Truth("c", "x.py", 12, "xss", True, advisory="C1"),  # 対象が違う切り出しは数えない
    ]
    got = mod.coverage(slices, truths)
    assert got["all"] == {
        "locations": 4,
        "locations_covered": 1,
        "advisories": 3,
        "advisories_covered": 1,
    }
    assert got["detectable_locations"]["locations"] == 3
    assert got["detectable_advisories"]["advisories"] == 2
    assert got["lines_read_per_target"] == {"a": 21, "b": 5}
    assert got["lines_read_total"] == 26
    assert [r["covered"] for r in got["items"]] == [True, False, False, False]
