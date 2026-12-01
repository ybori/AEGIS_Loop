"""盲検査読の補助（scripts/blind_review_shards.py）: 結果の戻し方。"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "blind_review_shards", ROOT / "scripts" / "blind_review_shards.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _h(target: str, path: str, line: int) -> dict[str, object]:
    return {"target": target, "class": "xss", "path": path, "line": line, "confidence": "low"}


def test_merge_places_inside_spans_only_and_balances(tmp_path: Path) -> None:
    mod = _load()
    slices = {
        "slices": [
            {"id": "t/a", "spans": [["x.py", 1, 10]]},
            {"id": "t/b", "spans": [["x.py", 5, 20]]},
            {"id": "u/c", "spans": [["x.py", 1, 100]]},
        ]
    }
    (tmp_path / "s.json").write_text(json.dumps(slices), encoding="utf-8")
    hyps = [_h("t", "x.py", 6), _h("t", "x.py", 7), _h("t", "x.py", 50), _h("t", "y.py", 3)]
    (tmp_path / "h.json").write_text(json.dumps(hyps), encoding="utf-8")
    mod.merge(tmp_path / "s.json", tmp_path / "o.json", [tmp_path / "h.json"])
    out = json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))
    assert set(out) == {"t/a", "t/b", "u/c"}
    # 他の対象（u）には割り当てない。範囲外（x.py:50, y.py）は捨てる。
    assert out["u/c"]["hypotheses"] == []
    assert len(out["t/a"]["hypotheses"]) == 1
    assert len(out["t/b"]["hypotheses"]) == 1
    assert "target" not in out["t/a"]["hypotheses"][0]
