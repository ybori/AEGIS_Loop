"""コードの地図 → AI レビュー入力の書き出し（scripts/codemap_export_slices.py）の対応表。"""

from __future__ import annotations

import importlib.util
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
