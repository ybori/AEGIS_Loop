"""AL-029: 性能計測スクリプトの合成生成（Docker 非依存部分）。"""

import importlib.util
from pathlib import Path

import pytest

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]


def _load():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(
        "measure_static", ROOT / "scripts" / "measure_static.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_generate_repo_line_count(tmp_path: Path) -> None:
    mod = _load()
    total = mod.generate_repo(tmp_path / "r", files=5, lines_per_file=10)
    assert total > 50
    assert len(list((tmp_path / "r").glob("*.py"))) == 5


def test_generated_repo_has_finding_pattern(tmp_path: Path) -> None:
    mod = _load()
    mod.generate_repo(tmp_path / "r", files=1, lines_per_file=5)
    text = (tmp_path / "r" / "mod_0.py").read_text()
    assert "shell=True" in text  # 期待指摘が入る
