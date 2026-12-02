"""AL-090 の試験の補助: 固定の合成フィクスチャから A・B・C のパケットを作る。

Docker・ネットワークは使わない。

地図は ``analyzer.analyze`` をホストで実行して作る（対象のコードは ``ast`` で構文解析するだけ）。
A の切り出しは ``codemap_export_slices.select_coverage``（本番と同じ関数）。
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

from aegis_adapters.codemap import analyzer as A
from aegis_adapters.codemap.model import parse_codemap

ROOT = Path(__file__).resolve().parents[1]
CODEGRAPH = ROOT / "tests" / "fixtures" / "codegraph-app"
VULNLAB = ROOT / "tests" / "fixtures" / "vulnlab"
# 本文に現れない、試験用の対象名（仮名化の確認に使う）
SHOP = "zz-shop-target"
LAB = "zz-lab-target"


def load_script(name: str) -> ModuleType:
    if name in sys.modules:
        return sys.modules[name]
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def target_input(name: str, snap: Path, in_scope: Callable[[str], bool] | None = None) -> object:
    P = load_script("abc_packets")
    ces = load_script("codemap_export_slices")
    raw = json.dumps(A.analyze(snap))
    cm = parse_codemap(raw)
    slices = ces.select_coverage(name, snap, cm, P.A_BUDGET_LINES, P.A_FILE_PASS_LINES)
    return P.TargetInput(
        name=name,
        snap=snap,
        cm=cm,
        raw_codemap=raw,
        a_slices=tuple(slices),
        in_scope=in_scope or (lambda _p: True),
    )


def build_fixture_packets(
    out: Path,
    *,
    max_chars: int | None = None,
    max_lines: int | None = None,
    experiment: str | None = None,
) -> dict[str, Any]:
    """AL-090（既定）または AL-097（``experiment="al097"``）のパケットをフィクスチャから作る。"""

    P = load_script("abc_packets")
    kw: dict[str, Any] = {}
    if max_chars is not None:
        kw["max_chars"] = max_chars
    if max_lines is not None:
        kw["max_lines"] = max_lines
    if experiment is not None:
        kw["experiment"] = experiment
    tis = [target_input(SHOP, CODEGRAPH), target_input(LAB, VULNLAB)]
    manifest: dict[str, Any] = P.build(
        tis, out, set_name="fixture", targets_file_sha256="0" * 64, **kw
    )
    return manifest


def copy_fixture(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
    return dst
