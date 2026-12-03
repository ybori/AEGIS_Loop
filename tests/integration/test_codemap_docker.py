"""AL-048: 実 Docker（固定 Semgrep イメージの python3、隔離テンプレート）でのコードの地図の抽出。

Docker・イメージが無ければ skip。safety 付き（AL-115、SKIP 不可）。（出力の検証・打ち切りの
扱いは tests/security/test_codemap_untrusted.py が Docker なしで保証する）。
コンテナ内（Python 3.12）の出力が、ホスト（Python 3.13）で同じ解析器を動かした結果と一致することと、
フィクスチャの経路が切り出せることを確かめる。
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.codemap import analyzer as A
from aegis_adapters.codemap.model import parse_codemap
from aegis_adapters.codemap.runner import IMAGE_REF, run_codemap
from aegis_adapters.codemap.slicer import build_slices

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "codemap-cases"


def _image_present() -> bool:
    exe = shutil.which("docker")
    if exe is None:
        return False
    return (
        subprocess.run(  # noqa: S603
            [exe, "image", "inspect", IMAGE_REF], capture_output=True, timeout=30, check=False
        ).returncode
        == 0
    )


# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = [
    pytest.mark.safety,
    pytest.mark.skipif(not _image_present(), reason="docker or pinned image unavailable"),
]


def test_codemap_in_container_matches_host(tmp_path: Path) -> None:
    snap = tmp_path / "snap"
    shutil.copytree(FIXTURES, snap)
    for p in [snap, *snap.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    run = run_codemap(snap)
    assert run.codemap is not None, run.problems
    assert run.complete and run.problems == ()
    host = parse_codemap(json.dumps(A.analyze(snap)))
    assert run.codemap == host
    ss = build_slices(run.codemap)
    pairs = {
        (s.entry.qual, s.sink.path)
        for s in ss.slices
        if s.kind == "entry" and s.entry is not None and s.sink is not None
    }
    assert ("ping", "flaskapp/utils.py") in pairs
    assert ("lookup", "wrapapp/lib/db.py") in pairs
    assert ("calculator", "llmapp/tools.py") in pairs
