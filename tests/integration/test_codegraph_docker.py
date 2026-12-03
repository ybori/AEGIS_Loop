"""AL-088: 実 Docker（固定 Semgrep イメージの python3、隔離テンプレート）でのコードのグラフの抽出。

Docker・イメージが無ければ skip（test_codemap_docker.py と同じ扱い。出力の検証は
tests/security/test_codegraph_untrusted.py が Docker なしで保証する）。コンテナ内（Python 3.12）の
グラフの項目が、ホストで同じ解析器を動かした結果と一致し、ファイルをまたぐ流れを問い合わせで得られることを確かめる。
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.codemap import analyzer as A
from aegis_adapters.codemap.graph import CodeGraph
from aegis_adapters.codemap.model import parse_codemap
from aegis_adapters.codemap.runner import IMAGE_REF, run_codemap

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "codegraph-app"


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


def test_codegraph_in_container_matches_host(tmp_path: Path) -> None:
    snap = tmp_path / "snap"
    shutil.copytree(FIXTURES, snap)
    for p in [snap, *snap.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    run = run_codemap(snap)
    assert run.codemap is not None, run.problems
    assert run.complete and run.problems == ()
    host = parse_codemap(json.dumps(A.analyze(snap)))
    assert run.codemap == host
    assert run.codemap.flows and run.codemap.gaps and run.codemap.sources
    cm = run.codemap
    report = next(f.fid for f in cm.functions if f.qual == "report")
    (src,) = [s.sid for s in cm.sources if s.fid == report]
    res = CodeGraph(cm).query("flows_to", {"source": src, "sink_kind": "command", "max_depth": 6})
    assert res["ok"] and res["result"]["status"] == "found" and res["complete"]
    assert len({s["path"] for s in res["result"]["paths"][0]["steps"]}) == 3
