"""ADR-018: 実 Docker でのラッパー推定 + 生成規則（合成コード）。

Docker が無ければ skip。safety 付き（AL-115、SKIP 不可）。（生成規則の検証・PARTIAL の扱いは
tests/unit/test_wrapper_sinks.py と tests/contract/test_semgrep_wrapper_sinks.py が保証する）。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_adapters.semgrep import DockerRunner, SemgrepScanner
from aegis_core.states import ScannerRunStatus
from tests.integration.test_semgrep_docker import IMAGE_PIN, docker

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety

FILES = {
    "core/__init__.py": "",
    "core/helpers.py": (
        "import os\n"  # 1
        "import shlex\n"  # 2
        "\n"  # 3
        "def run_cmd(cmd):\n"  # 4
        "    return os.popen(cmd).read()\n"  # 5
        "\n"  # 6
        "def run_safe(c):\n"  # 7
        "    return os.system('ls ' + shlex.quote(c))\n"  # 8
        "\n"  # 9
        "def calc(expr):\n"  # 10
        "    return eval(expr)\n"  # 11
    ),
    "core/views.py": (
        "from core import helpers\n"  # 1
        "from core.helpers import calc as c\n"  # 2
        "\n"  # 3
        "class Query:\n"  # 4
        "    def resolve_debug(self, info, arg=None):\n"  # 5
        "        return helpers.run_cmd('ps {}'.format(arg))\n"  # 6
        "\n"  # 7
        "    def resolve_health(self, info):\n"  # 8
        "        return helpers.run_cmd('uptime')\n"  # 9
        "\n"  # 10
        "    def resolve_ls(self, info, d):\n"  # 11
        "        return helpers.run_safe(d)\n"  # 12
        "\n"  # 13
        "def compute(q):\n"  # 14
        "    return c(expr=q)\n"  # 15
        "\n"  # 16
        "def unrelated(cursor, q):\n"  # 17
        "    return cursor.run_cmd(q)\n"  # 18
    ),
}


def _image_present() -> bool:
    import shutil
    import subprocess

    exe = shutil.which("docker")
    if exe is None:
        return False
    return (
        subprocess.run(  # noqa: S603
            [exe, "image", "inspect", IMAGE_PIN.image_ref],
            capture_output=True,
            timeout=30,
            check=False,
        ).returncode
        == 0
    )


def _snapshot(tmp_path: Path) -> Path:
    root = tmp_path / "snap"
    for rel, text in FILES.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


@docker
def test_wrapper_call_sites_found_across_files(tmp_path: Path) -> None:
    if not _image_present():
        pytest.skip("semgrep image unavailable")
    snap = _snapshot(tmp_path)
    result = SemgrepScanner(DockerRunner(), wrapper_sinks=True).scan(
        ScanRequest(snap, "python-static-v1", "p")
    )
    assert result.status is ScannerRunStatus.SUCCESS, result.notes
    wrapped = {
        (o.rule_id, o.relative_path, o.line)
        for o in result.observations
        if o.rule_id.startswith("aegis.python.wrapped-sink.")
    }
    assert wrapped == {
        ("aegis.python.wrapped-sink.command", "core/views.py", 6),  # 別ファイルのラッパー
        ("aegis.python.wrapped-sink.code-eval", "core/views.py", 15),  # 別名 + キーワード引数
    }
    # 固定ルールはラッパー内のシンクを従来どおり指摘する
    base = {(o.rule_id, o.relative_path, o.line) for o in result.observations} - wrapped
    assert ("aegis.python.subprocess-shell-true", "core/helpers.py", 5) in base


@docker
def test_disabled_prepass_reports_no_wrapped_sinks(tmp_path: Path) -> None:
    if not _image_present():
        pytest.skip("semgrep image unavailable")
    snap = _snapshot(tmp_path)
    result = SemgrepScanner(DockerRunner(), wrapper_sinks=False).scan(
        ScanRequest(snap, "python-static-v1", "p")
    )
    assert result.status is ScannerRunStatus.SUCCESS
    assert not [o for o in result.observations if "wrapped-sink" in o.rule_id]
