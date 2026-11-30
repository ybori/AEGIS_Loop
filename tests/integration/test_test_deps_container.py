"""AL-042: 実 PyPI から wheel を導入し、隔離コンテナで依存つきの合成テストを実行する。

docker（固定イメージ取得済み）と PyPI への到達が必要。どちらかが無ければ SKIP する
（安全境界の判定はネットワーク不要の tests/unit/test_test_deps.py で行うため safety ではない）。
"""

import shutil
import subprocess
import urllib.request
from pathlib import Path

import pytest

from aegis_api.test_deps import DEFAULT_INDEX, UvInstaller
from aegis_api.test_runner import (
    TEST_IMAGE,
    ContainerUnittestRunner,
    DependencyUnittestRunner,
    PreparedDependencyRunner,
)
from aegis_core.verification import TestOutcome as Outcome

USES_DEP = (
    "import unittest\n\nimport six\n\n\nclass T(unittest.TestCase):\n"
    "    def test_dep(self):\n"
    "        self.assertEqual(six.__version__, '1.17.0')\n"
    "        self.assertTrue(six.PY3)\n"
)


def _ready() -> str | None:
    docker = shutil.which("docker")
    if not docker or not shutil.which("uv"):
        return "docker or uv unavailable"
    try:
        r = subprocess.run(  # noqa: S603
            [docker, "image", "inspect", TEST_IMAGE], capture_output=True, timeout=20, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return "docker unavailable"
    if r.returncode != 0:
        return "pinned image unavailable"
    try:
        with urllib.request.urlopen(f"{DEFAULT_INDEX}/six/", timeout=10) as resp:  # noqa: S310
            if resp.status != 200:
                return "PyPI unreachable"
    except OSError:
        return "PyPI unreachable"
    return None


_REASON = _ready()
pytestmark = pytest.mark.skipif(_REASON is not None, reason=_REASON or "")


def _snap(root: Path) -> Path:
    (root / "tests").mkdir(parents=True)
    (root / "tests" / "__init__.py").write_text("")
    (root / "tests" / "test_dep.py").write_text(USES_DEP)
    (root / "requirements.txt").write_text("six==1.17.0\n")
    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    return root


def test_wheel_installed_from_pypi_makes_dependent_suite_pass(tmp_path: Path) -> None:
    snap = _snap(tmp_path / "base")
    # 依存なしでは import に失敗する（= 従来は検証できなかった）
    assert ContainerUnittestRunner(timeout=120).run(snap) is Outcome.FAILED
    runner = DependencyUnittestRunner(installer=UvInstaller(timeout=120), timeout=120)
    prepared = runner.prepare(snap, tmp_path / "deps")
    assert isinstance(prepared, PreparedDependencyRunner), prepared
    assert prepared.installed.distributions == ("six-1.17.0",)
    assert prepared.run(snap) is Outcome.PASSED
    # 依存はコンテナから書き換えられない（読み取り専用マウント）。導入時のダイジェストのまま
    assert prepared.run(snap) is Outcome.PASSED
