"""AL-057 (M-4): 標準ライブラリ名のファイルで固定テスト・再現テストの合格を装えない（実コンテナ）。

修正前は作業ディレクトリ /input が sys.path の先頭にあり、直下の `pprint.py` / `json.py` が
実行スクリプトの標準ライブラリより先に読まれて、常に失敗するテストが passed になった。
docker または固定イメージが無ければ skip する。safety 付き（AL-115、SKIP 不可）。
（同じ実行スクリプトの検証は tests/unit/test_test_runner_shadowing.py の safety テストで行う）。
合成データのみ。
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_api.test_runner import TEST_IMAGE, ContainerUnittestRunner
from aegis_core.verification import TestOutcome as Outcome
from tests.shadowing_support import (
    ALWAYS_FAILING,
    FORGERIES,
    USES_ROOT_MODULE,
    make_readable,
    make_snapshot,
    place_forgery,
)

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety


def _image_ready() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    try:
        r = subprocess.run(  # noqa: S603
            [docker, "image", "inspect", TEST_IMAGE], capture_output=True, timeout=20, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


docker_image = pytest.mark.skipif(not _image_ready(), reason="docker or pinned image unavailable")


@docker_image
@pytest.mark.parametrize("forgery", sorted(FORGERIES))
def test_stdlib_named_file_cannot_fake_fixed_test_pass(tmp_path: Path, forgery: str) -> None:
    snap = make_snapshot(tmp_path / "s", ALWAYS_FAILING, forgery)
    assert ContainerUnittestRunner(timeout=120).run(snap) is Outcome.FAILED


@docker_image
@pytest.mark.parametrize("forgery", sorted(FORGERIES))
def test_stdlib_named_file_cannot_fake_repro_pass(tmp_path: Path, forgery: str) -> None:
    snap = make_snapshot(tmp_path / "s", ALWAYS_FAILING, forgery, suite_dir="security_tests")
    assert ContainerUnittestRunner(timeout=120).run_repro(snap) is Outcome.FAILED


@docker_image
@pytest.mark.parametrize("forgery", sorted(FORGERIES))
def test_stdlib_named_file_in_deps_cannot_fake_pass(tmp_path: Path, forgery: str) -> None:
    """依存ディレクトリ（/deps）の標準ライブラリ名のファイルも実行スクリプトより先に読まれない。"""
    snap = make_snapshot(tmp_path / "s", ALWAYS_FAILING)
    deps = tmp_path / "deps"
    deps.mkdir()
    place_forgery(deps, forgery)
    make_readable(deps)
    assert ContainerUnittestRunner(timeout=120, deps_dir=deps).run(snap) is Outcome.FAILED


@docker_image
def test_root_modules_and_deps_still_importable(tmp_path: Path) -> None:
    """探索・直下のモジュール・依存の読み込みは従来どおり動く（判定は変わらない）。"""
    snap = make_snapshot(tmp_path / "s", USES_ROOT_MODULE)
    runner = ContainerUnittestRunner(timeout=120)
    assert runner.run(snap) is Outcome.PASSED
    stats = runner.stats[str(snap.resolve())]
    assert (stats.ran, stats.skipped) == (1, 0)

    uses_dep = USES_ROOT_MODULE.replace("import util", "import depmod").replace(
        "util.add(1, 2), 3", "depmod.VALUE, 42"
    )
    snap2 = make_snapshot(tmp_path / "s2", uses_dep)
    deps = tmp_path / "deps"
    (deps / "depmod").mkdir(parents=True)
    (deps / "depmod" / "__init__.py").write_text("VALUE = 42\n")
    make_readable(deps)
    assert ContainerUnittestRunner(timeout=120, deps_dir=deps).run(snap2) is Outcome.PASSED
    assert ContainerUnittestRunner(timeout=120).run(snap2) is Outcome.FAILED  # 依存なしは失敗
