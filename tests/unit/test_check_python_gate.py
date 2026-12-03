"""AL-115 / G7-F4: scripts/check-python.sh（安全試験の SKIP 関門）そのものの試験。

小さな合成の試験木（このリポジトリの tests/conftest.py を写したもの）に対して実際の
scripts/check-python.sh を動かし、終了コードと出力を確かめる。

- 項目単位の SKIP・XFAIL（safety）は関門で失敗する。
- モジュールごとの SKIP（``allow_module_level=True``・モジュール直下の ``importorskip``）でも、
  safety のモジュールなら失敗する（以前は項目が作られず JUnit に印が残らないため素通りだった）。
- safety でない試験の SKIP（項目・モジュール）は失敗にしない。
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts" / "check-python.sh"
_OPTS = ("-p", "no:cacheprovider", "-q")

# 合成の試験木の設定（safety マーカーの登録だけ）
_INI = "[pytest]\nmarkers =\n    safety: synthetic\n"

_SAFETY_OK = (
    "import pytest\n\npytestmark = pytest.mark.safety\n\n\ndef test_ok():\n    assert True\n"
)
_PLAIN_ITEM_SKIP = (
    "import pytest\n\n\n@pytest.mark.skip(reason='plain')\ndef test_plain_skip():\n    pass\n"
)
_PLAIN_MODULE_SKIP = (
    "import pytest\n\npytest.skip('plain module', allow_module_level=True)\n\n\n"
    "def test_never():\n    pass\n"
)


def _run_gate(tmp_path: Path, files: dict[str, str]) -> subprocess.CompletedProcess[str]:
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "pytest.ini").write_text(_INI, encoding="utf-8")
    shutil.copyfile(ROOT / "tests" / "conftest.py", tree / "conftest.py")
    for name, body in files.items():
        (tree / name).write_text(body, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST_")}
    bash = shutil.which("bash")
    assert bash is not None
    return subprocess.run(  # noqa: S603
        [
            bash,
            str(GATE),
            str(tree),
            "-c",
            str(tree / "pytest.ini"),
            "--rootdir",
            str(tree),
            *_OPTS,
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def test_gate_passes_when_only_non_safety_tests_skip(tmp_path: Path) -> None:
    r = _run_gate(
        tmp_path,
        {
            "test_safe.py": _SAFETY_OK,
            "test_plain_item.py": _PLAIN_ITEM_SKIP,
            "test_plain_module.py": _PLAIN_MODULE_SKIP,
        },
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert "safety tests: no skips" in r.stdout


def test_gate_fails_on_item_level_safety_skip(tmp_path: Path) -> None:
    body = (
        "import pytest\n\npytestmark = pytest.mark.safety\n\n\n"
        "@pytest.mark.skipif(True, reason='image missing')\ndef test_needs_image():\n    pass\n"
    )
    r = _run_gate(tmp_path, {"test_safe.py": _SAFETY_OK, "test_item.py": body})
    assert r.returncode != 0
    assert "safety tests skipped (release-blocking)" in r.stdout
    assert "test_needs_image" in r.stdout


def test_gate_fails_on_runtime_skip_inside_safety_test(tmp_path: Path) -> None:
    body = (
        "import pytest\n\npytestmark = pytest.mark.safety\n\n\n"
        "def test_body_skip():\n    pytest.skip('semgrep image unavailable')\n"
    )
    r = _run_gate(tmp_path, {"test_body.py": body})
    assert r.returncode != 0
    assert "test_body_skip" in r.stdout


def test_gate_fails_on_safety_xfail(tmp_path: Path) -> None:
    body = (
        "import pytest\n\n\n@pytest.mark.safety\n@pytest.mark.xfail(reason='x')\n"
        "def test_xf():\n    assert False\n"
    )
    r = _run_gate(tmp_path, {"test_safe.py": _SAFETY_OK, "test_xf.py": body})
    assert r.returncode != 0
    assert "test_xf" in r.stdout


def test_gate_fails_on_safety_module_skipped_with_allow_module_level(tmp_path: Path) -> None:
    body = (
        "import pytest\n\npytestmark = pytest.mark.safety\n\n"
        "pytest.skip('docker unavailable', allow_module_level=True)\n\n\n"
        "def test_never():\n    pass\n"
    )
    r = _run_gate(tmp_path, {"test_safe.py": _SAFETY_OK, "test_mod.py": body})
    assert r.returncode != 0
    assert "safety tests: no skips" not in r.stdout
    assert "safety module skipped at collection" in r.stdout
    assert "docker unavailable" in r.stdout


def test_gate_fails_on_safety_module_with_module_level_importorskip(tmp_path: Path) -> None:
    # importorskip が pytestmark より前にあっても（印が付く前に SKIP しても）見逃さない
    body = (
        "import pytest\n\npytest.importorskip('aegis_al115_no_such_module')\n\n"
        "pytestmark = pytest.mark.safety\n\n\ndef test_never():\n    pass\n"
    )
    r = _run_gate(tmp_path, {"test_safe.py": _SAFETY_OK, "test_imp.py": body})
    assert r.returncode != 0
    assert "safety tests: no skips" not in r.stdout
    assert "safety module skipped at collection" in r.stdout


def test_gate_fails_on_module_skip_when_safety_is_only_a_decorator(tmp_path: Path) -> None:
    body = (
        "import pytest\nfrom pytest import mark\n\n"
        "pytest.skip('x', allow_module_level=True)\n\n\n"
        "@mark.safety\ndef test_never():\n    pass\n"
    )
    r = _run_gate(tmp_path, {"test_dec.py": body})
    assert r.returncode != 0
    assert "safety module skipped at collection" in r.stdout


@pytest.mark.parametrize(
    "declare",
    [
        "m = pytest.mark\npytestmark = m.safety\n",
        "pytestmark = getattr(pytest.mark, 'safety')\n",
        "marks = pytest.mark\n\n\n@marks.safety\ndef test_marked():\n    pass\n",
    ],
    ids=["alias", "getattr", "alias-decorator"],
)
def test_gate_fails_on_module_skip_when_safety_is_aliased(tmp_path: Path, declare: str) -> None:
    """別名・getattr の safety でも、モジュールごとの SKIP を失敗にする（AL-101 再レビュー R1-N5）。

    以前の判定は ``<x>.mark.safety`` と ``mark.safety`` の形だけを見ていたため、関門は rc=0 で
    「safety tests: no skips」と表示した。
    """

    body = (
        "import pytest\n\n"
        + declare
        + "\npytest.skip('docker unavailable', allow_module_level=True)\n\n\n"
        + "def test_never():\n    pass\n"
    )
    r = _run_gate(tmp_path, {"test_safe.py": _SAFETY_OK, "test_alias.py": body})
    assert r.returncode != 0
    assert "safety tests: no skips" not in r.stdout
    assert "safety module skipped at collection" in r.stdout
