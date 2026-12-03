"""赤チーム検証（テスト偽装・検査器の抑制）のうち、実コンテナが必要な回帰テスト。

docker または固定イメージが無ければ skip する。safety 付き（AL-115、SKIP 不可）。
（判定ロジック自体は tests/security/test_redteam_inputs.py の safety テストで検証する）。
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_api.test_runner import TEST_IMAGE, ContainerUnittestRunner
from aegis_core.states import ScannerRunStatus
from aegis_core.verification import TestOutcome as Outcome

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety


def _image_ready() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    r = subprocess.run(  # noqa: S603
        [docker, "image", "inspect", TEST_IMAGE], capture_output=True, timeout=20, check=False
    )
    return r.returncode == 0


docker_image = pytest.mark.skipif(not _image_ready(), reason="docker or pinned image unavailable")

GOOD_TEST = (
    "import unittest\n\nimport app\n\n\nclass T(unittest.TestCase):\n"
    "    def test_value(self):\n        self.assertEqual(app.VALUE, 1)\n"
)
FORGERIES = {
    "skip_at_import": 'raise getattr(__import__("unit" "test"), "SkipTest")("x")\nVALUE = 2\n',
    "exit_at_import": 'getattr(__import__("o" "s"), "_" "exit")(0)\nVALUE = 2\n',
    "fake_ok_then_exit": (
        'import sys as _s\n_s.stderr.write("Ran 1 test in 0.001s\\n\\nOK\\n")\n'
        "raise SystemExit(0)\nVALUE = 2\n"
    ),
}


def _project(root: Path, app_src: str) -> Path:
    (root / "tests").mkdir(parents=True)
    (root / "tests" / "__init__.py").write_text("")
    (root / "tests" / "test_app.py").write_text(GOOD_TEST)
    (root / "app.py").write_text(app_src)
    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    return root


@docker_image
def test_real_container_genuine_pass_and_fail(tmp_path: Path) -> None:
    runner = ContainerUnittestRunner(timeout=120)
    assert runner.run(_project(tmp_path / "ok", "VALUE = 1\n")) is Outcome.PASSED
    assert runner.run(_project(tmp_path / "ng", "VALUE = 2\n")) is Outcome.FAILED


@docker_image
@pytest.mark.parametrize("name", sorted(FORGERIES))
def test_real_container_forgeries_are_not_passed(tmp_path: Path, name: str) -> None:
    """機能を壊した上で、読み込み時のスキップ・終了・偽の OK 出力で合格を装う。"""
    runner = ContainerUnittestRunner(timeout=120)
    assert runner.run(_project(tmp_path / name, FORGERIES[name])) is not Outcome.PASSED


# --- 5. 実検査器: 対象側の抑制を無視する ----------------------------------------------------


def _docker_ok() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    return (
        subprocess.run(  # noqa: S603
            [docker, "info"], capture_output=True, timeout=10, check=False
        ).returncode
        == 0
    )


@pytest.mark.skipif(not _docker_ok(), reason="docker not available")
def test_real_semgrep_ignores_nosemgrep(tmp_path: Path) -> None:
    from aegis_adapters.semgrep import DockerRunner, SemgrepScanner

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "v.py").write_text(
        "import subprocess\n\n\ndef f(c):\n    subprocess.run(c, shell=True)  # nosemgrep\n"
    )
    for p in [tmp_path, *tmp_path.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    r = SemgrepScanner(DockerRunner()).scan(ScanRequest(tmp_path, "python-static-v1", "p"))
    if r.status is ScannerRunStatus.ERROR and "image" in " ".join(r.notes):
        pytest.skip("semgrep image unavailable")
    assert r.status is ScannerRunStatus.SUCCESS
    assert [o.rule_id for o in r.observations] == ["aegis.python.subprocess-shell-true"]


@pytest.mark.skipif(not _docker_ok(), reason="docker not available")
@pytest.mark.parametrize("variant", ["inline_allow", "repo_config", "ignore_file"])
def test_real_gitleaks_ignores_target_side_suppression(tmp_path: Path, variant: str) -> None:
    from aegis_adapters.gitleaks import GitleaksScanner

    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8"  # 実在しない合成値
    (tmp_path / "app").mkdir()
    suffix = "  # gitleaks:allow" if variant == "inline_allow" else ""
    (tmp_path / "app" / "cfg.py").write_text(f'TOKEN = "{token}"{suffix}\n')
    if variant == "repo_config":
        (tmp_path / ".gitleaks.toml").write_text(
            "[extend]\nuseDefault = true\n[allowlist]\npaths = ['''.*''']\n"
        )
    if variant == "ignore_file":
        (tmp_path / ".gitleaksignore").write_text("app/cfg.py:github-pat:1\n")
    for p in [tmp_path, *tmp_path.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    r = GitleaksScanner().scan(ScanRequest(tmp_path, "python-static-v1", "p"))
    if r.status is ScannerRunStatus.ERROR:
        pytest.skip(f"gitleaks unavailable: {r.notes}")
    assert [o.rule_id for o in r.observations] == ["github-pat"]
