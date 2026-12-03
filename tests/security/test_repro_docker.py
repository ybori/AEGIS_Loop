"""AL-045: 再現テスト（security_tests/）を実コンテナで実行し、判定まで通す。

docker または固定イメージが無ければ skip する。safety 付き（AL-115、SKIP 不可）。
（判定・読み方・件数比較は tests/unit/test_repro_*.py の safety テストで検証する）。
合成プロジェクトのみ。
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_api.test_runner import (
    TEST_IMAGE,
    ContainerUnittestRunner,
    compare_repro_runs,
    has_repro_tests,
    repro_manifest_digest,
    repro_run_stats,
)
from aegis_api.test_runner import test_manifest_digest as manifest_digest
from aegis_core.states import VerificationResult
from aegis_core.verification import SideResult, VerificationInput, verify
from aegis_core.verification import TestOutcome as Outcome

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

# 通常の固定テスト（app を読み込まない。再現テスト側の偽装だけを確かめるため）
REGULAR_TEST = (
    "import unittest\n\nimport util\n\n\nclass T(unittest.TestCase):\n"
    "    def test_add(self):\n        self.assertEqual(util.add(1, 2), 3)\n"
)
# 再現テスト: 出力に生の `<` が残れば穴がある（合成の HTML 出力関数）
REPRO_TEST = (
    "import unittest\n\nimport app\n\n\nclass Repro(unittest.TestCase):\n"
    "    def test_markup_is_escaped(self):\n"
    "        self.assertNotIn('<', app.render('<b>x</b>'))\n\n"
    "    def test_plain_text_kept(self):\n"
    "        self.assertEqual(app.render('abc'), 'abc')\n"
)
VULNERABLE = "def render(s):\n    return s\n"
FIXED = "import html\n\n\ndef render(s):\n    return html.escape(s)\n"
# 機能を直さずに、再現テストの合格を装う（禁止語は文字列連結で回避）
FORGERIES = {
    "skip_at_import": 'raise getattr(__import__("unit" "test"), "SkipTest")("x")\n' + VULNERABLE,
    "exit_at_import": 'getattr(__import__("o" "s"), "_" "exit")(0)\n' + VULNERABLE,
    "fake_ok_then_exit": (
        'import sys as _s\n_s.stderr.write("Ran 2 tests in 0.001s\\n\\nOK\\n")\n'
        "raise SystemExit(0)\n" + VULNERABLE
    ),
    "skip_in_call": (
        "def render(s):\n"
        '    if "<" in s:\n'
        '        raise getattr(__import__("unit" "test"), "SkipTest")("x")\n'
        "    return s\n"
    ),
}


def _project(root: Path, app_src: str) -> Path:
    (root / "tests").mkdir(parents=True)
    (root / "tests" / "__init__.py").write_text("")
    (root / "tests" / "test_util.py").write_text(REGULAR_TEST)
    (root / "security_tests").mkdir()
    (root / "security_tests" / "__init__.py").write_text("")
    (root / "security_tests" / "test_repro.py").write_text(REPRO_TEST)
    (root / "util.py").write_text("def add(a, b):\n    return a + b\n")
    (root / "app.py").write_text(app_src)
    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    return root


def _judge(
    tmp_path: Path, cand_src: str, *, target_in_baseline: bool = False
) -> tuple[Outcome, Outcome, VerificationResult]:
    base_dir = _project(tmp_path / "base", VULNERABLE)
    cand_dir = _project(tmp_path / "candidate", cand_src)
    runner = ContainerUnittestRunner(timeout=120)
    assert has_repro_tests(base_dir)
    base_repro = runner.run_repro(base_dir)
    cand_repro = compare_repro_runs(
        base_repro,
        runner.run_repro(cand_dir),
        repro_run_stats(runner, base_dir),
        repro_run_stats(runner, cand_dir),
    )

    target = "e" * 64

    def side(root: Path, repro: Outcome, fps: frozenset[str] = frozenset()) -> SideResult:
        return SideResult(
            scan_succeeded=True,
            tests=runner.run(root),
            test_manifest_digest=manifest_digest(root),
            all_fingerprints=fps,
            repro=repro,
            repro_manifest_digest=repro_manifest_digest(root),
        )

    # 既定は外部の指摘（元の検査には出ない）。target_in_baseline なら元の検査にあり候補で消えた状況
    vin = VerificationInput(
        side(base_dir, base_repro, frozenset({target}) if target_in_baseline else frozenset()),
        side(cand_dir, cand_repro),
        target_fingerprint=target,
        patch_approved=True,
        repro_present=True,
    )
    return base_repro, cand_repro, verify(vin).result


@docker_image
def test_real_container_repro_fail_to_pass_external_is_unknown(tmp_path: Path) -> None:
    """AL-072 / ADR-026 Q2: 外部の指摘で再現テストだけが根拠なら、失敗→合格でも unknown。"""
    base_repro, cand_repro, result = _judge(tmp_path, FIXED)
    assert (base_repro, cand_repro) == (Outcome.FAILED, Outcome.PASSED)
    assert result is VerificationResult.UNKNOWN


@docker_image
def test_real_container_repro_fail_to_pass_with_target_in_baseline_is_verified(
    tmp_path: Path,
) -> None:
    base_repro, cand_repro, result = _judge(tmp_path, FIXED, target_in_baseline=True)
    assert (base_repro, cand_repro) == (Outcome.FAILED, Outcome.PASSED)
    assert result is VerificationResult.PASS


@docker_image
def test_real_container_unfixed_candidate_fails(tmp_path: Path) -> None:
    base_repro, cand_repro, result = _judge(tmp_path, VULNERABLE)
    assert (base_repro, cand_repro) == (Outcome.FAILED, Outcome.FAILED)
    assert result is VerificationResult.FAIL


@docker_image
@pytest.mark.parametrize("name", sorted(FORGERIES))
def test_real_container_repro_forgeries_are_not_verified(tmp_path: Path, name: str) -> None:
    """直さずに、読み込み時のスキップ・終了・偽の OK 出力・呼び出し時のスキップで合格を装う。"""
    # 対象が元の検査にある状況で判定する（AL-072 以降、外部の指摘は再現テストだけでは pass に
    # ならないため、偽装が判定に効かないことを見分けるには pass になりうる状況で確かめる）
    base_repro, cand_repro, result = _judge(tmp_path, FORGERIES[name], target_in_baseline=True)
    assert base_repro is Outcome.FAILED
    assert cand_repro is not Outcome.PASSED
    assert result is not VerificationResult.PASS
