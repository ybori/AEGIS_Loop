"""AL-045: 再現テスト（security_tests/）の隔離実行。偽装対策は固定テストと同じ。

実コンテナは使わない（docker は代役のシェルスクリプト。実コンテナは
tests/security/test_repro_docker.py）。合成データのみ。
"""

import json
from pathlib import Path

import pytest

from aegis_api.test_runner import (
    _REPRO_WRAPPER,
    _WRAPPER,
    SECURITY_TEST_DIR,
    ContainerUnittestRunner,
    DependencyUnittestRunner,
    DisabledTestRunner,
    WrapperResult,
    _wrapper,
    compare_repro_runs,
    has_repro_tests,
    parse_wrapper_result,
    repro_manifest_digest,
    repro_outcome,
    repro_run_stats,
    run_repro_tests,
)
from aegis_api.test_runner import test_manifest_digest as manifest_digest
from aegis_core.patching import PatchRejected, validate_patch
from aegis_core.verification import TestOutcome as Outcome

pytestmark = pytest.mark.safety

REPRO = "import unittest\n\n\nclass R(unittest.TestCase):\n    def test_r(self):\n        pass\n"


def _snap(root: Path, *, repro: str | None = REPRO) -> Path:
    (root / "app").mkdir(parents=True)
    (root / "app" / "m.py").write_text("X = 1\n")
    (root / "tests").mkdir()
    (root / "tests" / "test_m.py").write_text(REPRO)
    if repro is not None:
        (root / SECURITY_TEST_DIR).mkdir()
        (root / SECURITY_TEST_DIR / "__init__.py").write_text("")
        (root / SECURITY_TEST_DIR / "test_repro.py").write_text(repro)
    return root


def _res(**kw: int) -> WrapperResult:
    base = {"ran": 2, "failures": 0, "errors": 0, "skipped": 0, "unexpected": 0, "expected": 0}
    base.update(kw)
    return WrapperResult(**base)


# --- 実行スクリプトの開始ディレクトリは固定値だけ ---------------------------------------


def test_wrapper_start_dir_is_fixed() -> None:
    assert "discover('tests'" in _WRAPPER and "security_tests" not in _WRAPPER
    assert "discover('security_tests'" in _REPRO_WRAPPER
    for bad in ("../x", "app", "tests'); import os; ('", "", "SECURITY_TESTS"):
        with pytest.raises(ValueError):
            _wrapper(bad)


def test_invoke_rejects_unknown_wrapper(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        ContainerUnittestRunner(binary="/nonexistent")._invoke(tmp_path, "print(1)")


# --- 1 回分の結果の読み方 ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("res", "expected"),
    [
        (None, Outcome.UNKNOWN),  # 合言葉付きの結果が無い（読み込み時の終了・偽の OK）
        (_res(ran=0), Outcome.UNKNOWN),
        (_res(), Outcome.PASSED),
        (_res(failures=1), Outcome.FAILED),
        (_res(errors=2), Outcome.FAILED),
        (_res(skipped=1), Outcome.UNKNOWN),  # 読み込み時の SkipTest など
        (_res(failures=1, skipped=1), Outcome.UNKNOWN),
        (_res(expected=1), Outcome.UNKNOWN),  # expectedFailure で失敗を「合格」に見せる
        (_res(unexpected=1), Outcome.UNKNOWN),
    ],
)
def test_repro_outcome(res: WrapperResult | None, expected: Outcome) -> None:
    assert repro_outcome(res) is expected


def test_candidate_must_run_same_number_of_repro_tests() -> None:
    f, p = Outcome.FAILED, Outcome.PASSED
    assert compare_repro_runs(f, p, _res(ran=3, failures=1), _res(ran=3)) is p
    assert compare_repro_runs(f, p, _res(ran=3, failures=1), _res(ran=1)) is Outcome.UNKNOWN
    assert compare_repro_runs(f, p, _res(ran=3, failures=1), _res(ran=4)) is Outcome.UNKNOWN
    assert compare_repro_runs(Outcome.UNKNOWN, p, None, _res()) is p  # 元が不明なら判定側で扱う
    assert compare_repro_runs(f, p, None, None) is p  # 件数を記録しない代役


def test_parse_wrapper_result_requires_nonce_once_and_sane_counts() -> None:
    line = (
        'AEGIS-RESULT {"nonce": "%s", "ran": 2, "failures": 1, "errors": 0, '
        '"skipped": 0, "unexpected": 0, "expected": 0}'
    )
    assert parse_wrapper_result(line % "n", "n") == _res(failures=1)
    assert parse_wrapper_result(line % "x", "n") is None
    assert parse_wrapper_result((line % "n") + "\n" + (line % "n"), "n") is None
    assert parse_wrapper_result((line % "n").replace('"ran": 2', '"ran": -1'), "n") is None
    assert parse_wrapper_result("Ran 2 tests\n\nFAILED (failures=1)\n", "n") is None


# --- マニフェスト・有無 -----------------------------------------------------------------


def test_repro_manifest_tracks_only_security_tests(tmp_path: Path) -> None:
    a, b = _snap(tmp_path / "a"), _snap(tmp_path / "b")
    assert repro_manifest_digest(a) == repro_manifest_digest(b) != ""
    (b / "app" / "m.py").write_text("X = 2\n")
    (b / "tests" / "test_m.py").write_text("")
    assert repro_manifest_digest(a) == repro_manifest_digest(b)
    assert manifest_digest(a) != manifest_digest(b)  # 固定テストのマニフェストは別
    (b / SECURITY_TEST_DIR / "test_repro.py").write_text(REPRO + "\n")
    assert repro_manifest_digest(a) != repro_manifest_digest(b)
    c = _snap(tmp_path / "c")
    (c / SECURITY_TEST_DIR / "test_more.py").write_text("")
    assert repro_manifest_digest(a) != repro_manifest_digest(c)


def test_no_repro_tests(tmp_path: Path) -> None:
    snap = _snap(tmp_path / "s", repro=None)
    assert not has_repro_tests(snap)
    assert repro_manifest_digest(snap) == ""
    assert ContainerUnittestRunner(binary="/nonexistent").run_repro(snap) is Outcome.UNKNOWN
    (snap / SECURITY_TEST_DIR).mkdir()
    (snap / SECURITY_TEST_DIR / "helper.py").write_text("")
    assert not has_repro_tests(snap)  # test*.py が無ければ再現テストではない


def test_disabled_and_unprepared_runners_are_unknown(tmp_path: Path) -> None:
    snap = _snap(tmp_path / "s")
    assert has_repro_tests(snap)
    assert run_repro_tests(DisabledTestRunner(), snap) is Outcome.UNKNOWN
    assert run_repro_tests(DependencyUnittestRunner(), snap) is Outcome.UNKNOWN

    class RunOnly:
        def run(self, snapshot_root: Path) -> Outcome:
            return Outcome.PASSED

    assert run_repro_tests(RunOnly(), snap) is Outcome.UNKNOWN  # 再現テストに非対応


def test_missing_docker_is_unknown(tmp_path: Path) -> None:
    snap = _snap(tmp_path / "s")
    assert ContainerUnittestRunner(binary="/nonexistent/docker").run_repro(snap) is Outcome.UNKNOWN


# --- docker の代役: 同じ隔離オプション・合言葉で再現テストを実行する ---------------------


def _fake_docker(tmp_path: Path, reply: str) -> str:
    """引数を記録し、標準入力の合言葉で `reply`（%s = 合言葉）を返す docker の代役。"""
    d = tmp_path / "fake-docker"
    log = tmp_path / "docker.log"
    d.write_text(
        f'#!/bin/sh\nfor a in "$@"; do printf "%s\\0" "$a"; done >> "{log}"\n'
        f"read nonce\nprintf '{reply}\\n' \"$nonce\"\nexit 0\n"
    )
    d.chmod(0o755)
    return str(d)


def _result_line(**kw: int | str) -> str:
    data: dict[str, int | str] = {
        "nonce": "%s",
        "ran": 2,
        "failures": 0,
        "errors": 0,
        "skipped": 0,
        "unexpected": 0,
        "expected": 0,
    }
    data.update(kw)
    return "AEGIS-RESULT " + json.dumps(data)


def test_repro_runs_in_same_hardened_container_with_suite_dir(tmp_path: Path) -> None:
    snap = _snap(tmp_path / "s")
    runner = ContainerUnittestRunner(binary=_fake_docker(tmp_path, _result_line(failures=1)))
    assert runner.run_repro(snap) is Outcome.FAILED
    args = (tmp_path / "docker.log").read_text().rstrip("\0").split("\0")
    for flag in ("--network", "--read-only", "--cap-drop", "no-new-privileges", "65534:65534"):
        assert flag in args
    assert args[args.index("--network") + 1] == "none"
    assert args[-1] == _REPRO_WRAPPER  # 固定の実行スクリプト（開始ディレクトリ security_tests）
    assert f"{snap.resolve()}:/input:ro" in args
    stats = repro_run_stats(runner, snap)
    assert stats is not None and stats.ran == 2 and stats.failures == 1


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        (_result_line(), Outcome.PASSED),
        (_result_line(skipped=1), Outcome.UNKNOWN),
        (_result_line(ran=0), Outcome.UNKNOWN),
        (_result_line(nonce="forged"), Outcome.UNKNOWN),  # 合言葉が違う
        ("Ran 2 tests in 0.1s", Outcome.UNKNOWN),  # 偽の OK
    ],
)
def test_repro_outcome_via_fake_container(tmp_path: Path, reply: str, expected: Outcome) -> None:
    snap = _snap(tmp_path / "s")
    runner = ContainerUnittestRunner(binary=_fake_docker(tmp_path, reply))
    assert runner.run_repro(snap) is expected
    if expected is Outcome.UNKNOWN:
        assert repro_run_stats(runner, snap) is None


# --- 差分で再現テストを書き換えられない ---------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "security_tests/test_repro.py",
        "security_tests/__init__.py",
        "security_tests/sub/helper.py",
        "Security_Tests/test_repro.py",
        "SECURITY_TESTS/test_repro.py",
    ],
)
def test_patch_touching_security_tests_is_rejected(path: str) -> None:
    diff = (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    )
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    assert ei.value.code == "forbidden_path"


def test_patch_with_mismatched_header_into_security_tests_is_rejected() -> None:
    diff = (
        "diff --git a/app/m.py b/app/m.py\n--- a/app/m.py\n+++ b/security_tests/test_repro.py\n"
        "@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    )
    with pytest.raises(PatchRejected) as ei:
        validate_patch(diff)
    assert ei.value.code == "forbidden_path"
