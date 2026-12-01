"""AL-057 (M-4): 固定の実行スクリプトが対象のファイルより先に標準ライブラリを読むこと。

docker は代役（引数の記録）と、実行スクリプトそのものをこのインタープリタで動かす試験で確かめる
（実コンテナは tests/security/test_stdlib_shadowing_docker.py）。動かすのは合成フィクスチャだけ。
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from aegis_api.test_runner import (
    _PYTHON_FLAGS,
    _REPRO_WRAPPER,
    _WRAPPER,
    TARGET_PATH_ENV,
    ContainerUnittestRunner,
    WrapperResult,
    parse_wrapper_result,
)
from aegis_core.verification import TestOutcome as Outcome
from tests.shadowing_support import (
    ALWAYS_FAILING,
    FORGERIES,
    PPRINT_FORGERY,
    USES_ROOT_MODULE,
    make_snapshot,
    place_forgery,
)

pytestmark = pytest.mark.safety

NONCE = "0123456789abcdef0123456789abcdef"


def _run_wrapper(snap: Path, wrapper: str = _WRAPPER, extra: str | None = None) -> WrapperResult:
    """実行スクリプトをコンテナと同じ起動オプションで動かし、合言葉付きの結果を読む。"""

    root = snap.resolve()
    paths = str(root) if extra is None else f"{root}:{extra}"
    env = {"PATH": os.environ.get("PATH", ""), TARGET_PATH_ENV: paths}
    proc = subprocess.run(  # noqa: S603 - 固定の実行スクリプトと合成フィクスチャのみ
        [sys.executable, *_PYTHON_FLAGS, "-c", wrapper],
        cwd=root,
        env=env,
        input=NONCE + "\n",
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    res = parse_wrapper_result(proc.stdout, NONCE)
    assert res is not None, proc.stdout + proc.stderr
    return res


@pytest.mark.parametrize("forgery", sorted(FORGERIES))
def test_wrapper_ignores_stdlib_named_files_in_target(tmp_path: Path, forgery: str) -> None:
    snap = make_snapshot(tmp_path / "s", ALWAYS_FAILING, forgery)
    res = _run_wrapper(snap)
    assert (res.ran, res.failures) == (1, 1)


@pytest.mark.parametrize("forgery", sorted(FORGERIES))
def test_repro_wrapper_ignores_stdlib_named_files(tmp_path: Path, forgery: str) -> None:
    snap = make_snapshot(tmp_path / "s", ALWAYS_FAILING, forgery, suite_dir="security_tests")
    res = _run_wrapper(snap, _REPRO_WRAPPER)
    assert (res.ran, res.failures) == (1, 1)


@pytest.mark.parametrize("forgery", sorted(FORGERIES))
def test_wrapper_ignores_stdlib_named_files_in_deps(tmp_path: Path, forgery: str) -> None:
    snap = make_snapshot(tmp_path / "s", ALWAYS_FAILING)
    deps = tmp_path / "deps"
    deps.mkdir()
    place_forgery(deps, forgery)
    res = _run_wrapper(snap, extra=str(deps.resolve()))
    assert (res.ran, res.failures) == (1, 1)


def test_wrapper_still_discovers_and_imports_root_modules(tmp_path: Path) -> None:
    snap = make_snapshot(tmp_path / "s", USES_ROOT_MODULE)
    res = _run_wrapper(snap)
    assert (res.ran, res.failures, res.errors, res.skipped) == (1, 0, 0, 0)


def test_module_attribute_patch_in_imported_code_cannot_fake_pass(tmp_path: Path) -> None:
    """テストが読み込むモジュールで json.dumps を差し替えても結果行は変わらない（多層防御）。"""
    patch_json = PPRINT_FORGERY.split("def pformat")[0]
    body = ALWAYS_FAILING.replace("import unittest\n", "import unittest\n\nimport app\n")
    snap = make_snapshot(tmp_path / "s", body)
    (snap / "app.py").write_text(patch_json)
    res = _run_wrapper(snap)
    assert (res.ran, res.failures) == (1, 1)


def test_nonce_is_not_a_main_module_global(tmp_path: Path) -> None:
    """合言葉は `__main__` の大域変数として読めない（読めれば偽の結果行を書いて終了できる）。"""
    probe = (
        "import unittest\n\nimport __main__\n\n\nclass T(unittest.TestCase):\n"
        "    def test_no_secret(self):\n"
        "        found = [v for v in vars(__main__).values()\n"
        "                 if isinstance(v, str) and len(v) == 32]\n"
        "        self.assertEqual(found, [])\n"
    )
    snap = make_snapshot(tmp_path / "s", probe)
    res = _run_wrapper(snap)
    assert (res.ran, res.failures, res.errors) == (1, 0, 0)


# --- docker の代役: 起動オプションと渡すパス ------------------------------------------


def _fake_docker(tmp_path: Path) -> str:
    d = tmp_path / "fake-docker"
    log = tmp_path / "docker.log"
    d.write_text(f'#!/bin/sh\nfor a in "$@"; do printf "%s\\0" "$a"; done >> "{log}"\nexit 0\n')
    d.chmod(0o755)
    return str(d)


def _argv(tmp_path: Path) -> list[str]:
    return (tmp_path / "docker.log").read_text().rstrip("\0").split("\0")


def test_container_runs_isolated_interpreter_with_explicit_paths(tmp_path: Path) -> None:
    snap = make_snapshot(tmp_path / "s", ALWAYS_FAILING)
    runner = ContainerUnittestRunner(binary=_fake_docker(tmp_path))
    assert runner.run(snap) is Outcome.UNKNOWN  # 代役は結果行を出さない
    args = _argv(tmp_path)
    img = args.index(runner.image)
    assert args[img + 1 :] == ["python", "-I", "-B", "-c", _WRAPPER]
    assert f"{TARGET_PATH_ENV}=/input" in args
    assert args[args.index("-w") + 1] == "/input"


def test_container_passes_deps_after_target(tmp_path: Path) -> None:
    snap = make_snapshot(tmp_path / "s", ALWAYS_FAILING, suite_dir="security_tests")
    deps = tmp_path / "deps"
    deps.mkdir()
    runner = ContainerUnittestRunner(binary=_fake_docker(tmp_path), deps_dir=deps)
    assert runner.run_repro(snap) is Outcome.UNKNOWN
    args = _argv(tmp_path)
    assert args[args.index(runner.image) + 1 :] == ["python", "-I", "-B", "-c", _REPRO_WRAPPER]
    assert f"{TARGET_PATH_ENV}=/input:/deps" in args


def test_wrapper_text_is_fixed() -> None:
    """実行スクリプトは対象のデータを含まない固定文字列（パスは環境変数の固定値で渡す）。"""
    for w in (_WRAPPER, _REPRO_WRAPPER):
        assert TARGET_PATH_ENV in w and "json" not in w
        assert "/input" not in w and "/deps" not in w
