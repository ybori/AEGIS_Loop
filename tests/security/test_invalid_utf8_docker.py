"""AL-077: 対象が不正な UTF-8 を出力しても、実コンテナの実行は unknown になり、エラーにも合格にも
ならない。名前付きのコンテナは残らない（AL-066）。

合成のテスト（固定テスト tests/・再現テスト security_tests/）と、ホスト判定の再現テストの対象関数が
標準出力・標準エラーに ``\\xff\\xfe`` などを書く。テスト自体は合格するため、修正前は合言葉付きの
結果行が出ても出力を文字にする段階で ``UnicodeDecodeError`` が上がり、verify-run が
エラーで止まった。
対照として、同じテストから不正なバイトの書き込みだけを除くと passed になることも確かめる。

docker または固定イメージが無ければ skip する。safety 付き（AL-115、SKIP 不可）。
（同じ経路の検証は tests/unit/test_invalid_utf8_output.py と
tests/integration/test_verify_worker_invalid_utf8.py の safety テストで行う）。合成データのみ。
記録は docs/evidence/AL-077-invalid-utf8.md。
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_api import test_runner
from aegis_api.test_runner import TEST_IMAGE, ContainerUnittestRunner
from aegis_core.verification import TestOutcome as Outcome
from tests.host_repro_support import VULNERABLE, write_project
from tests.integration.test_verify_worker import FILES, FIX, _approve, _setup, _verify

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety


def _docker() -> str | None:
    return shutil.which("docker")


def _image_ready() -> bool:
    docker = _docker()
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

# 書き込み方（テストの本体に入れる 1 行）。どれも書いたあとテストは合格する。
_WRITES = {
    # fd 1 へ直接（unittest の出力の行き先ではなく、コンテナの標準出力そのもの）
    "stdout_fd": "os.write(1, b'\\xff\\xfe invalid\\n')",
    # sys.stdout のバイト層（改行なし。実行スクリプトの結果行と同じ行の頭になる）
    "stdout_buffer": "sys.stdout.buffer.write(b'\\xff'); sys.stdout.buffer.flush()",
    # 途中で切れた多バイト文字
    "stdout_truncated": "os.write(1, b'\\xe3\\x81')",
    # 標準エラー（unittest の出力の行き先）
    "stderr_fd": "os.write(2, b'\\xff\\xfe invalid\\n')",
}


def _test_source(write: str | None) -> str:
    line = f"        {write}\n" if write else ""
    return (
        "import os\nimport sys\nimport unittest\n\n\nclass T(unittest.TestCase):\n"
        f"    def test_ok(self):\n{line}        self.assertTrue(True)\n"
    )


def _snapshot(root: Path, suite: str, write: str | None) -> Path:
    (root / suite).mkdir(parents=True)
    (root / suite / "__init__.py").write_text("")
    (root / suite / "test_out.py").write_text(_test_source(write))
    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)
    return root


@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """テスト実行器が付けたコンテナ名を記録する（名前の作り方は変えない）。"""

    names: list[str] = []
    real = test_runner.container_name

    def record(purpose: str) -> str:
        names.append(real(purpose))
        return names[-1]

    monkeypatch.setattr(test_runner, "container_name", record)
    return names


def _assert_removed(names: list[str]) -> None:
    docker = _docker()
    assert docker is not None and names
    for name in names:
        r = subprocess.run(  # noqa: S603
            [docker, "container", "inspect", name], capture_output=True, text=True, check=False
        )
        assert r.returncode != 0 and "no such container" in r.stderr.lower(), (name, r.stdout)


@docker_image
@pytest.mark.parametrize("suite", ["tests", "security_tests"])
@pytest.mark.parametrize("how", sorted(_WRITES))
def test_invalid_utf8_from_target_test_is_unknown(
    tmp_path: Path, started: list[str], suite: str, how: str
) -> None:
    snap = _snapshot(tmp_path / "s", suite, _WRITES[how])
    runner = ContainerUnittestRunner(timeout=120)
    outcome = runner.run_repro(snap) if suite == "security_tests" else runner.run(snap)
    assert outcome is Outcome.UNKNOWN  # エラーでも合格でもない
    assert runner.stats == {} and runner.repro_stats == {}
    _assert_removed(started)


@docker_image
@pytest.mark.parametrize("suite", ["tests", "security_tests"])
def test_same_test_without_invalid_bytes_passes(
    tmp_path: Path, started: list[str], suite: str
) -> None:
    """対照: 不正なバイトの書き込みだけを除いた同じテストは passed（実行器は同じ）。"""

    snap = _snapshot(tmp_path / "s", suite, "os.write(1, '日本語\\n'.encode())")
    runner = ContainerUnittestRunner(timeout=120)
    outcome = runner.run_repro(snap) if suite == "security_tests" else runner.run(snap)
    assert outcome is Outcome.PASSED
    _assert_removed(started)


@docker_image
@pytest.mark.parametrize("fd", [1, 2])
def test_host_repro_target_writing_invalid_utf8_is_unknown(
    tmp_path: Path, started: list[str], fd: int
) -> None:
    """ホスト判定の実行器: 対象の関数が不正なバイトを書けば UNKNOWN（container_error）。

    実行器は fd 1 を標準エラーへ向けてから対象を読み込むため、どちらの書き込みも標準エラーに出る。
    """

    src = (
        f"import os\n\n\ndef safe_name(name):\n    os.write({fd}, b'\\xff\\xfe')\n    return name\n"
    )
    src += "\n\ndef render(s):\n    return s\n"
    res = ContainerUnittestRunner(timeout=120).run_host_repro(write_project(tmp_path / "p", src))
    assert (res.outcome, res.error, res.cases) == (Outcome.UNKNOWN, "container_error", 5)
    _assert_removed(started)


@docker_image
def test_host_repro_control_is_judged(tmp_path: Path, started: list[str]) -> None:
    res = ContainerUnittestRunner(timeout=120).run_host_repro(
        write_project(tmp_path / "p", VULNERABLE)
    )
    assert (res.outcome, res.error) == (Outcome.FAILED, None)
    _assert_removed(started)


def _files(write: str | None) -> dict[str, str]:
    # unittest の探索の開始ディレクトリはパッケージである必要がある（__init__.py を置く）
    return {**FILES, "tests/__init__.py": "", "tests/test_tasks.py": _test_source(write)}


@docker_image
def test_verify_run_with_invalid_utf8_is_unknown(tmp_path: Path, started: list[str]) -> None:
    """verify-run（API）を実コンテナのテスト実行器で通す。エラーではなく unknown を返す。"""

    for c in _setup(tmp_path, files=_files(_WRITES["stdout_fd"])):
        c.h.client.app.state.verify_test_runner = ContainerUnittestRunner(timeout=120)  # type: ignore[attr-defined]
        _approve(c, FIX)
        r = _verify(c)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["result"] == "unknown" and body["status"] != "verified", body
        assert "baseline_tests_not_passed" in body["reasons"]
        assert "candidate_tests_not_passed" in body["reasons"]
    assert len(started) == 2  # 元・候補
    _assert_removed(started)


@docker_image
def test_verify_run_control_passes(tmp_path: Path, started: list[str]) -> None:
    """対照: 同じ構成で不正なバイトを書かなければ pass（verified）。"""

    for c in _setup(tmp_path, files=_files(None)):
        c.h.client.app.state.verify_test_runner = ContainerUnittestRunner(timeout=120)  # type: ignore[attr-defined]
        _approve(c, FIX)
        body = _verify(c).json()
        assert body["result"] == "pass" and body["status"] == "verified", body
    _assert_removed(started)
