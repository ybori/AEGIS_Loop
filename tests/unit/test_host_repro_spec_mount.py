"""AL-080 L2（AL-076）: ホスト判定の再現テストの実行器のコンテナに、仕様ファイルを見せない。

仕様（`security_tests/*.repro.json`）はホストだけが読む。実行器のコンテナでは
`/input/security_tests` を空の読み取り専用 tmpfs で覆う。対象のモジュールは `security_tests/` に
置けない（仕様の検証で拒否）ので、実行器に必要なものは減らない。
docker は使わない（`run_container` を代役に差し替える）。
実コンテナでの確認は tests/security/test_host_repro_spec_hidden_docker.py。
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

from aegis_api import host_repro as hr
from aegis_api import test_runner as tr
from aegis_api.host_repro import SpecError, load_specs
from tests.host_repro_support import FIXED, SPEC, write_project

pytestmark = pytest.mark.safety


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(
        self, argv: Sequence[str], name: str, *, timeout: float, input: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        return subprocess.CompletedProcess(list(argv), 1, "", "")


def _options(argv: list[str], flag: str) -> list[str]:
    return [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == flag]


def _host_repro_argv(project: Path, monkeypatch: pytest.MonkeyPatch, **kw: object) -> list[str]:
    rec = _Recorder()
    monkeypatch.setattr(tr, "run_container", rec)
    tr.ContainerUnittestRunner(**kw).run_host_repro(project)  # type: ignore[arg-type]
    (argv,) = rec.calls
    return argv


def test_spec_dir_is_hidden_by_read_only_empty_tmpfs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = write_project(tmp_path / "p", FIXED)
    argv = _host_repro_argv(project, monkeypatch)
    image = argv.index(tr.TEST_IMAGE)
    head = argv[:image]
    # 仕様のディレクトリはホストの仕様の読み込みと同じ名前
    assert tr.SECURITY_TEST_DIR == hr.SPEC_DIR == "security_tests"
    spec_dest = f"/input/{hr.SPEC_DIR}"
    tmpfs = [o for o in _options(head, "--tmpfs") if o.split(":", 1)[0] == spec_dest]
    assert len(tmpfs) == 1
    opts = tmpfs[0].split(":", 1)[1].split(",")
    assert "ro" in opts and "noexec" in opts and "nosuid" in opts
    # 対象はこれまでどおり /input に読み取り専用（実行器に必要なモジュールは見える）
    assert f"{project.resolve()}:/input:ro" in _options(head, "-v")
    # 仕様のディレクトリ・ファイルを別にマウントしない
    for opt in _options(head, "-v") + _options(head, "--mount"):
        assert "security_tests" not in opt.split(":", 1)[0]
        assert ".repro.json" not in opt


def test_spec_dir_is_hidden_with_dependencies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = write_project(tmp_path / "p", FIXED)
    deps = tmp_path / "deps"
    deps.mkdir()
    argv = _host_repro_argv(project, monkeypatch, deps_dir=deps)
    head = argv[: argv.index(tr.TEST_IMAGE)]
    assert any(o.startswith("/input/security_tests:ro,") for o in _options(head, "--tmpfs"))
    assert f"{deps.resolve()}:/deps:ro" in _options(head, "-v")


def test_spec_is_still_read_and_judged_on_the_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """仕様はホストだけが読む。期待の値は標準入力にも argv にも入らない。"""
    project = write_project(tmp_path / "p", FIXED)
    spec = load_specs(project)
    assert len(spec.cases) == len(SPEC["cases"])  # type: ignore[arg-type]
    seen: list[str | None] = []

    def fake(
        argv: Sequence[str], name: str, *, timeout: float, input: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        seen.append(input)
        return subprocess.CompletedProcess(list(argv), 1, "", "")

    monkeypatch.setattr(tr, "run_container", fake)
    tr.ContainerUnittestRunner().run_host_repro(project)
    (stdin,) = seen
    assert stdin is not None
    req = json.loads(stdin)
    assert set(req) == {"nonce", "calls"}
    assert "&lt;b&gt;x&lt;/b&gt;" not in stdin and "expect" not in stdin


def test_spec_module_cannot_live_in_hidden_dir(tmp_path: Path) -> None:
    """隠すディレクトリに実行器が呼ぶモジュールは置けない（隠しても必要なものは減らない）。"""
    spec = json.loads(json.dumps(SPEC))
    spec["cases"][0]["module"] = "security_tests.helper"
    project = write_project(tmp_path / "p", FIXED, spec=spec)
    (project / "security_tests" / "helper.py").write_text("def safe_name(n):\n    return n\n")
    with pytest.raises(SpecError) as e:
        load_specs(project)
    assert e.value.code == "module_reserved"


def test_unittest_repro_suite_still_sees_security_tests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """unittest の再現テスト（AL-045）は security_tests/ を実行するので、覆わない。"""
    project = write_project(tmp_path / "p", FIXED)
    (project / "security_tests" / "test_repro.py").write_text("import unittest\n")
    rec = _Recorder()
    monkeypatch.setattr(tr, "run_container", rec)
    runner = tr.ContainerUnittestRunner()
    runner.run_repro(project)
    runner.run(project)
    assert len(rec.calls) == 2
    for argv in rec.calls:
        assert not any("security_tests" in o for o in _options(argv, "--tmpfs"))
