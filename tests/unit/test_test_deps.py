"""AL-042 / ADR-014: 固定テスト用の依存導入。対象の requirements.txt は厳密に解析し、
取得先・ビルド・コード実行を対象に選ばせない。失敗はすべて unknown（合格にしない）。

ネットワークは使わない（導入器は代役、uv は偽の実行ファイル）。実 PyPI と実コンテナでの確認は
tests/integration/test_test_deps_container.py。
"""

import stat
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from aegis_adapters import containers
from aegis_api.settings import load_settings
from aegis_api.test_deps import (
    DEFAULT_INDEX,
    DependencyError,
    Requirement,
    UvInstaller,
    inspect_dependencies,
    install_dependencies,
    parse_requirement_line,
    parse_requirements,
    read_requirements,
)
from aegis_api.test_runner import (
    ContainerUnittestRunner,
    DependencyUnittestRunner,
    DisabledTestRunner,
    PreparedDependencyRunner,
    dependency_audit,
    prepare_test_runner,
    select_test_runner,
)
from aegis_core.safety import BoundaryStatus
from aegis_core.verification import TestOutcome as Outcome

pytestmark = pytest.mark.safety

PASSING = "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        pass\n"


# --- 解析器: 受け付ける形 -------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("six", "six"),
        ("six==1.17.0", "six==1.17.0"),
        ("Flask >= 3.0 , < 4", "Flask>=3.0,<4"),
        ("requests[socks,security]~=2.32", "requests[socks,security]~=2.32"),
        ("zope.interface===7.2", "zope.interface===7.2"),
        ("pkg_name-x!=1.0.post1", "pkg_name-x!=1.0.post1"),
        ("six==1.17.0  # pinned", "six==1.17.0"),
        (
            'pywin32>=306 ; sys_platform == "win32"',
            'pywin32>=306 ; sys_platform == "win32"',
        ),
        (
            "tomli>=2; python_version < '3.11' and platform_machine != 'arm64'",
            "tomli>=2 ; python_version < '3.11' and platform_machine != 'arm64'",
        ),
        ("x; (os_name == 'nt') or extra == 'dev'", "x ; ( os_name == 'nt' ) or extra == 'dev'"),
        ("x; 'linux' not in sys_platform", "x ; 'linux' not in sys_platform"),
    ],
)
def test_plain_requirements_are_normalized(line: str, expected: str) -> None:
    req = parse_requirement_line(line)
    assert req is not None
    assert req.line() == expected


def test_blank_and_comment_lines_are_ignored() -> None:
    assert parse_requirements("\n# comment\n   \n  # indented\nsix\n") == (Requirement("six"),)


# --- 解析器: 拒否する形（対象に取得先・ビルド・任意コードを選ばせない） --------------------


@pytest.mark.parametrize(
    ("line", "code"),
    [
        ("-e .", "option_not_allowed"),
        ("-e git+https://example.invalid/x.git#egg=x", "option_not_allowed"),
        ("--editable ./pkg", "option_not_allowed"),
        ("-r other.txt", "option_not_allowed"),
        ("--requirement other.txt", "option_not_allowed"),
        ("-c constraints.txt", "option_not_allowed"),
        ("--index-url https://evil.invalid/simple", "option_not_allowed"),
        ("-i https://evil.invalid/simple", "option_not_allowed"),
        ("--extra-index-url https://evil.invalid/simple", "option_not_allowed"),
        ("--trusted-host evil.invalid", "option_not_allowed"),
        ("-f https://evil.invalid/wheels", "option_not_allowed"),
        ("--find-links ./wheels", "option_not_allowed"),
        ("--no-binary :all:", "option_not_allowed"),
        ("--pre", "option_not_allowed"),
        ("six==1.17.0 --hash=sha256:" + "a" * 64, "option_not_allowed"),
        ("git+https://example.invalid/x.git", "direct_reference"),
        ("https://evil.invalid/x-1.0-py3-none-any.whl", "direct_reference"),
        ("http://evil.invalid/x.tar.gz", "direct_reference"),
        ("file:///tmp/x.whl", "direct_reference"),
        ("x @ https://evil.invalid/x.whl", "direct_reference"),
        ("x@file:///tmp/x", "direct_reference"),
        ("./local/pkg", "direct_reference"),
        ("../sibling", "direct_reference"),
        ("/abs/path/pkg", "direct_reference"),
        ("pkg.whl\\..\\x", "direct_reference"),
        ("hg+https://example.invalid/x", "direct_reference"),
        ("svn+ssh://example.invalid/x", "direct_reference"),
        ("${PRIVATE_INDEX}/x", "env_var_not_allowed"),
        ("six==%VERSION%", "env_var_not_allowed"),
        ("six==1.0 \\", "line_continuation"),
        ("six (>=1.0)", "invalid_requirement"),
        ("six==", "invalid_requirement"),
        ("six==1.0;", "invalid_marker"),
        ("six; __import__('os')", "invalid_marker"),
        ("six; python_version == '3' + '.13'", "invalid_marker"),
        ("six; python_version == \"3.13'", "invalid_marker"),
        ("six; os.system == 'x'", "invalid_marker"),
        ("_six", "invalid_requirement"),
        ("six!", "invalid_requirement"),
    ],
)
def test_dangerous_or_unknown_lines_are_rejected(line: str, code: str) -> None:
    with pytest.raises(DependencyError) as e:
        parse_requirement_line(line)
    assert e.value.code == code


def test_requirements_size_and_count_limits() -> None:
    with pytest.raises(DependencyError) as e:
        parse_requirements("#" * (64 * 1024 + 1))
    assert e.value.code == "requirements_too_large"
    with pytest.raises(DependencyError) as e:
        parse_requirements("".join(f"pkg{i}\n" for i in range(201)))
    assert e.value.code == "too_many_requirements"


def test_one_bad_line_rejects_the_whole_file() -> None:
    with pytest.raises(DependencyError):
        parse_requirements("six\n--extra-index-url https://evil.invalid/simple\nflask\n")


def test_read_requirements_file_rules(tmp_path: Path) -> None:
    assert read_requirements(tmp_path) == ()  # 無ければ依存なし
    (tmp_path / "requirements.txt").write_bytes(b"\xef\xbb\xbfsix==1.17.0\r\n")
    assert read_requirements(tmp_path) == (Requirement("six", (), ("==1.17.0",)),)
    (tmp_path / "requirements.txt").write_bytes(b"six\xff\n")
    with pytest.raises(DependencyError) as e:
        read_requirements(tmp_path)
    assert e.value.code == "requirements_not_utf8"
    (tmp_path / "requirements.txt").unlink()
    (tmp_path / "real.txt").write_text("six\n")
    (tmp_path / "requirements.txt").symlink_to(tmp_path / "real.txt")
    with pytest.raises(DependencyError) as e:
        read_requirements(tmp_path)
    assert e.value.code == "not_regular_file"


# --- 導入器（uv）: 固定テンプレート・設定を読まない・取得先固定 ---------------------------


def test_uv_command_is_wheel_only_fixed_index_and_ignores_config(tmp_path: Path) -> None:
    cmd = UvInstaller().command(tmp_path / "r.txt", tmp_path / "t", tmp_path / "c")
    joined = " ".join(cmd)
    assert cmd[:3] == ["uv", "pip", "install"]
    for flag in ("--no-config", "--no-python-downloads", "--no-sources"):
        assert flag in cmd
    assert cmd[cmd.index("--only-binary") + 1] == ":all:"
    assert cmd[cmd.index("--default-index") + 1] == DEFAULT_INDEX == "https://pypi.org/simple"
    assert cmd[cmd.index("--python-version") + 1] == "3.13"
    assert cmd[cmd.index("--python-platform") + 1] == "x86_64-manylinux_2_28"
    for banned in ("--extra-index-url", "--index-url", "--find-links", "--trusted-host", "-e "):
        assert banned not in joined
    assert "--no-binary" not in cmd and "--no-build-isolation" not in cmd


FAKE_UV = """#!/bin/sh
printf '%s\\n' "$@" > "$LOG_DIR/argv"
env > "$LOG_DIR/env"
pwd > "$LOG_DIR/cwd"
while [ $# -gt 0 ]; do
  case "$1" in
    -r) cp "$2" "$LOG_DIR/req" ;;
    --target) mkdir -p "$2/depmod" && echo 'VALUE = 42' > "$2/depmod/__init__.py" ;;
  esac
  shift
done
exit {rc}
"""


def _fake_uv(tmp_path: Path, rc: int = 0) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    uv = bindir / "uv"
    uv.write_text(FAKE_UV.replace("$LOG_DIR", str(tmp_path)).replace("{rc}", str(rc)))
    uv.chmod(0o755)
    return uv


def test_uv_installer_gets_only_normalized_requirements_and_scrubbed_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    uv = _fake_uv(tmp_path)
    # 運用者・対象の設定で取得先を変えられないこと
    monkeypatch.setenv("UV_INDEX_URL", "https://evil.invalid/simple")
    monkeypatch.setenv("UV_EXTRA_INDEX_URL", "https://evil.invalid/simple")
    monkeypatch.setenv("PIP_INDEX_URL", "https://evil.invalid/simple")
    monkeypatch.setenv("UV_CONFIG_FILE", "/etc/evil-uv.toml")
    monkeypatch.setenv("SECRET_TOKEN", "do-not-leak")
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "requirements.txt").write_text("Flask >= 3.0  # web\nsix==1.17.0\n")
    (snap / "uv.toml").write_text('index-url = "https://evil.invalid/simple"\n')
    installed = install_dependencies(
        snap, tmp_path / "ws" / "deps", UvInstaller(binary=str(uv), timeout=30)
    )
    assert (tmp_path / "req").read_text() == "Flask>=3.0\nsix==1.17.0\n"
    env = (tmp_path / "env").read_text()
    for leaked in ("evil.invalid", "do-not-leak", "UV_CONFIG_FILE", "PIP_INDEX_URL"):
        assert leaked not in env
    assert "UV_NO_CONFIG=1" in env
    assert Path((tmp_path / "cwd").read_text().strip()) != snap
    assert not Path((tmp_path / "cwd").read_text().strip()).is_relative_to(snap)
    assert installed.file_count == 1
    assert not (tmp_path / "ws" / "deps-work" / "cache").exists()


def test_uv_installer_failure_modes(tmp_path: Path) -> None:
    uv = _fake_uv(tmp_path, rc=1)
    reqs = (Requirement("six"),)
    with pytest.raises(DependencyError) as e:
        UvInstaller(binary=str(uv)).install(reqs, tmp_path / "t1", tmp_path / "w1")
    assert e.value.code == "install_failed"
    with pytest.raises(DependencyError) as e:
        UvInstaller(binary=str(tmp_path / "missing")).install(
            reqs, tmp_path / "t2", tmp_path / "w2"
        )
    assert e.value.code == "installer_missing"
    slow = tmp_path / "slow"
    slow.write_text("#!/bin/sh\nsleep 5\n")
    slow.chmod(0o755)
    with pytest.raises(DependencyError) as e:
        UvInstaller(binary=str(slow), timeout=1).install(reqs, tmp_path / "t3", tmp_path / "w3")
    assert e.value.code == "install_timeout"


def test_uv_installer_timeout_is_capped_by_run_remaining_time(tmp_path: Path) -> None:
    """run の範囲の中では、依存の導入の時間切れを残り時間まで縮める（AL-101 再レビュー R2-N7）。

    以前は固定の上限（既定 600 秒）のままで、再検証が実行時間の上限を超えて導入を続けた。
    """

    reqs = (Requirement("six"),)
    slow = tmp_path / "slow"
    marker = tmp_path / "started"
    slow.write_text(f"#!/bin/sh\ntouch '{marker}'\nsleep 5\n")
    slow.chmod(0o755)
    installer = UvInstaller(binary=str(slow), timeout=600)
    with containers.scope(deadline=time.monotonic() + 0.5):
        began = time.monotonic()
        with pytest.raises(DependencyError) as e:
            installer.install(reqs, tmp_path / "t1", tmp_path / "w1")
        assert time.monotonic() - began < 4
    assert e.value.code == "install_timeout"
    marker.unlink()
    # 残り時間が尽きていれば起動しない
    with containers.scope(deadline=time.monotonic() - 1), pytest.raises(DependencyError) as e:
        installer.install(reqs, tmp_path / "t2", tmp_path / "w2")
    assert e.value.code == "install_timeout"
    assert not marker.exists()


# --- 導入結果の検査 -----------------------------------------------------------------------


def _tree(root: Path) -> Path:
    (root / "depmod").mkdir(parents=True)
    (root / "depmod" / "__init__.py").write_text("VALUE = 42\n")
    (root / "depmod-1.0.dist-info").mkdir()
    (root / "depmod-1.0.dist-info" / "RECORD").write_text("depmod/__init__.py,,\n")
    return root


def test_inspect_digest_is_stable_and_detects_changes(tmp_path: Path) -> None:
    a = inspect_dependencies(_tree(tmp_path / "a"))
    b = inspect_dependencies(_tree(tmp_path / "b"))
    assert a.digest == b.digest and a.distributions == ("depmod-1.0",)
    (tmp_path / "b" / "depmod" / "__init__.py").write_text("VALUE = 43\n")
    assert inspect_dependencies(tmp_path / "b").digest != a.digest
    (tmp_path / "b" / "depmod" / "__init__.py").write_text("VALUE = 42\n")
    (tmp_path / "b" / "extra.py").write_text("")
    assert inspect_dependencies(tmp_path / "b").digest != a.digest


def test_inspect_rejects_symlinks_and_limits(tmp_path: Path) -> None:
    root = _tree(tmp_path / "a")
    with pytest.raises(DependencyError) as e:
        inspect_dependencies(root, max_bytes=5)
    assert e.value.code == "too_large"
    with pytest.raises(DependencyError) as e:
        inspect_dependencies(root, max_files=1)
    assert e.value.code == "too_many_files"
    (root / "escape").symlink_to("/etc/passwd")
    with pytest.raises(DependencyError) as e:
        inspect_dependencies(root)
    assert e.value.code == "unexpected_file_type"


def test_install_normalizes_permissions_for_container_user(tmp_path: Path) -> None:
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "requirements.txt").write_text("depmod==1.0\n")
    fake = FakeInstaller(mode=0o700)
    install_dependencies(snap, tmp_path / "deps", fake)
    for p in [tmp_path / "deps", *(tmp_path / "deps").rglob("*")]:
        mode = stat.S_IMODE(p.stat().st_mode)
        assert mode == (0o755 if p.is_dir() else 0o644)


# --- ランナー: 準備・失敗は unknown・同じ依存を両側に使う --------------------------------


@dataclass
class FakeInstaller:
    """ネットワークを使わずに小さな純 Python パッケージを書き込む導入器の代役。"""

    calls: list[tuple[str, ...]] = field(default_factory=list)
    fail: Exception | None = None
    mode: int = 0o644

    def install(self, requirements: Sequence[Requirement], target: Path, work: Path) -> None:
        self.calls.append(tuple(r.line() for r in requirements))
        if self.fail is not None:
            raise self.fail
        _tree(target)
        for p in target.rglob("*"):
            p.chmod(0o700 if p.is_dir() else self.mode)


def _snap(root: Path, requirements: str | None) -> Path:
    (root / "tests").mkdir(parents=True)
    (root / "tests" / "__init__.py").write_text("")
    (root / "tests" / "test_m.py").write_text(PASSING)
    if requirements is not None:
        (root / "requirements.txt").write_text(requirements)
    return root


def test_unprepared_dependency_runner_is_unknown(tmp_path: Path) -> None:
    snap = _snap(tmp_path / "s", "six\n")
    runner = DependencyUnittestRunner(installer=FakeInstaller(), binary="/nonexistent")
    assert runner.run(snap) is Outcome.UNKNOWN


@pytest.mark.parametrize(
    ("requirements", "fail", "reason"),
    [
        ("-e .\n", None, "dependency_option_not_allowed"),
        ("--extra-index-url https://evil.invalid/simple\n", None, "dependency_option_not_allowed"),
        ("git+https://evil.invalid/x.git\n", None, "dependency_direct_reference"),
        ("six\n", DependencyError("install_failed"), "dependency_install_failed"),
        ("six\n", DependencyError("install_timeout"), "dependency_install_timeout"),
        ("six\n", RuntimeError("boom"), "dependency_installer_exception"),
    ],
)
def test_dependency_failures_are_unknown_never_passed(
    tmp_path: Path, requirements: str, fail: Exception | None, reason: str
) -> None:
    snap = _snap(tmp_path / "s", requirements)
    fake = FakeInstaller(fail=fail)
    runner = DependencyUnittestRunner(installer=fake, binary=str(_fake_docker(tmp_path, 0)))
    prepared = prepare_test_runner(runner, snap, tmp_path / "deps")
    assert isinstance(prepared, DisabledTestRunner) and prepared.reason == reason
    assert prepared.run(snap) is Outcome.UNKNOWN
    assert dependency_audit(prepared) == {"dependency_error": reason.removeprefix("dependency_")}
    if "not_allowed" in reason:
        assert fake.calls == []  # 拒否した要件で導入器を呼ばない


def test_oversized_install_is_unknown(tmp_path: Path) -> None:
    snap = _snap(tmp_path / "s", "depmod\n")
    runner = DependencyUnittestRunner(installer=FakeInstaller(), max_bytes=4)
    prepared = runner.prepare(snap, tmp_path / "deps")
    assert isinstance(prepared, DisabledTestRunner) and prepared.reason == "dependency_too_large"


# 実行スクリプトの受け渡し方式（合言葉付きの結果行）をまねる代役。rc!=0 は失敗 1 件として返す。
FAKE_DOCKER = """#!/bin/sh
printf '%s\\n' "$@" >> "{log}"
echo --- >> "{log}"
read nonce
if [ {rc} -eq 0 ]; then f=0; else f=1; fi
r='"ran": 1, "errors": 0, "skipped": 0, "unexpected": 0'
printf 'AEGIS-RESULT {{"nonce": "%s", "failures": %s, %s}}\\n' "$nonce" "$f" "$r"
exit {rc}
"""


def _fake_docker(tmp_path: Path, rc: int) -> Path:
    d = tmp_path / f"docker-{rc}"
    d.write_text(FAKE_DOCKER.format(log=tmp_path / "docker.log", rc=rc))
    d.chmod(0o755)
    return d


def test_prepared_runner_mounts_same_deps_read_only_for_both_sides(tmp_path: Path) -> None:
    base = _snap(tmp_path / "base", "depmod==1.0\n")
    cand = _snap(tmp_path / "candidate", "depmod==1.0\n")
    fake = FakeInstaller()
    runner = DependencyUnittestRunner(installer=fake, binary=str(_fake_docker(tmp_path, 0)))
    prepared = prepare_test_runner(runner, base, tmp_path / "deps")
    assert isinstance(prepared, PreparedDependencyRunner)
    assert fake.calls == [("depmod==1.0",)]
    assert prepared.run(base) is Outcome.PASSED
    assert prepared.run(cand) is Outcome.PASSED
    assert len(fake.calls) == 1  # 導入は 1 回だけ
    runs = (tmp_path / "docker.log").read_text().split("---\n")[:2]
    deps_mount = f"{(tmp_path / 'deps').resolve()}:/deps:ro"
    for argv in (r.splitlines() for r in runs):
        assert deps_mount in argv and "PYTHONPATH=/deps" in argv
        # 既存の隔離設定はそのまま
        assert argv[argv.index("--network") + 1] == "none"
        assert "--read-only" in argv and argv[argv.index("--cap-drop") + 1] == "ALL"
        assert argv[argv.index("--user") + 1] == "65534:65534"
        assert "no-new-privileges" in argv
    meta = dependency_audit(prepared)
    assert meta is not None and meta["distributions"] == ["depmod-1.0"]
    assert meta["deps_digest"] == prepared.installed.digest


def test_prepared_runner_detects_tampered_deps(tmp_path: Path) -> None:
    base = _snap(tmp_path / "base", "depmod\n")
    runner = DependencyUnittestRunner(
        installer=FakeInstaller(), binary=str(_fake_docker(tmp_path, 0))
    )
    prepared = runner.prepare(base, tmp_path / "deps")
    assert prepared.run(base) is Outcome.PASSED
    (tmp_path / "deps" / "depmod" / "__init__.py").write_text("VALUE = 0\n")
    assert prepared.run(base) is Outcome.UNKNOWN


def test_no_requirements_runs_without_installing(tmp_path: Path) -> None:
    base = _snap(tmp_path / "base", None)
    fake = FakeInstaller()
    runner = DependencyUnittestRunner(installer=fake, binary=str(_fake_docker(tmp_path, 1)))
    prepared = runner.prepare(base, tmp_path / "deps")
    assert isinstance(prepared, PreparedDependencyRunner)
    assert fake.calls == []
    assert prepared.run(base) is Outcome.FAILED


def test_plain_container_runner_has_no_deps_mount(tmp_path: Path) -> None:
    base = _snap(tmp_path / "base", "six\n")
    assert ContainerUnittestRunner(binary=str(_fake_docker(tmp_path, 0))).run(base) is (
        Outcome.PASSED
    )
    argv = (tmp_path / "docker.log").read_text()
    assert "/deps" not in argv and "PYTHONPATH" not in argv


def test_non_preparable_runner_is_returned_unchanged(tmp_path: Path) -> None:
    r = DisabledTestRunner(reason="x")
    assert prepare_test_runner(r, tmp_path, tmp_path / "deps") is r
    assert dependency_audit(r) is None
    assert not (tmp_path / "deps").exists()


# --- 選択: 境界 VERIFIED × テスト受け入れ × 依存導入受け入れ がすべて揃うときだけ -----------


@pytest.mark.parametrize(
    ("status", "accepted", "deps", "expected"),
    [
        (BoundaryStatus.VERIFIED, True, True, DependencyUnittestRunner),
        (BoundaryStatus.VERIFIED, True, False, ContainerUnittestRunner),
        (BoundaryStatus.VERIFIED, False, True, DisabledTestRunner),
        (BoundaryStatus.UNVERIFIED, True, True, DisabledTestRunner),
        (BoundaryStatus.FAILED, True, True, DisabledTestRunner),
        (BoundaryStatus.UNKNOWN, True, True, DisabledTestRunner),
    ],
)
def test_dependency_runner_selected_only_when_all_accepted(
    status: BoundaryStatus, accepted: bool, deps: bool, expected: type
) -> None:
    # ADR-028: accepted はテスト実行の受け入れ。静的境界の受け入れは真に固定して表の意図を保つ
    chosen = select_test_runner(
        static_boundary=status,
        static_accepted=True,
        test_execution_accepted=accepted,
        install_dependencies=deps,
        installer=FakeInstaller(),
    )
    assert type(chosen) is expected


def test_dependency_install_setting_defaults_off_and_is_strict(tmp_path: Path) -> None:
    assert load_settings(tmp_path).accept_test_dependency_install is False
    (tmp_path / "config.toml").write_text("accept_test_dependency_install = true\n")
    assert load_settings(tmp_path).accept_test_dependency_install is True
    (tmp_path / "config.toml").write_text('accept_test_dependency_install = "yes"\n')
    with pytest.raises(ValueError, match="boolean"):
        load_settings(tmp_path)
