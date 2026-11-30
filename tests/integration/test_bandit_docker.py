"""ADR-017: 実 Docker での Bandit 検査（合成フィクスチャ）と、対象側の抑制の無効化（赤チーム）。

Docker またはローカルで作る固定イメージ（infra/scanners/bandit/build.sh）が無ければ skip。
環境依存のため safety マーカーは付けない（写像・固定引数・不保存は
tests/contract/test_bandit_adapter.py が Docker 非依存・safety で保証する）。
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.bandit import IMAGE_PIN, BanditDockerRunner, BanditScanner
from aegis_adapters.base import ScanRequest
from aegis_core.states import ScannerRunStatus

DOCKER = shutil.which("docker")


def _image_ready() -> bool:
    if DOCKER is None:
        return False
    try:
        return (
            subprocess.run(  # noqa: S603
                [DOCKER, "image", "inspect", IMAGE_PIN.image_ref],
                capture_output=True,
                timeout=30,
                check=False,
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


needs_image = pytest.mark.skipif(
    not _image_ready(), reason="bandit image not built (infra/scanners/bandit/build.sh)"
)


def _scan(root: Path) -> tuple[ScannerRunStatus, set[tuple[str, str, int | None]]]:
    result = BanditScanner(BanditDockerRunner()).scan(ScanRequest(root, "python-static-v1", "p"))
    return result.status, {(o.rule_id, o.relative_path, o.line) for o in result.observations}


# 実測（2026-11-30、bandit 1.9.4）。固定文字列の os.system / os.popen（negative.py L19-20、
# 重大度 LOW）は除外される。negative*.py の 4 件は Semgrep の陰性例だが Bandit は指摘する
# （ADR-017 §5）。
EXPECTED_SEMGREP_CASES = {
    ("bandit.B307", "app/negative.py", 15),
    ("bandit.B324", "app/negative_al040.py", 21),
    ("bandit.B105", "app/negative_bench.py", 22),
    ("bandit.B105", "app/negative_bench.py", 24),
    ("bandit.B602", "app/positive.py", 11),
    ("bandit.B602", "app/positive.py", 12),
    ("bandit.B605", "app/positive.py", 13),
    ("bandit.B506", "app/positive.py", 14),
    ("bandit.B506", "app/positive.py", 15),
    ("bandit.B301", "app/positive.py", 17),
    ("bandit.B307", "app/positive.py", 18),
    ("bandit.B102", "app/positive.py", 19),
    ("bandit.B506", "app/positive.py", 20),
    ("bandit.B105", "app/positive_al040.py", 11),
    ("bandit.B608", "app/positive_al040.py", 16),
    ("bandit.B608", "app/positive_al040.py", 17),
    ("bandit.B608", "app/positive_al040.py", 18),
    ("bandit.B608", "app/positive_al040.py", 19),
    ("bandit.B324", "app/positive_al040.py", 25),
    ("bandit.B201", "app/positive_al040.py", 43),
    ("bandit.B701", "app/positive_al040b.py", 10),
    ("bandit.B105", "app/positive_bench.py", 11),
    ("bandit.B105", "proj/settings.py", 3),
    # Rules(v2) で追加された陽性フィクスチャ（同日に統合）に対する Bandit の検出
    ("bandit.B703", "app/positive_v2_django.py", 24),
    ("bandit.B608", "app/positive_v2_django.py", 36),
    ("bandit.B611", "app/positive_v2_django.py", 36),
    ("bandit.B704", "app/positive_v2_flask.py", 83),
    ("bandit.B302", "app/positive_v2_misc.py", 27),
    ("bandit.B301", "app/positive_v2_misc.py", 28),
}


@needs_image
def test_real_bandit_on_semgrep_cases(repo_root: Path) -> None:
    status, got = _scan(repo_root / "fixtures" / "semgrep-cases")
    assert status is ScannerRunStatus.SUCCESS
    assert got == EXPECTED_SEMGREP_CASES


_VULN = (
    "import subprocess\n"
    "import yaml\n"
    "\n"
    "\n"
    "def run(cmd, data):\n"
    "    subprocess.call(cmd, shell=True)  # nosec\n"
    "    subprocess.call(cmd, shell=True)  # nosec B602\n"
    "    return yaml.load(data)  # nosec: B506\n"
)
_EXPECTED_VULN = {
    ("bandit.B602", "app/vuln.py", 6),
    ("bandit.B602", "app/vuln.py", 7),
    ("bandit.B506", "app/vuln.py", 8),
}


def _readable(root: Path) -> None:
    """コンテナ内の非 root 利用者が読めるようにする（製品のスナップショット書き出しと同じ権限）。"""

    root.chmod(0o755)
    for p in root.rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)


def _plant(root: Path) -> None:
    (root / "app").mkdir(parents=True)
    (root / "app" / "vuln.py").write_text(_VULN, encoding="utf-8")
    _readable(root)


@needs_image
def test_nosec_comments_are_ignored(tmp_path: Path) -> None:
    _plant(tmp_path)
    status, got = _scan(tmp_path)
    assert status is ScannerRunStatus.SUCCESS
    assert got == _EXPECTED_VULN


@needs_image
def test_target_config_files_are_ignored(tmp_path: Path) -> None:
    """対象側の .bandit（複数）・pyproject.toml・setup.cfg・bandit.yaml で検査を弱められない。"""

    _plant(tmp_path)
    ini = "[bandit]\nskips = B602,B506\nexclude = /input/app\ntests = B101\nlevel = HIGH\n"
    (tmp_path / ".bandit").write_text(ini, encoding="utf-8")
    # 自動探索では 2 つ目の .bandit で bandit が終了（rc=2）する。明示 --ini でそもそも探さない
    (tmp_path / "app" / ".bandit").write_text(ini, encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[tool.bandit]\nskips = ["B602", "B506"]\nexclude_dirs = ["app"]\n', encoding="utf-8"
    )
    (tmp_path / "setup.cfg").write_text("[bandit]\nskips = B602,B506\n", encoding="utf-8")
    (tmp_path / "bandit.yaml").write_text("skips: ['B602', 'B506']\n", encoding="utf-8")
    _readable(tmp_path)
    status, got = _scan(tmp_path)
    assert status is ScannerRunStatus.SUCCESS
    assert got == _EXPECTED_VULN


@needs_image
def test_unparseable_file_makes_result_partial(tmp_path: Path) -> None:
    _plant(tmp_path)
    (tmp_path / "app" / "py2.py").write_text("print 'python 2 only'\n", encoding="utf-8")
    _readable(tmp_path)
    status, got = _scan(tmp_path)
    assert status is ScannerRunStatus.PARTIAL  # 検査できなかったファイルがある → 成功扱いにしない
    assert got == _EXPECTED_VULN


@needs_image
def test_literal_shell_command_not_reported(tmp_path: Path) -> None:
    (tmp_path / "ops.py").write_text(
        'import os\n\n\ndef f(name):\n    os.system("uptime")\n    os.system("ls " + name)\n',
        encoding="utf-8",
    )
    _readable(tmp_path)
    status, got = _scan(tmp_path)
    assert status is ScannerRunStatus.SUCCESS
    assert got == {("bandit.B605", "ops.py", 6)}


@needs_image
def test_code_in_default_excluded_dir_names_is_scanned(tmp_path: Path) -> None:
    """Bandit 既定の除外名（.tox, .git, *.egg 等）のディレクトリに置いても検査を逃れられない。"""

    for d in (".tox", "x.egg", "build/.eggs"):
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "m.py").write_text(_VULN, encoding="utf-8")
    _readable(tmp_path)
    status, got = _scan(tmp_path)
    assert status is ScannerRunStatus.SUCCESS
    assert {p for _r, p, _l in got} == {".tox/m.py", "x.egg/m.py", "build/.eggs/m.py"}


@needs_image
def test_unreadable_directory_is_not_success(tmp_path: Path) -> None:
    """非 root で読めないディレクトリを Bandit は黙って飛ばす（0 件の成功）。成功扱いにしない。"""

    _plant(tmp_path)
    (tmp_path / "app").chmod(0o700)
    status, got = _scan(tmp_path)
    assert status is ScannerRunStatus.PARTIAL
    assert got == set()
