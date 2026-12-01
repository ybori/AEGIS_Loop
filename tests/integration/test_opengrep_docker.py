"""ADR-019: 実 Docker での Opengrep 検査（合成フィクスチャ）と、対象側の抑制の無効化（赤チーム）。

Docker またはローカルで作る固定イメージ（infra/scanners/opengrep/build.sh）が無ければ skip。
環境依存のため safety マーカーは付けない（位置の写像・出力の検証・固定引数・不保存は
tests/contract/test_opengrep_adapter.py が Docker 非依存・safety で保証する）。
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_adapters.opengrep import IMAGE_PIN, OpengrepDockerRunner, OpengrepScanner, dedupe_results
from aegis_core.states import ScannerRunStatus
from tests.contract.test_opengrep_adapter import EXPECTED

DOCKER = shutil.which("docker")


def _image_ready(ref: str) -> bool:
    if DOCKER is None:
        return False
    try:
        return (
            subprocess.run(  # noqa: S603
                [DOCKER, "image", "inspect", ref], capture_output=True, timeout=30, check=False
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


needs_image = pytest.mark.skipif(
    not _image_ready(IMAGE_PIN.image_ref),
    reason="opengrep image not built (infra/scanners/opengrep/build.sh)",
)

Keys = set[tuple[str, str, int | None]]


def _scan(root: Path) -> tuple[ScannerRunStatus, Keys, tuple[str, ...]]:
    result = OpengrepScanner(OpengrepDockerRunner()).scan(
        ScanRequest(root, "python-static-v1", "p")
    )
    return (
        result.status,
        {(o.rule_id, o.relative_path, o.line) for o in result.observations},
        result.notes,
    )


def _readable(root: Path) -> None:
    """コンテナ内の非 root 利用者が読めるようにする（製品のスナップショット書き出しと同じ権限）。"""

    root.chmod(0o755)
    for p in root.rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)


@needs_image
def test_real_opengrep_on_interfile_cases(repo_root: Path) -> None:
    status, got, notes = _scan(repo_root / "fixtures" / "interfile-cases")
    assert status is ScannerRunStatus.SUCCESS, notes
    assert got == EXPECTED


_HELPER = "import os\n\n\ndef run(c):\n    return os.popen(c).read()  # noopengrep\n"
_VIEW = (
    "from flask import request\n"
    "\n"
    "from app import h\n"
    "\n"
    "\n"
    "def view():\n"
    '    return h.run(request.args["a"])  # nosemgrep\n'
)
_EXPECTED_PLANT: Keys = {("aegis.interfile.command", "app/v.py", 7)}


def _plant(root: Path, *, where: str = "app") -> None:
    d = root / where
    d.mkdir(parents=True, exist_ok=True)
    (d / "__init__.py").write_text("", encoding="utf-8")
    (d / "h.py").write_text(_HELPER, encoding="utf-8")
    (d / "v.py").write_text(_VIEW.replace("from app import", f"from {where} import"), "utf-8")
    _readable(root)


@needs_image
def test_nosem_comments_are_ignored(tmp_path: Path) -> None:
    _plant(tmp_path)
    status, got, _ = _scan(tmp_path)
    assert status is ScannerRunStatus.SUCCESS
    assert got == _EXPECTED_PLANT


@needs_image
def test_target_config_and_ignore_files_are_ignored(tmp_path: Path) -> None:
    """対象側の .semgrepignore / .semgrep.yml / .semgrep/ で検査を弱められない・規則を足せない。"""

    _plant(tmp_path)
    (tmp_path / ".semgrepignore").write_text("app/\n*.py\n", encoding="utf-8")
    (tmp_path / "app" / ".semgrepignore").write_text("*\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("app/\n", encoding="utf-8")
    rule = (
        "rules:\n  - id: aegis.interfile.fake\n    languages: [python]\n    severity: ERROR\n"
        "    message: x\n    pattern: import os\n"
    )
    (tmp_path / ".semgrep.yml").write_text(rule, encoding="utf-8")
    (tmp_path / ".semgrep").mkdir()
    (tmp_path / ".semgrep" / "rules.yml").write_text(rule, encoding="utf-8")
    (tmp_path / ".semgrep" / "settings.yml").write_text("has_shown_metrics_notification: true\n")
    _readable(tmp_path)
    status, got, _ = _scan(tmp_path)
    assert status is ScannerRunStatus.SUCCESS
    assert got == _EXPECTED_PLANT


@needs_image
def test_code_in_default_ignored_dir_names_is_scanned(tmp_path: Path) -> None:
    """既定で除外される名前のディレクトリに置いても検査を逃れられない。

    Opengrep は .semgrepignore が無いとき tests/ vendor/ build/ dist/ node_modules/ 等を除外する。
    （.venv/ 等の「.」で始まる名前は import 文で参照できないため、ここでは試していない）
    """

    for d in ("tests", "vendor", "build", "dist", "node_modules"):
        _plant(tmp_path, where=d)
    _readable(tmp_path)
    status, got, _ = _scan(tmp_path)
    assert status is ScannerRunStatus.SUCCESS
    assert {p for _r, p, _l in got} == {
        "tests/v.py",
        "vendor/v.py",
        "build/v.py",
        "dist/v.py",
        "node_modules/v.py",
    }


@needs_image
def test_oversized_file_makes_result_partial(tmp_path: Path) -> None:
    """サイズ上限（1 MB）で黙って飛ばされたファイルがあれば成功扱いにしない。"""

    _plant(tmp_path)
    (tmp_path / "app" / "big.py").write_text("x = 1\n" * 200_000, encoding="utf-8")
    _readable(tmp_path)
    status, got, notes = _scan(tmp_path)
    assert status is ScannerRunStatus.PARTIAL
    assert any("not reported as scanned" in n for n in notes)
    assert got == _EXPECTED_PLANT


@needs_image
def test_unreadable_directory_is_not_success(tmp_path: Path) -> None:
    _plant(tmp_path)
    (tmp_path / "app").chmod(0o700)
    status, got, _ = _scan(tmp_path)
    assert status is not ScannerRunStatus.SUCCESS
    assert got == set()


@needs_image
def test_missing_image_is_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from aegis_adapters import opengrep

    _plant(tmp_path)
    monkeypatch.setattr(opengrep, "_IMAGE_REF", "aegis-local/opengrep@sha256:" + "0" * 64)
    result = OpengrepScanner(OpengrepDockerRunner()).scan(ScanRequest(tmp_path, "p", "p"))
    assert result.status is ScannerRunStatus.ERROR and result.error_code == "nonzero_exit"


@needs_image
def test_dedupe_with_real_semgrep(repo_root: Path) -> None:
    """Semgrep 固定ルールが同じ行を同じ種類で指摘していれば、Opengrep 側を落とす。"""

    from aegis_adapters.semgrep import IMAGE_PIN as SEMGREP_PIN
    from aegis_adapters.semgrep import SemgrepScanner

    if not _image_ready(SEMGREP_PIN.image_ref):
        pytest.skip("semgrep image not available")
    req = ScanRequest(repo_root / "fixtures" / "interfile-cases", "python-static-v1", "p")
    sg = SemgrepScanner().scan(req)
    og = OpengrepScanner().scan(req)
    _, deduped = dedupe_results([sg, og])
    sg_keys = {(o.relative_path, o.line) for o in sg.observations}
    og_keys = {(o.relative_path, o.line) for o in og.observations}
    left = {(o.relative_path, o.line) for o in deduped.observations}
    # 同じ行を Semgrep も指摘した Opengrep の指摘だけが落ちる（種類の一致は契約テストで検証）
    assert og_keys - left <= sg_keys
    assert left, "cross-file call sites remain after deduplication"
    assert not {k for k in left if k[0] == "app/helpers.py"}
