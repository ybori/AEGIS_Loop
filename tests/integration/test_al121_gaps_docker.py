"""AL-121: 実 Gitleaks 8.30.1・実 Trivy 0.76.2 で確かめる（固定イメージ。取得しない）。

safety の試験（AL-115）。固定イメージと空の DB だけを使い、ネットワークに出ない。
Docker か固定イメージが無いときの skip は、safety の SKIP として関門で不合格になる
（検査不能を合格にしない）。
判定の論理は tests/contract/test_al121_scanner_gaps.py と
tests/integration/test_al121_withheld_control_files.py が Docker なしでも保証する。

- G6-F2: 検査コンテナ（uid 65534）がマウントを読めないとき、実 Gitleaks は rc 0・``[]`` を返す
  （以前のアダプターは success・指摘 0）。アダプターは読んだバイト数の記録から error にする。
  読めるときの記録は、アダプターの下限（expected_scanned_bytes）以上であること。
- G6-F3: 実 Trivy は依存の定義だけ（ロックファイルなし）を読まない。アダプターは no_lockfile の
  欠けにする。

秘密値は断片から合成した実在しない値（ADR-009）。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis_adapters import gitleaks_skips
from aegis_adapters.gitleaks import (
    _GITLEAKS_ARGS,
    GitleaksDockerRunner,
    GitleaksScanner,
    scanned_bytes,
)
from aegis_core.states import ScannerRunStatus
from tests.contract.test_al121_scanner_gaps import MANIFEST_ONLY
from tests.contract.test_gitleaks_trivy_gaps import TOKEN_LINE
from tests.integration.test_gitleaks_trivy_gaps_docker import (
    _req,
    _trivy,
    _write,
    needs_gitleaks,
    needs_trivy,
)

pytestmark = pytest.mark.safety


@needs_gitleaks
def test_real_gitleaks_unreadable_mount_is_error_not_clean(tmp_path: Path) -> None:
    root = _write(tmp_path / "snap", {"app/cfg.py": TOKEN_LINE})
    root.chmod(0o700)  # 検査コンテナ（別ユーザー）から読めない
    proc = GitleaksDockerRunner().run(list(_GITLEAKS_ARGS), input_mount=str(root))
    # 実ツールの振る舞い（G6-F2 の前提）: 失敗せず、指摘なしの配列と 0 バイトの記録
    assert (proc.returncode, proc.stdout.strip()) == (0, "[]")
    assert scanned_bytes(proc.stderr) == 0
    r = GitleaksScanner().scan(_req(root))
    assert (r.status, r.error_code) == (ScannerRunStatus.ERROR, "incomplete_read")


@needs_gitleaks
def test_real_gitleaks_recorded_bytes_cover_the_expected_minimum(tmp_path: Path) -> None:
    wide = "secret value here, not ascii-detectable\n".encode("utf-16")
    files = {
        "app/cfg.py": TOKEN_LINE,
        "app/crlf.py": b"x = 1\r\ny = 2\r\n",
        "app/nonl.txt": b"abc",
        "app/u16.txt": wide,
        "app/long.txt": b"a" * 150_000,
        "app/backup.zip": TOKEN_LINE,
        "docs/m.pdf": b"%PDF-1.4\n" + TOKEN_LINE,
        "app/empty.txt": b"",
    }
    root = _write(tmp_path / "snap", files)
    proc = GitleaksDockerRunner().run(list(_GITLEAKS_ARGS), input_mount=str(root))
    recorded = scanned_bytes(proc.stderr)
    expected = gitleaks_skips.expected_scanned_bytes(root, gitleaks_skips.classify(root))
    assert recorded is not None and recorded >= expected  # 実測では一致する
    r = GitleaksScanner().scan(_req(root))
    assert r.status is ScannerRunStatus.PARTIAL and r.error_code is None
    assert {o.relative_path for o in r.observations} == {"app/cfg.py"}


@needs_trivy
def test_real_trivy_ignores_manifests_without_lockfile_and_adapter_records_gap(
    tmp_path: Path,
) -> None:
    root = _write(tmp_path / "snap", MANIFEST_ONLY)
    r = _trivy(tmp_path, root)
    assert r.status is ScannerRunStatus.PARTIAL
    assert r.coverage_gaps == (("no_lockfile", len(MANIFEST_ONLY)),)
    assert r.error_code is None
