"""AL-014 / T06: 実 Docker での Gitleaks アダプター検証。

Docker が無ければ skip。safety 付き（AL-115、SKIP 不可）。（マスク・写像ロジック
自体は Docker 非依存・safety の test_gitleaks_adapter.py で保証する）。

合成ファイル（ダミー秘密値を含む）は実行時に tmp 配下へ生成し、リポジトリには入れない
（ADR-009）。実 gitleaks が検出し、かつアダプター出力に秘密値が現れないことを確認する。
"""

from __future__ import annotations

import secrets
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_adapters.base import ScanRequest
from aegis_adapters.gitleaks import GITLEAKS_IMAGE, GitleaksDockerRunner, GitleaksScanner

# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = pytest.mark.safety

DOCKER = shutil.which("docker")


def _docker_ready() -> bool:
    if DOCKER is None:
        return False
    try:
        return (
            subprocess.run(  # noqa: S603
                [DOCKER, "info"], capture_output=True, timeout=10, check=False
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


docker = pytest.mark.skipif(not _docker_ready(), reason="docker not available")


def _make_synthetic_secret() -> str:
    """実行時に合成するダミー GitHub PAT 形式文字列（リテラルをコミットしない）。"""

    return "gh" + "p_" + secrets.token_hex(18)


@docker
def test_real_gitleaks_detects_and_hides_secret(tmp_path: Path) -> None:
    assert DOCKER is not None
    present = (
        subprocess.run(  # noqa: S603
            [DOCKER, "image", "inspect", GITLEAKS_IMAGE],
            capture_output=True,
            timeout=30,
            check=False,
        ).returncode
        == 0
    )
    if not present:
        pull = subprocess.run(  # noqa: S603
            [DOCKER, "pull", "-q", GITLEAKS_IMAGE], capture_output=True, timeout=180, check=False
        )
        if pull.returncode != 0:
            pytest.skip("gitleaks image unavailable (registry rate limit?)")

    secret = _make_synthetic_secret()
    app = tmp_path / "app"
    app.mkdir()
    settings = app / "settings.py"
    # 実行時生成。リテラルはコミットしない（ADR-009）。
    settings.write_text(f'GITHUB_TOKEN = "{secret}"\n', encoding="utf-8")
    # 隔離コンテナは非 root（65534）で動く。承認済みスナップショットは本番では
    # 読み取り可能に用意される。テストでは pytest の tmp（0700）を走査できるよう
    # 合成スナップショットを world-readable にする（強化条件は緩めない）。
    tmp_path.chmod(0o755)
    app.chmod(0o755)
    settings.chmod(0o644)

    request = ScanRequest(snapshot_dir=tmp_path, profile="secrets-v1", project_id="proj-itg")
    result = GitleaksScanner(runner=GitleaksDockerRunner()).scan(request)

    assert result.is_usable(), f"scan failed: {result.error_code}"
    assert len(result.observations) >= 1, "gitleaks should detect the synthetic secret"

    obs = result.observations[0]
    assert obs.relative_path == "app/settings.py"
    assert obs.category.value == "secrets"

    # 秘密値が出力のどこにも現れないこと（受入基準の核心）。
    body = secret[len("ghp_") :]
    for o in result.observations:
        for value in (o.safe_summary, o.relative_path, o.rule_id, o.evidence_digest):
            assert secret not in value
            assert body[:12] not in value
