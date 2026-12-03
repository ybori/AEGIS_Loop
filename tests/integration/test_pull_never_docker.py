"""AL-074 / ADR-027 Q5: 製品の docker run はイメージを取得しない（実 Docker）。

ローカルに無いイメージ（合成のダイジェスト参照）を製品の各ランナーに渡し、デーモンが取得を試みずに
起動前に失敗すること（終了コード 125・"No such image"・取得の開始を示す "Unable to find image" が
出ない・実行後もイメージが無い）を確かめる。結果は呼び出し側で失敗・検査不能に倒れる（合格にしない）。

Trivy の DB 取得（``fetch_db``）はコンテナ自身がネットワークを使うが、イメージの取得とは
別であることを同じ方法で確かめる（``--network bridge`` でもイメージは取得しない）。

Docker が無ければ skip。safety 付き（AL-115、SKIP 不可）。（引数の確認は
tests/unit/test_components.py が Docker 非依存・safety で行う）。
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from aegis_adapters import bandit, gitleaks, opengrep, semgrep, trivy
from aegis_api import boundary_check, test_runner

DOCKER = shutil.which("docker")
# 合成のダイジェスト参照（実在しない）。取得を試みれば "Unable to find image" が出る。
MISSING = "busybox@sha256:" + "0" * 64


def _docker_ready() -> bool:
    if DOCKER is None:
        return False
    try:
        r = subprocess.run(  # noqa: S603
            [DOCKER, "info"], capture_output=True, timeout=10, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


# AL-115: 実 Docker の安全試験。SKIP はリリース不可（CI が固定イメージを取得）
pytestmark = [
    pytest.mark.safety,
    pytest.mark.skipif(not _docker_ready(), reason="docker not available"),
]


def _absent() -> bool:
    assert DOCKER is not None
    r = subprocess.run(  # noqa: S603
        [DOCKER, "image", "inspect", MISSING], capture_output=True, timeout=30, check=False
    )
    return r.returncode != 0


def _assert_refused_without_pull(rc: int, stderr: str) -> None:
    assert rc == 125, stderr
    assert "No such image" in stderr
    assert "Unable to find image" not in stderr  # 取得を始めていない
    assert _absent()


def _cases(tmp: Path) -> dict[str, Callable[[], subprocess.CompletedProcess[str]]]:
    snap = tmp / "snap"
    snap.mkdir(exist_ok=True)
    m = [(snap, "/input")]
    return {
        "semgrep": lambda: semgrep.DockerRunner(timeout=60).run(MISSING, ["--version"], mounts=m),
        "bandit": lambda: bandit.BanditDockerRunner(timeout=60).run(MISSING, ["x"], mounts=m),
        "opengrep": lambda: opengrep.OpengrepDockerRunner(timeout=60).run(MISSING, ["x"], mounts=m),
        "gitleaks": lambda: gitleaks.GitleaksDockerRunner(timeout=60, image=MISSING).run(
            ["version"], input_mount=str(snap)
        ),
        "trivy": lambda: trivy.DockerTrivyRunner(image=MISSING, timeout=60).run(
            snap, tmp / "cache"
        ),
        "probe": lambda: boundary_check.DockerRunner(timeout=60).run([MISSING, "true"]),
    }


@pytest.mark.parametrize("kind", ["semgrep", "bandit", "opengrep", "gitleaks", "trivy", "probe"])
def test_runner_refuses_missing_image_without_pulling(tmp_path: Path, kind: str) -> None:
    assert _absent()  # 前提: ローカルに無い
    proc = _cases(tmp_path)[kind]()
    _assert_refused_without_pull(proc.returncode, proc.stderr or "")


def test_semgrep_adapter_reports_error_for_missing_image(tmp_path: Path) -> None:
    # 呼び出し側は検査不能（error）に倒す。所見なしの成功にしない。
    assert _absent()
    proc = semgrep.DockerRunner(timeout=60).run(MISSING, ["--version"], mounts=[])
    assert proc.returncode != 0 and not (proc.stdout or "").strip()


def test_test_runner_is_unknown_for_missing_image(tmp_path: Path) -> None:
    assert _absent()
    runner = test_runner.ContainerUnittestRunner(image=MISSING, timeout=60)
    assert runner._invoke(tmp_path, test_runner._WRAPPER) is None  # 検査不能（合格にしない）
    assert _absent()


def test_trivy_db_fetch_never_pulls_its_image(tmp_path: Path) -> None:
    # DB の取得はコンテナの網（bridge）を使うが、イメージは取得しない（--pull never）。
    assert _absent()
    with pytest.raises(subprocess.CalledProcessError) as ei:
        trivy.fetch_db(tmp_path / "db", image=MISSING)
    _assert_refused_without_pull(ei.value.returncode, ei.value.stderr or "")
