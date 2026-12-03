"""AL-117 / T24（NFR03）: 起動時の清掃が、残った作業ディレクトリをマウントしているコンテナを
実 Docker で止めて消し、生きている run のコンテナには触れないことを確かめる。

各コンテナは試験ごとの一意な作業ディレクトリをマウントする（同じデーモンの他のコンテナには
触れない）。Docker と固定イメージが無ければ skip。Docker を使う試験として safety マーカーを
付ける（AL-115）。判定の論理は test_run_lifecycle.py が docker の代役でも確かめる。
"""

from __future__ import annotations

import shutil
import subprocess
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from aegis_adapters import containers
from aegis_api import boundary_check, lifecycle
from aegis_api.db.engine import make_engine
from aegis_api.db.migrate import upgrade

DOCKER = shutil.which("docker")
IMAGE = boundary_check.PROBE_IMAGE


def _ready() -> bool:
    if DOCKER is None:
        return False
    try:
        if subprocess.run(  # noqa: S603
            [DOCKER, "info"], capture_output=True, timeout=10, check=False
        ).returncode:
            return False
        return (
            subprocess.run(  # noqa: S603
                [DOCKER, "image", "inspect", IMAGE], capture_output=True, timeout=30, check=False
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


pytestmark = [
    pytest.mark.safety,
    pytest.mark.skipif(not _ready(), reason="docker or pinned image unavailable"),
]


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    assert DOCKER is not None
    return subprocess.run(  # noqa: S603 - 試験用の固定引数
        [DOCKER, *args], capture_output=True, text=True, timeout=60, check=False
    )


def _start(name: str, mount: Path) -> None:
    r = _docker(
        "run",
        "-d",
        "--rm",
        "--name",
        name,
        "--network",
        "none",
        "--pull",
        "never",
        "-v",
        f"{mount}:/input:ro",
        IMAGE,
        "sleep",
        "120",
    )
    assert r.returncode == 0, r.stderr


def _exists(name: str) -> bool:
    return _docker("container", "inspect", name).returncode == 0


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Session]:
    path = tmp_path / "aegis.sqlite"
    upgrade(path)
    engine = make_engine(path)
    with Session(engine) as s:
        yield s
    engine.dispose()


def test_t24_startup_cleanup_removes_container_of_stale_workspace(
    tmp_path: Path, db: Session
) -> None:
    work = tmp_path / "work"
    stale = work / f"scan-{uuid.uuid4()}-{uuid.uuid4().hex[:12]}"
    (stale / "snapshot").mkdir(parents=True)
    stale_c = containers.container_name("semgrep")
    live_c = containers.container_name("trivy")
    try:
        with lifecycle.workspace(work, "scan", uuid.uuid4()) as live:
            (live / "snapshot").mkdir(parents=True)
            _start(stale_c, stale / "snapshot")
            _start(live_c, live / "snapshot")
            report = lifecycle.startup_cleanup(
                db, work_dir=work, actor="system", now=datetime.now(UTC)
            )
            db.commit()
            assert report.docker_error is None
            assert report.containers_removed == [stale_c]
            assert not _exists(stale_c)  # kill → rm -f → 残っていないことの確認まで済んでいる
            assert _exists(live_c)  # 生きている run のコンテナには触れない
            assert live.is_dir()
        assert not stale.exists()
    finally:
        for name in (stale_c, live_c):
            _docker("rm", "-f", name)
