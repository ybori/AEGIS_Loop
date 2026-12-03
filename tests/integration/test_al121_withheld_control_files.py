"""AL-121 / T06 T16（G6-F1・G7-F7）: 書き出さなかった制御ファイルの中身を、検査したことにしない。

スナップショットの書き出しは、検査器の制御ファイルの名前（.gitleaks.toml・.gitleaksignore・
.semgrepignore・trivy.yaml 等）のファイルを、どの階層でも・正規化の後の名前でも書き出さない
（多重防御。緩めない）。その中身は秘密情報の検査を受けていないので、scan worker と verify worker は
書き出さなかったファイルを ScanRequest.withheld_control_files で検査器に渡し、Gitleaks はそれを
withheld_control_file の欠けに数える。以前は、例えば ``deploy/trivy.yaml`` に置いた秘密値は
検査されないまま run が completed・未検査の一覧も空だった。

Docker は使わない。実物の GitleaksScanner に、固定の JSON と読んだバイト数の記録を返すランナーを
渡す。フィクスチャは実行時に作る合成リポジトリだけ。秘密値は断片から合成する（ADR-009）。
"""

from __future__ import annotations

import json
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters.base import ScanRequest
from aegis_adapters.gitleaks import GitleaksScanner
from aegis_api.db.models import AuditEvent, Run, Verification
from aegis_api.snapshot import BY_DESIGN_SKIPS, SCANNER_CONTROL_FILE, export_snapshot
from aegis_core.scanning import ScannerResult
from aegis_core.states import RunStatus
from tests.gitleaks_support import all_bytes, stats_stderr
from tests.integration import test_verify_worker as vw
from tests.integration.test_scan_worker import Ctx, _setup
from tests.repo_support import commit_raw_paths, make_repo

pytestmark = pytest.mark.safety

TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8"  # 実在しない合成値
TOKEN_LINE = f'token: "{TOKEN}"\n'.encode()
REAL = b"import os\n\n\ndef run(cmd):\n    os.system(cmd)\n"

# G6-F1（どの階層でも）と G7-F7（正規化の後の名前だけが制御ファイルの名前）
WITHHELD = {
    b"deploy/trivy.yaml": TOKEN_LINE,
    b".gitleaks.toml": TOKEN_LINE,
    b"config/.gitleaksignore ": TOKEN_LINE,
    b"app/.semgrepignore": TOKEN_LINE,
}


class ReadAllGitleaks:
    """指摘なし（[]）と、マウントしたファイルを全て読んだという記録を返す。"""

    def __init__(self) -> None:
        self.mounts: list[str | None] = []

    def run(
        self, args: list[str], *, input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        self.mounts.append(input_mount)
        return subprocess.CompletedProcess(
            args=["docker"],
            returncode=0,
            stdout="[]\n",
            stderr=stats_stderr(all_bytes(input_mount)),
        )


def test_snapshot_lists_withheld_control_files_and_still_does_not_export_them(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    make_repo(repo, {"app/x.py": REAL.decode()})
    sha = commit_raw_paths(repo, WITHHELD)
    info = export_snapshot(repo, sha, tmp_path / "snap")
    assert sorted(info.withheld_control_files) == sorted(p.decode() for p in WITHHELD)
    assert info.files == ["app/x.py"]  # 多重防御は緩めていない（書き出さない）
    assert sorted(
        p.relative_to(tmp_path / "snap").as_posix()
        for p in (tmp_path / "snap").rglob("*")
        if p.is_file()
    ) == ["app/x.py"]
    # 書き出さないこと自体は設計上の除外のまま（欠けは秘密情報の検査器が数える）
    assert SCANNER_CONTROL_FILE in BY_DESIGN_SKIPS
    assert info.coverage_gaps == []


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _final(c: Ctx, run_id: uuid.UUID) -> dict[str, object]:
    with c.db() as db:
        rows = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "run.transition", AuditEvent.entity_id == str(run_id)
            )
        ).all()
        return dict(json.loads(rows[-1].metadata_redacted))


def _scan(c: Ctx, files: dict[bytes, bytes], key: str):  # type: ignore[no-untyped-def]
    sha = commit_raw_paths(c.repo, files)
    run_id = c.start(key=key, sha=sha)
    run = c.execute(run_id, [GitleaksScanner(runner=ReadAllGitleaks())])
    report = c.h.client.get(f"/api/v1/runs/{run_id}/report").json()
    return run, report, _final(c, run_id)


def test_scan_run_with_withheld_control_files_is_partial(ctx: Ctx) -> None:
    """G6-F1 の再現: 以前は completed・未検査の一覧が空だった（trivy.yaml の秘密値を見ない）。"""

    run, report, final = _scan(ctx, {b"app/x.py": REAL, **WITHHELD}, "idem-withheld-1")
    assert (run.status, run.error_code) == (RunStatus.PARTIAL.value, "scan_incomplete")
    assert final["scanner_coverage_gaps"] == [f"gitleaks:withheld_control_file:{len(WITHHELD)}"]
    assert "coverage_gaps" not in final  # スナップショットの欠けではない（設計上の除外）
    (line,) = [n for n in report["not_scanned"] if "検査できなかったファイル" in n]
    assert line.startswith("gitleaks: ")
    assert "設定・除外ファイルの名前" in line and f"{len(WITHHELD)} 件" in line
    dumped = json.dumps([final, report["not_scanned"]])
    for name in ("deploy/", "config/", "app/.semgrepignore", TOKEN[:12]):
        assert name not in dumped  # パスも値も残さない（ラベルは固定の文）


@pytest.mark.parametrize("name", [b"deploy/trivy.yaml", b"config/.gitleaksignore "])
def test_each_withheld_name_alone_makes_run_partial(ctx: Ctx, name: bytes) -> None:
    run, _, final = _scan(ctx, {b"app/x.py": REAL, name: TOKEN_LINE}, "idem-withheld-2")
    assert run.status == RunStatus.PARTIAL.value
    assert final["scanner_coverage_gaps"] == ["gitleaks:withheld_control_file:1"]


def test_scan_run_without_control_files_is_unchanged(ctx: Ctx) -> None:
    """対照: 制御ファイルの名前のファイルが無ければ completed・欠けの記録なし。"""

    run, report, final = _scan(
        ctx, {b"app/x.py": REAL, b"deploy/app.yaml": b"a: 1\n"}, "idem-control-1"
    )
    assert (run.status, run.error_code) == (RunStatus.COMPLETED.value, None)
    assert "scanner_coverage_gaps" not in final
    assert report["not_scanned"] == []


class RecordingContentScanner(vw.ContentScanner):
    def __init__(self, seen: list[tuple[str, ...]]) -> None:
        super().__init__()
        self._withheld = seen

    def scan(self, request: ScanRequest) -> ScannerResult:
        self._withheld.append(request.withheld_control_files)
        return super().scan(request)


def test_verify_sides_receive_withheld_files_and_are_not_verified(tmp_path: Path) -> None:
    seen: list[tuple[str, ...]] = []
    files = {**vw.FILES, "deploy/trivy.yaml": TOKEN_LINE.decode()}
    for c in vw._setup(tmp_path, files=files):
        c.h.client.app.state.verify_scanners = [  # type: ignore[attr-defined]
            RecordingContentScanner(seen),
            GitleaksScanner(runner=ReadAllGitleaks()),
        ]
        vw._approve(c, vw.FIX)
        r = vw._verify(c)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] != "verified"
        assert "scan_incomplete" in body["reasons"]
        assert seen == [("deploy/trivy.yaml",), ("deploy/trivy.yaml",)]  # 元・候補の両方
        engine, db = vw._db(c)
        with db:
            v = db.scalars(select(Verification)).one()
            for rid in (v.baseline_run_id, v.candidate_run_id):
                side = db.get(Run, rid)
                assert side is not None and side.status == "partial"
        engine.dispose()


def test_verify_without_control_files_is_still_verified(tmp_path: Path) -> None:
    """対照: 制御ファイルが無ければ、Gitleaks を加えても従来どおり verified。"""

    seen: list[tuple[str, ...]] = []
    for c in vw._setup(tmp_path):
        c.h.client.app.state.verify_scanners = [  # type: ignore[attr-defined]
            RecordingContentScanner(seen),
            GitleaksScanner(runner=ReadAllGitleaks()),
        ]
        vw._approve(c, vw.FIX)
        body = vw._verify(c).json()
        assert (body["result"], body["status"]) == ("pass", "verified")
        assert seen == [(), ()]
