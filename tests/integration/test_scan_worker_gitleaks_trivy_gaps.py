"""AL-092 / T05 T06: Gitleaks・Trivy が黙って飛ばした対象を、run の状態・監査・レポートに
欠けとして出す。

scan worker（`execute_run`）に、実物の `GitleaksScanner`・`TrivyScanner` と、固定の合成 JSON を
返すランナーを渡す（Docker は使わない。実ツールでの確認は
tests/integration/test_gitleaks_trivy_gaps_docker.py）。
フィクスチャは実行時に作る合成リポジトリだけ。秘密値は断片から合成する（ADR-009）。
"""

from __future__ import annotations

import json
import subprocess
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_adapters.gitleaks import GitleaksScanner
from aegis_adapters.trivy import TrivyScanner
from aegis_api.db.models import AuditEvent
from aegis_core.states import RunStatus
from tests.gitleaks_support import all_bytes, stats_stderr
from tests.integration.test_scan_worker import FILES, Ctx, _setup
from tests.repo_support import commit_raw_paths

pytestmark = pytest.mark.safety

TOKEN_LINE = (
    'TOKEN = "' + "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8" + '"\n'
).encode()
PIN = b"requests==2.19.0\n"
_NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)


class FixedGitleaks:
    """固定の 1 件（app/secret.py）を返す。渡されたスナップショットは記録だけする。"""

    def __init__(self) -> None:
        self.mounts: list[str | None] = []

    def run(
        self, args: list[str], *, input_mount: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        self.mounts.append(input_mount)
        leak = {"RuleID": "github-pat", "File": "/input/app/secret.py", "StartLine": 1}
        return subprocess.CompletedProcess(
            args=["docker"],
            returncode=0,
            stdout=json.dumps([leak]),
            stderr=stats_stderr(all_bytes(input_mount)),  # 全て読んだという記録（AL-121）
        )


class FixedTrivy:
    """requirements.txt だけを読んだと報告する（壊れたロックファイル等は Results に出ない）。"""

    def run(self, snapshot_dir: Path, cache_dir: Path) -> subprocess.CompletedProcess[str]:
        out = {
            "SchemaVersion": 2,
            "Results": [{"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip"}],
        }
        return subprocess.CompletedProcess(
            args=["trivy"], returncode=0, stdout=json.dumps(out), stderr=""
        )


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[Ctx]:
    yield from _setup(tmp_path)


def _scanners(tmp_path: Path) -> list[object]:
    cache = tmp_path / "trivy-cache"
    (cache / "db").mkdir(parents=True, exist_ok=True)
    (cache / "db" / "metadata.json").write_text(
        json.dumps(
            {
                "Version": 2,
                "UpdatedAt": "2026-11-30T06:00:00Z",
                "NextUpdate": "2026-12-01T06:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    return [
        GitleaksScanner(runner=FixedGitleaks()),
        TrivyScanner(db_cache_dir=cache, runner=FixedTrivy(), now=lambda: _NOW),
    ]


def _transitions(c: Ctx, run_id: uuid.UUID) -> list[dict[str, object]]:
    with c.db() as db:
        rows = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "run.transition", AuditEvent.entity_id == str(run_id)
            )
        ).all()
        return [json.loads(a.metadata_redacted) for a in rows]


def _report(c: Ctx, run_id: uuid.UUID, fmt: str = "json"):  # type: ignore[no-untyped-def]
    r = c.h.client.get(f"/api/v1/runs/{run_id}/report", params={"format": fmt})
    assert r.status_code == 200, r.text
    return r.json() if fmt == "json" else r.text


GAPPY = {
    b"app/secret.py": TOKEN_LINE,
    b"requirements.txt": PIN,
    b"app/backup.zip": TOKEN_LINE,  # 名前で圧縮ファイルと見なされる
    b"app/app.browser.js": TOKEN_LINE,  # 同上（".br"）
    b"docs/manual.pdf": b"%PDF-1.4\n" + TOKEN_LINE,  # 先頭で binary と見なされる
    b"requirements-dev.txt": PIN,  # Trivy が読まない名前
    b"poetry.lock": b"this is [not toml\n",  # 解析できず黙って飛ばされる
}


def test_gitleaks_and_trivy_gaps_make_run_partial_with_gap_recorded(
    ctx: Ctx, tmp_path: Path
) -> None:
    sha = commit_raw_paths(ctx.repo, GAPPY)
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, _scanners(tmp_path))  # type: ignore[arg-type]

    assert run.status == RunStatus.PARTIAL.value
    assert run.error_code == "scan_incomplete"
    final = _transitions(ctx, run_id)[-1]
    assert final["to"] == "partial"
    assert final["scanner_coverage_gaps"] == [
        "gitleaks:archive:2",
        "gitleaks:binary:1",
        "trivy:not_parsed:1",
        "trivy:unsupported_name:1",
    ]
    assert "coverage_gaps" not in final
    dumped = json.dumps(final)
    for name in ("backup.zip", "browser", "manual.pdf", "requirements-dev", "poetry"):
        assert name not in dumped

    report = _report(ctx, run_id)
    assert report["run_status"] == "partial"
    lines = [n for n in report["not_scanned"] if "検査できなかったファイル" in n]
    (gl,) = [n for n in lines if n.startswith("gitleaks: ")]
    (tv,) = [n for n in lines if n.startswith("trivy: ")]
    assert "圧縮ファイル" in gl and "2 件" in gl
    assert "バイナリ" in gl and "1 件" in gl
    assert "読まない名前" in tv and "読んだと報告しなかった" in tv
    md = _report(ctx, run_id, "markdown")
    assert f"- {gl}" in md and f"- {tv}" in md
    # 検査できた分の指摘は取り込まれる（欠けがあっても捨てない）
    assert any(f["category"] == "secrets" for f in report["findings"])
    row = ctx.h.client.get(f"/api/v1/runs/{run_id}").json()
    assert (row["status"], row["error_code"]) == ("partial", "scan_incomplete")


def test_repo_without_gitleaks_trivy_gaps_is_unchanged(ctx: Ctx, tmp_path: Path) -> None:
    """対照: 飛ばされる対象が無ければ completed・欠けの記録なし。"""

    sha = commit_raw_paths(
        ctx.repo,
        {
            b"app/secret.py": TOKEN_LINE,
            b"requirements.txt": PIN,
            b"node_modules/x/n.js": TOKEN_LINE,  # 既定の許可リストを外したので検査対象
            b"app/logo.png": b"\x89PNG\r\n\x1a\n" + TOKEN_LINE,  # 画像は検査される
            b"pyproject.toml": b"[project]\nname = 'x'\n",
        },
    )
    run_id = ctx.start(sha=sha)
    run = ctx.execute(run_id, _scanners(tmp_path))  # type: ignore[arg-type]
    assert (run.status, run.error_code) == (RunStatus.COMPLETED.value, None)
    final = _transitions(ctx, run_id)[-1]
    assert "scanner_coverage_gaps" not in final
    assert _report(ctx, run_id)["not_scanned"] == []


def test_original_fixture_repo_is_unchanged(ctx: Ctx, tmp_path: Path) -> None:
    """対照: 既存の合成リポジトリ（FILES）も従来どおり completed。"""

    assert set(FILES) == {"app/tasks.py", "app/util.py"}
    run_id = ctx.start()
    run = ctx.execute(run_id, _scanners(tmp_path))  # type: ignore[arg-type]
    assert (run.status, run.error_code) == (RunStatus.COMPLETED.value, None)
    assert "scanner_coverage_gaps" not in _transitions(ctx, run_id)[-1]
