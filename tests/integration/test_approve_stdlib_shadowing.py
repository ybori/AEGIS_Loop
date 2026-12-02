"""AL-057: 標準ライブラリ名のファイル・Dockerfile / Makefile を変える差分は承認時に拒否される。

合成リポジトリのみ。拒否は監査に denied（理由 forbidden_path）として残る。
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_api.db.models import AuditEvent
from tests.integration.test_verify_worker import FILES, Ctx, _db, _setup

pytestmark = pytest.mark.safety

PATHS = ("pprint.py", "json/__init__.py", "Dockerfile", "Makefile")


@pytest.fixture
def sctx(tmp_path: Path) -> Iterator[Ctx]:
    files = dict(FILES)
    for p in PATHS:
        files[p] = "x = 1\n"
    yield from _setup(tmp_path, files=files)


@pytest.mark.parametrize("path", PATHS)
def test_patch_touching_shadowing_or_build_file_is_rejected_at_approve(
    sctx: Ctx, path: str
) -> None:
    diff = (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    )
    r = sctx.h.client.post(
        f"/api/v1/repairs/{sctx.repair_id}/approve",
        json={"diff_text": diff, "base_sha": sctx.sha},
        headers=sctx.h.write_headers(sctx.csrf),
    )
    assert r.status_code == 422, r.text
    assert r.json()["code"] == "forbidden_path"
    engine, db = _db(sctx)
    with db:
        rows = [
            (e.outcome, json.loads(e.metadata_redacted))
            for e in db.scalars(
                select(AuditEvent).where(AuditEvent.action == "repair.approve")
            ).all()
        ]
    engine.dispose()
    assert rows == [("denied", {"reason": "forbidden_path"})]
