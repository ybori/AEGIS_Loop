"""AL-044 / ADR-020 §2: 外部の検出結果（SARIF 2.1.0）の取り込み API。

認証・CSRF・オリジン、ポリシー、コミット、パスの実在、重複、監査、本文の上限、
コード片を保存しないことを、合成リポジトリと記録済みの実ツール出力で確認する。
"""

from __future__ import annotations

import json
import os
import shutil
import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import AuditEvent, Finding, Observation, Run, ScannerRun
from aegis_api.imports import MAX_BODY_BYTES, MAX_JSON_DEPTH
from aegis_api.scan_worker import process_queued
from aegis_core.safety import BoundaryStatus
from aegis_core.scanning import Category
from tests.api_support import ORIGIN, Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

ROOT = Path(__file__).resolve().parents[2]
SEMGREP_SARIF = ROOT / "fixtures" / "expected" / "semgrep-1.187.0-semgrep-cases.sarif"
CASES = ROOT / "fixtures" / "semgrep-cases"
PROFILE = "python-static-v1"
MARKER = "UNIQUE_SNIPPET_MARKER_c41d9e"
SECRET = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6"


@pytest.fixture
def h(tmp_path: Path) -> Iterator[Harness]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    # 既定の設定（受け入れなし・静的境界 UNVERIFIED）。取り込みは境界を要しない（ADR-028）
    yield from make_harness(tmp_path, allowed_roots=(allowed,))


def _register(h: Harness, csrf: str, files: dict[str, str], name: str = "app") -> tuple[str, str]:
    repo = h.settings.allowed_roots[0] / name
    head = make_repo(repo, files)
    r = h.client.post(
        "/api/v1/projects",
        json={"name": name, "local_root_ref": str(repo), "owner_attestation": True},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    r = h.client.put(
        f"/api/v1/projects/{pid}/policy",
        json={
            "allowed_profile": PROFILE,
            "allowed_operations": ["import_findings"],
            "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
        },
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text
    return pid, head


def _import(
    h: Harness,
    csrf: str | None,
    pid: str,
    sha: str,
    sarif: object,
    source: str = "ext-tool",
    headers: dict[str, str] | None = None,
) -> Any:
    return h.client.post(
        f"/api/v1/projects/{pid}/imports/sarif",
        json={"commit_sha": sha, "source_name": source, "sarif": sarif},
        headers=headers if headers is not None else h.write_headers(csrf),
    )


def _res(rule: str, uri: str, line: int = 3, text: str = "external finding") -> dict[str, Any]:
    return {
        "ruleId": rule,
        "level": "error",
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line, "snippet": {"text": MARKER}},
                    "contextRegion": {"snippet": {"text": MARKER}},
                }
            }
        ],
        "fixes": [{"description": {"text": MARKER}}],
        "codeFlows": [{"message": {"text": MARKER}}],
    }


def _sarif(*results: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "x"}}, "results": list(results)}],
    }


APP_FILES = {"app/main.py": "print('hello')\n", "app/util.py": "X = 1\n"}


def _db_bytes(h: Harness) -> bytes:
    data = b""
    for p in sorted(h.settings.data_dir.iterdir()):
        if p.name.startswith(h.settings.db_path.name):
            data += p.read_bytes()
    return data


def _session(h: Harness):  # type: ignore[no-untyped-def]
    engine = make_engine(h.settings.db_path)
    return engine, make_session_factory(engine)()


# --- 正常系 --------------------------------------------------------------------------


def test_import_recorded_semgrep_sarif(h: Harness) -> None:
    csrf = h.login()
    files = {
        str(p.relative_to(CASES)): p.read_text(encoding="utf-8")
        for p in sorted(CASES.rglob("*"))
        if p.is_file()
    }
    pid, head = _register(h, csrf, files)
    doc = json.loads(SEMGREP_SARIF.read_text(encoding="utf-8"))
    r = _import(h, csrf, pid, head, doc, source="semgrep")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["run"]["trigger"] == "import"
    assert body["run"]["status"] == "completed"
    assert body["counts"] == {
        "total_results": 89,
        "imported": 88,
        "dropped_unknown_path": 0,
        "dropped_invalid": 0,
        "skipped_non_failure": 0,
        "merged_duplicates": 1,
        "summarized_fixed": 0,
    }
    # 既存の指摘一覧・レポート・週刊まとめに乗る
    items = h.client.get(f"/api/v1/projects/{pid}/findings?limit=100").json()["items"]
    assert len(items) > 0
    assert {i["status"] for i in items} == {"new"}
    report = h.client.get(f"/api/v1/runs/{body['run']['id']}/report").json()
    assert report["scanners"][0]["scanner"] == "external:semgrep"
    md = h.client.get(f"/api/v1/runs/{body['run']['id']}/report?format=markdown")
    assert md.status_code == 200 and "external:semgrep" in md.text
    assert h.client.get("/api/v1/digest").status_code == 200
    # 記録した SARIF のコード片（snippet）は DB に一切残らない
    stored = _db_bytes(h)
    snippets = {
        res["locations"][0]["physicalLocation"]["region"]["snippet"]["text"].strip()
        for res in doc["runs"][0]["results"]
    }
    long_snippets = [s for s in snippets if len(s) >= 25]
    assert long_snippets
    for s in long_snippets:
        assert s.encode("utf-8") not in stored, s


def test_import_synthetic_counts_partial_and_no_code_stored(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    doc = _sarif(
        _res("ext.rule.a", "app/main.py", 1),
        _res("ext.rule.b", "app/util.py", 1, text=f"leaked {SECRET} here"),
        _res("ext.rule.c", "app/missing.py"),  # コミットに無い
        _res("ext.rule.d", "../outside.py"),  # 外部参照
        _res("ext.rule.e", "file:///etc/passwd"),
        {"ruleId": "x", "kind": "pass", "message": {"text": "ok"}, "locations": []},
    )
    r = _import(h, csrf, pid, head, doc)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["run"]["status"] == "partial"
    assert body["run"]["error_code"] == "import_partial"
    assert body["counts"] == {
        "total_results": 6,
        "imported": 2,
        "dropped_unknown_path": 1,
        "dropped_invalid": 2,
        "skipped_non_failure": 1,
        "merged_duplicates": 0,
        "summarized_fixed": 1,
    }
    engine, db = _session(h)
    try:
        run = db.get(Run, uuid.UUID(body["run"]["id"]))
        assert run is not None and run.trigger == "import"
        sr = db.scalars(select(ScannerRun).where(ScannerRun.run_id == run.id)).one()
        assert sr.scanner == "external:ext-tool" and sr.status == "partial"
        assert sr.rules_digest is not None and len(sr.rules_digest) == 64
        obs = list(db.scalars(select(Observation)))
        assert sorted(o.relative_path for o in obs) == ["app/main.py", "app/util.py"]
        assert {o.safe_summary for o in obs} == {"external finding", "external tool finding"}
        findings = list(db.scalars(select(Finding)))
        assert {f.explanation_rule_id for f in findings} == {
            "external:ext-tool/ext.rule.a",
            "external:ext-tool/ext.rule.b",
        }
    finally:
        db.close()
        engine.dispose()
    stored = _db_bytes(h)
    assert MARKER.encode() not in stored
    assert SECRET.encode() not in stored
    assert b"/etc/passwd" not in stored


def test_external_rule_cannot_borrow_aegis_explanation(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    doc = _sarif(
        _res("aegis.python.subprocess-shell-true", "app/main.py", 1),
        _res("generic-api-key", "app/util.py", 1),
    )
    assert _import(h, csrf, pid, head, doc).status_code == 201
    items = h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]
    assert len(items) == 2
    headlines = {i["headline"] for i in items}
    # 内蔵の説明を借用せず、出どころを示す固定の見出しになる
    lib = h.client.app.state.explanations  # type: ignore[attr-defined]
    builtin = {
        lib.render(r, Category.OTHER).headline
        for r in ("aegis.python.subprocess-shell-true", "generic-api-key")
    }
    assert not headlines & builtin
    assert all(x.startswith("外部の検査（ext-tool）が報告した問題") for x in headlines), headlines


def test_import_run_is_terminal_and_not_picked_by_scan_worker(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    assert _import(h, csrf, pid, head, _sarif(_res("r", "app/main.py"))).status_code == 201
    engine, db = _session(h)
    try:
        done = process_queued(
            db,
            scanner_factory=lambda _p: [],
            work_dir=h.settings.data_dir,
            static_boundary=BoundaryStatus.VERIFIED,
            allowed_roots=h.settings.allowed_roots,
            actor="worker",
            clock=lambda: h.clock.now,
        )
        assert done == []
    finally:
        db.close()
        engine.dispose()


def test_empty_results_completed(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    r = _import(h, csrf, pid, head, _sarif())
    assert r.status_code == 201 and r.json()["run"]["status"] == "completed"
    assert r.json()["counts"]["imported"] == 0


# --- 重複・監査 ----------------------------------------------------------------------


def test_idempotent_same_document_conflicts(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    doc = _sarif(_res("r", "app/main.py"))
    first = _import(h, csrf, pid, head, doc)
    assert first.status_code == 201
    again = _import(h, csrf, pid, head, doc)
    assert again.status_code == 409 and again.json()["code"] == "already_imported"
    assert first.json()["run"]["id"] in again.json()["message"]
    # 取り込み元が違えば別の取り込み
    assert _import(h, csrf, pid, head, doc, source="other").status_code == 201
    engine, db = _session(h)
    try:
        assert len(list(db.scalars(select(Run)))) == 2
        assert len(list(db.scalars(select(Finding)))) == 2  # 名前空間が違えば別の指摘
    finally:
        db.close()
        engine.dispose()


def test_audit_records_counts_without_content(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    doc = _sarif(_res("r", "app/main.py", text="message body text 123"))
    run_id = _import(h, csrf, pid, head, doc).json()["run"]["id"]
    engine, db = _session(h)
    try:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.action == "run.import")).one()
        assert ev.entity_id == run_id and ev.outcome == "success"
        meta = json.loads(ev.metadata_redacted)
        assert meta["imported"] == 1 and meta["source_name"] == "ext-tool"
        assert meta["commit_sha"] == head and len(meta["sarif_sha256"]) == 64
        assert "message body" not in ev.metadata_redacted
        assert MARKER not in ev.metadata_redacted
    finally:
        db.close()
        engine.dispose()


# --- 拒否 ----------------------------------------------------------------------------


def test_requires_login(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    h.client.cookies.clear()
    r = _import(h, None, pid, head, _sarif())
    assert r.status_code == 401


def test_requires_csrf(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    r = _import(h, None, pid, head, _sarif())
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"
    r = _import(h, None, pid, head, _sarif(), headers={"Origin": ORIGIN, "X-CSRF-Token": "x" * 43})
    assert r.status_code == 403


def test_requires_allowed_origin(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    r = _import(
        h,
        None,
        pid,
        head,
        _sarif(),
        headers={"Origin": "http://evil.invalid", "X-CSRF-Token": csrf},
    )
    assert r.status_code == 403 and r.json()["code"] == "bad_origin"


def test_unknown_commit_rejected(h: Harness) -> None:
    csrf = h.login()
    pid, _ = _register(h, csrf, APP_FILES)
    r = _import(h, csrf, pid, "f" * 40, _sarif(_res("r", "app/main.py")))
    assert r.status_code == 422 and r.json()["code"] == "unknown_commit"
    for bad in ("HEAD", "F" * 40, "a" * 39):
        assert _import(h, csrf, pid, bad, _sarif()).status_code == 422


def test_expired_policy_denied_and_audited(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    h.clock.advance(days=2)
    csrf = h.login()  # セッションの期限に依らず再ログイン
    r = _import(h, csrf, pid, head, _sarif(_res("r", "app/main.py")))
    assert r.status_code == 403 and "policy_expired" in r.json()["message"]
    engine, db = _session(h)
    try:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.action == "run.import")).one()
        assert ev.outcome == "denied"
        assert list(db.scalars(select(Run))) == []
        assert list(db.scalars(select(Finding))) == []
    finally:
        db.close()
        engine.dispose()


def test_missing_policy_denied(h: Harness) -> None:
    csrf = h.login()
    repo = h.settings.allowed_roots[0] / "nopol"
    head = make_repo(repo, APP_FILES)
    pid = h.client.post(
        "/api/v1/projects",
        json={"name": "nopol", "local_root_ref": str(repo), "owner_attestation": True},
        headers=h.write_headers(csrf),
    ).json()["id"]
    r = _import(h, csrf, pid, head, _sarif())
    assert r.status_code == 403 and "policy_missing" in r.json()["message"]


def test_unknown_project_404(h: Harness) -> None:
    csrf = h.login()
    r = _import(h, csrf, str(uuid.uuid4()), "a" * 40, _sarif())
    assert r.status_code == 404


def test_swapped_target_path_denied(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    repo = h.settings.allowed_roots[0] / "app"
    elsewhere = h.settings.allowed_roots[0].parent / "elsewhere"
    shutil.move(str(repo), str(elsewhere))
    os.symlink(elsewhere, repo)
    r = _import(h, csrf, pid, head, _sarif(_res("r", "app/main.py")))
    assert r.status_code == 403 and "target_path_changed" in r.json()["message"]


def test_invalid_sarif_rejected(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    r = _import(h, csrf, pid, head, {"version": "2.0.0", "runs": []})
    assert r.status_code == 422 and r.json()["code"] == "invalid_sarif"
    r = _import(h, csrf, pid, head, [1, 2])
    assert r.status_code == 422


@pytest.mark.parametrize("source", ["", "a b", "x" * 65, "../x", "a:b", "a/b"])
def test_invalid_source_name_rejected(h: Harness, source: str) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    r = _import(h, csrf, pid, head, _sarif(), source=source)
    assert r.status_code == 422 and r.json()["code"] == "validation_error"


def test_extra_fields_rejected(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    r = h.client.post(
        f"/api/v1/projects/{pid}/imports/sarif",
        json={"commit_sha": head, "source_name": "x", "sarif": _sarif(), "url": "http://x"},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422


def test_body_limits(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf, APP_FILES)
    url = f"/api/v1/projects/{pid}/imports/sarif"
    hdrs = {**h.write_headers(csrf), "Content-Type": "application/json"}
    big = b'{"x":"' + b"a" * (MAX_BODY_BYTES + 1) + b'"}'
    r = h.client.post(url, content=big, headers=hdrs)
    assert r.status_code == 413 and r.json()["code"] == "body_too_large"
    deep = b"[" * (MAX_JSON_DEPTH + 1) + b"]" * (MAX_JSON_DEPTH + 1)
    r = h.client.post(url, content=deep, headers=hdrs)
    assert r.status_code == 422 and r.json()["code"] == "json_too_deep"
    # 文字列の中の括弧は深さに数えない
    nested = {"commit_sha": head, "source_name": "x", "sarif": {**_sarif(), "n": "[" * 500}}
    r = h.client.post(url, content=json.dumps(nested).encode(), headers=hdrs)
    assert r.status_code == 201, r.text
    r = h.client.post(url, content=b"{not json", headers=hdrs)
    assert r.status_code == 422 and r.json()["code"] == "invalid_json"
    r = h.client.post(
        url, content=b"{}", headers={**h.write_headers(csrf), "Content-Type": "text/plain"}
    )
    assert r.status_code == 415
