"""AL-065 / 脅威モデル §8 G5: SARIF 取り込みの出所の偽装防止（API と内部の取り込み経路）。

- 外部の取り込み（HTTP API）は、製品内部の経路が使う名前（``active-test``・``ai-audit``）と
  その似た表記、製品を名乗る名前（``aegis``）を 403 で拒否し、他の拒否と同じ形で監査に残す。
- 内部の経路（能動検査・AI 監査の書き出し）は、HTTP からは指定できない内部専用の関数で取り込める。
  取り込みの判定（登録・所有確認・ポリシーの import_findings の許可・パスのすり替え）は API と同じ。
- 外部の指摘の確度は medium 止まり。重大度は文書の値のまま（表示・絞り込みにだけ使われる）。
  どちらの経路でも指摘は「new」から始まる（確認済みにするには検証ループ ADR-020 が要る）。
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from aegis_adapters.active_sarif import active_findings_to_sarif
from aegis_adapters.active_tester import ActiveFinding
from aegis_adapters.audit_review import Hypothesis
from aegis_adapters.audit_sarif import hypotheses_to_sarif
from aegis_adapters.sarif import parse_sarif
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import AuditEvent, Finding, Run
from aegis_api.imports import ImportRejected, import_internal_sarif, record_import
from aegis_api.routes.imports import SarifImportIn
from tests.api_support import Harness, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety

PROFILE = "python-static-v1"
APP_FILES = {
    "app/main.py": "print('hello')\n",
    "app/db.py": "X = 1\n",
    "search": "placeholder\n",  # 能動検査の URL パス /search と同じ名前のファイル
}


@pytest.fixture
def h(tmp_path: Path) -> Iterator[Harness]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    # 既定の設定（受け入れなし・静的境界 UNVERIFIED）。取り込みは境界を要しない（ADR-028）
    yield from make_harness(tmp_path, allowed_roots=(allowed,))


def _register(h: Harness, csrf: str) -> tuple[str, str]:
    repo = h.settings.allowed_roots[0] / "app"
    head = make_repo(repo, APP_FILES)
    r = h.client.post(
        "/api/v1/projects",
        json={"name": "app", "local_root_ref": str(repo), "owner_attestation": True},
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


def _sarif(precision: str = "very-high", level: str = "error") -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "x",
                        "rules": [{"id": "ext.rule", "properties": {"precision": precision}}],
                    }
                },
                "results": [
                    {
                        "ruleId": "ext.rule",
                        "level": level,
                        "message": {"text": "external finding"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/main.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _post(h: Harness, csrf: str, pid: str, body: dict[str, Any]) -> Any:
    return h.client.post(
        f"/api/v1/projects/{pid}/imports/sarif", json=body, headers=h.write_headers(csrf)
    )


def _session(h: Harness):  # type: ignore[no-untyped-def]
    engine = make_engine(h.settings.db_path)
    return engine, make_session_factory(engine)()


# --- 外部の取り込み: 予約名の拒否 ------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "reserved"),
    [
        ("active-test", "active-test"),
        ("Active-Test", "active-test"),
        ("ACTIVE_TEST", "active-test"),
        ("active_test", "active-test"),
        ("active.test", "active-test"),
        ("activetest", "active-test"),
        ("active-test.v2", "active-test"),
        (" active-test", "active-test"),
        ("active-test ", "active-test"),
        ("active-test\n", "active-test"),
        ("ａｃｔｉｖｅ-test", "active-test"),
        ("ai-audit", "ai-audit"),
        ("AI-Audit", "ai-audit"),
        ("ai_audit", "ai-audit"),
        ("ai.audit", "ai-audit"),
        ("aiaudit", "ai-audit"),
        (" ai-audit ", "ai-audit"),
        ("aegis", "aegis"),
        ("Aegis-Scan", "aegis"),
    ],
)
def test_reserved_source_names_rejected_and_audited(h: Harness, source: str, reserved: str) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf)
    r = _post(h, csrf, pid, {"commit_sha": head, "source_name": source, "sarif": _sarif()})
    assert r.status_code == 403, r.text
    assert r.json()["code"] == "not_allowed"
    assert "reserved_source_name" in r.json()["message"]
    engine, db = _session(h)
    try:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.action == "run.import")).one()
        assert ev.outcome == "denied"
        assert ev.entity_type == "project" and ev.entity_id == pid
        meta = json.loads(ev.metadata_redacted)
        assert meta["reasons"] == ["reserved_source_name"]
        assert meta["reserved_name"] == reserved
        assert list(db.scalars(select(Run))) == []
        assert list(db.scalars(select(Finding))) == []
    finally:
        db.close()
        engine.dispose()


def test_reserved_name_rejected_even_when_gate_would_also_deny(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf)
    h.clock.advance(days=2)  # ポリシーの期限切れ
    csrf = h.login()
    r = _post(h, csrf, pid, {"commit_sha": head, "source_name": "Active_Test", "sarif": _sarif()})
    assert r.status_code == 403 and "reserved_source_name" in r.json()["message"]


@pytest.mark.parametrize(
    "source", ["ext-tool", "codeql", "review-team", "my-active-test", "audit", "ext_tool.v2"]
)
def test_ordinary_source_names_accepted(h: Harness, source: str) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf)
    r = _post(h, csrf, pid, {"commit_sha": head, "source_name": source, "sarif": _sarif()})
    assert r.status_code == 201, r.text
    assert r.json()["counts"]["imported"] == 1


@pytest.mark.parametrize(
    "extra",
    [
        {"internal": True},
        {"trusted": True},
        {"allow_reserved": True},
        {"origin": "internal"},
    ],
)
def test_route_cannot_select_internal_path(h: Harness, extra: dict[str, Any]) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf)
    for source in ("active-test", "ext-tool"):
        body = {"commit_sha": head, "source_name": source, "sarif": _sarif(), **extra}
        r = _post(h, csrf, pid, body)
        # 予約名は内部専用の指定より先に拒否され、通常名でも未知の項目は 422
        assert r.status_code in (403, 422), r.text
    engine, db = _session(h)
    try:
        assert list(db.scalars(select(Run))) == []
    finally:
        db.close()
        engine.dispose()


def test_request_model_has_no_internal_switch() -> None:
    assert set(SarifImportIn.model_fields) == {"commit_sha", "source_name", "sarif"}
    assert SarifImportIn.model_config.get("extra") == "forbid"


# --- 外部の取り込み: 確度・重大度の扱い ------------------------------------------------


@pytest.mark.parametrize(
    ("precision", "level", "confidence", "severity"),
    [
        ("very-high", "error", "medium", "high"),
        ("high", "error", "medium", "high"),
        ("medium", "warning", "medium", "medium"),
        ("low", "note", "low", "low"),
    ],
)
def test_external_precision_capped_level_kept(
    h: Harness, precision: str, level: str, confidence: str, severity: str
) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf)
    body = {"commit_sha": head, "source_name": "ext-tool", "sarif": _sarif(precision, level)}
    r = _post(h, csrf, pid, body)
    assert r.status_code == 201, r.text
    [item] = h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]
    assert item["confidence"] == confidence
    assert item["severity"] == severity
    assert item["status"] == "new"
    assert item["source"] == "external" and item["source_name"] == "ext-tool"
    engine, db = _session(h)
    try:
        ev = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "run.import", AuditEvent.outcome == "success"
            )
        ).one()
        meta = json.loads(ev.metadata_redacted)
        assert meta["confidence_capped"] == (1 if precision in ("very-high", "high") else 0)
    finally:
        db.close()
        engine.dispose()


def test_external_cannot_raise_confidence_by_reimport(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf)
    for precision in ("low", "very-high"):
        body = {"commit_sha": head, "source_name": "ext-tool", "sarif": _sarif(precision)}
        assert _post(h, csrf, pid, body).status_code == 201
    items = h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]
    assert {i["confidence"] for i in items} <= {"low", "medium"}


# --- 内部の取り込み経路 ----------------------------------------------------------------


def _hyp(cls: str, path: str, line: int, conf: str) -> Hypothesis:
    return Hypothesis(
        slice_id="t/s1",
        cls=cls,
        path=path,
        line=line,
        confidence=conf,
        rationale="r",
        source_description="s",
        sink_description="k",
        repro_test=None,
    )


def test_internal_ai_audit_import_end_to_end(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf)
    doc = hypotheses_to_sarif(
        [_hyp("sql-injection", "app/db.py", 1, "high"), _hyp("xss", "app/main.py", 1, "med")]
    )
    engine, db = _session(h)
    try:
        run, counts = import_internal_sarif(
            db,
            project_id=uuid.UUID(pid),
            commit_sha=head,
            source_name="ai-audit",
            sarif=doc,
            allowed_roots=h.settings.allowed_roots,
            actor="ai-audit-worker",
            now=h.clock.now,
        )
        assert counts.imported == 2 and run.trigger == "import"
    finally:
        db.close()
        engine.dispose()
    items = h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]
    assert {i["source_name"] for i in items} == {"ai-audit"}
    assert {i["confidence"] for i in items} == {"low"}  # 未検証の仮説
    assert {i["severity"] for i in items} <= {"medium", "low"}  # warning 止まり
    assert {i["status"] for i in items} == {"new"}


def test_internal_active_test_import_keeps_high(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf)
    doc = active_findings_to_sarif(
        [ActiveFinding(path="/search", param="q", cls="reflected-xss", evidence="confirmed")]
    )
    # 単体での往復（既存の取り込み関数）も変わらない
    assert parse_sarif(doc, source_name="active-test").observations
    engine, db = _session(h)
    try:
        _run, counts = import_internal_sarif(
            db,
            project_id=uuid.UUID(pid),
            commit_sha=head,
            source_name="active-test",
            sarif=doc,
            allowed_roots=h.settings.allowed_roots,
            actor="active-worker",
            now=h.clock.now,
        )
        assert counts.imported == 1
    finally:
        db.close()
        engine.dispose()
    [item] = h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]
    assert item["source_name"] == "active-test"
    assert item["confidence"] == "high" and item["severity"] == "high"
    assert item["status"] == "new"  # 確認済みの表示は検証ループを経てから


@pytest.mark.parametrize("source", ["ext-tool", "aegis", "Active-Test", "active_test"])
def test_internal_path_only_accepts_exact_internal_names(h: Harness, source: str) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf)
    engine, db = _session(h)
    try:
        with pytest.raises(ImportRejected) as exc:
            import_internal_sarif(
                db,
                project_id=uuid.UUID(pid),
                commit_sha=head,
                source_name=source,
                sarif=_sarif(),
                allowed_roots=h.settings.allowed_roots,
                actor="worker",
                now=h.clock.now,
            )
        assert exc.value.code == "not_internal_source"
        assert list(db.scalars(select(Run))) == []
    finally:
        db.close()
        engine.dispose()


def test_internal_path_uses_same_gate(h: Harness) -> None:
    csrf = h.login()
    pid, head = _register(h, csrf)
    h.clock.advance(days=2)  # ポリシーの期限切れ
    engine, db = _session(h)
    try:
        with pytest.raises(ImportRejected) as exc:
            import_internal_sarif(
                db,
                project_id=uuid.UUID(pid),
                commit_sha=head,
                source_name="ai-audit",
                sarif=hypotheses_to_sarif([_hyp("xss", "app/main.py", 1, "high")]),
                allowed_roots=h.settings.allowed_roots,
                actor="worker",
                now=h.clock.now,
            )
        assert exc.value.code == "not_allowed" and "policy_expired" in exc.value.message
        ev = db.scalars(select(AuditEvent).where(AuditEvent.action == "run.import")).one()
        assert ev.outcome == "denied"
        assert json.loads(ev.metadata_redacted)["operation"] == "import_findings"
        assert list(db.scalars(select(Run))) == []
    finally:
        db.close()
        engine.dispose()
    # ADR-028: 判定は取り込みの操作 import_findings。検査の開始（start_static_scan）だけを
    # 許可したポリシー（移行前の形）では、期限内でも内部の経路も取り込めない（既定拒否）。
    # 以前ここで確かめていた「境界が未確認なら拒否」は、取り込みが境界を要しない操作に
    # なったため（利用者が採用した ADR-028）、ポリシーの明示の許可の確認に置き換えた
    csrf = h.login()  # 時計を進めたためログインし直す
    r = h.client.put(
        f"/api/v1/projects/{pid}/policy",
        json={
            "allowed_profile": PROFILE,
            "allowed_operations": ["start_static_scan"],
            "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
        },
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text
    engine, db = _session(h)
    try:
        with pytest.raises(ImportRejected) as exc:
            import_internal_sarif(
                db,
                project_id=uuid.UUID(pid),
                commit_sha=head,
                source_name="ai-audit",
                sarif=hypotheses_to_sarif([_hyp("xss", "app/main.py", 1, "high")]),
                allowed_roots=h.settings.allowed_roots,
                actor="worker",
                now=h.clock.now,
            )
        assert exc.value.code == "not_allowed"
        assert exc.value.message.endswith("operation_not_permitted")
        assert list(db.scalars(select(Run))) == []
    finally:
        db.close()
        engine.dispose()


def test_record_import_refuses_reserved_name_without_internal_flag(h: Harness) -> None:
    # 多重防御: 判定を通った後の記録関数も、内部指定なしでは予約名を受け付けない
    csrf = h.login()
    pid, head = _register(h, csrf)
    parsed = parse_sarif(_sarif(), source_name="active-test")
    engine, db = _session(h)
    try:
        for source in ("active-test", "ai-audit", "aegis", "Active_Test"):
            with pytest.raises(ImportRejected) as exc:
                record_import(
                    db,
                    project_id=uuid.UUID(pid),
                    policy_id=uuid.uuid4(),
                    commit_sha=head,
                    source_name=source,
                    parsed=parsed,
                    known_paths=frozenset({"app/main.py"}),
                    digest="0" * 64,
                    actor="x",
                    now=h.clock.now,
                )
            assert exc.value.code == "reserved_source_name"
        # 内部指定でも、内部の名前以外（似た表記・aegis）は受け付けない
        for source in ("aegis", "Active_Test"):
            with pytest.raises(ImportRejected):
                record_import(
                    db,
                    project_id=uuid.UUID(pid),
                    policy_id=uuid.uuid4(),
                    commit_sha=head,
                    source_name=source,
                    parsed=parsed,
                    known_paths=frozenset({"app/main.py"}),
                    digest="0" * 64,
                    actor="x",
                    now=h.clock.now,
                    internal=True,
                )
        assert list(db.scalars(select(Run))) == []
    finally:
        db.rollback()
        db.close()
        engine.dispose()
