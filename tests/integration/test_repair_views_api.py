"""AL-046: 修正の一覧・確認結果の表示 API と、指摘の出どころ（ADR-011 / ADR-020）。

- GET /api/v1/repairs/{id}/verification: 認証必須、未確認・不明な修正は 404、
  結果・理由コード・平易な説明・再現テストの結果（種類だけ）を返し、差分・コード片・秘密を返さない。
- GET /api/v1/projects/{id}/repairs: 認証必須、ページ送り、最新の確認結果。
- GET /api/v1/projects/{id}/findings: 出どころ（aegis / external:<名前>）。
合成リポジトリと決定的な代役（検査器・テスト実行器）だけを使う。
"""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_api.db.models import Finding, Repair
from aegis_core.explanations import FORBIDDEN_TERMS
from tests.api_support import ORIGIN
from tests.integration.test_verify_worker import FIX, NO_FIX, Ctx, _approve, _db, _setup, _verify
from tests.integration.test_verify_worker_repro import REPRO_FILES, SuiteFakeRunner, _use

pytestmark = pytest.mark.safety

SECRET = "ghp_" + "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6"


@pytest.fixture
def ctx(tmp_path: Path):  # type: ignore[no-untyped-def]
    yield from _setup(tmp_path)


@pytest.fixture
def rctx(tmp_path: Path):  # type: ignore[no-untyped-def]
    yield from _setup(tmp_path, files=REPRO_FILES)


def _get_ver(c: Ctx, repair_id: str | None = None):  # type: ignore[no-untyped-def]
    return c.h.client.get(f"/api/v1/repairs/{repair_id or c.repair_id}/verification")


def _pid(c: Ctx) -> str:
    engine, db = _db(c)
    with db:
        f = db.get(Finding, uuid.UUID(c.finding_id))
        assert f is not None
        pid = str(f.project_id)
    engine.dispose()
    return pid


def _assert_no_forbidden(body: object) -> None:
    text = json.dumps(body, ensure_ascii=False)
    for term in FORBIDDEN_TERMS:
        assert term not in text, term


# --- 確認結果 --------------------------------------------------------------------------


def test_verification_404_before_verify_and_for_unknown_repair(ctx: Ctx) -> None:
    r = _get_ver(ctx)
    assert r.status_code == 404 and r.json()["code"] == "not_verified"
    r = _get_ver(ctx, str(uuid.uuid4()))
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    assert ctx.h.client.get("/api/v1/repairs/not-a-uuid/verification").status_code == 422


def test_verification_requires_auth(ctx: Ctx) -> None:
    _approve(ctx, FIX)
    assert _verify(ctx).status_code == 200
    ctx.h.client.cookies.clear()
    r = _get_ver(ctx)
    assert r.status_code == 401
    r = ctx.h.client.get(f"/api/v1/projects/{uuid.uuid4()}/repairs")
    assert r.status_code == 401


def test_pass_verification_is_explained_without_code(ctx: Ctx) -> None:
    _approve(ctx, FIX)
    v = _verify(ctx).json()
    assert v["result"] == "pass"
    r = _get_ver(ctx)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["result"] == "pass" and body["repair_status"] == "verified"
    assert body["reasons"] == ["ok"]
    assert body["baseline_run_id"] != body["candidate_run_id"]
    assert body["repro"] == {
        "used": False,
        "baseline": None,
        "candidate": None,
        "baseline_label": None,
        "candidate_label": None,
    }
    assert body["finding"]["source"] == "aegis" and body["finding"]["source_name"] is None
    exp = body["explanation"]
    assert "塞がった" in exp["headline"]
    assert exp["next_action"] and exp["lead"]
    assert len(exp["steps"]) == 4  # 隔離・検査・テスト・比較（再現テストなし）
    assert exp["repro_expectation"] is None
    assert [x["code"] for x in exp["reasons"]] == ["ok"]
    _assert_no_forbidden(body)
    # 差分・修正案・コード・パスを返さない
    raw = r.text
    for leaked in ("diff --git", "good()", "bad()", "app/tasks.py", "candidate_diff", "rationale"):
        assert leaked not in raw, leaked


def test_fail_verification_has_reason_texts(ctx: Ctx) -> None:
    _approve(ctx, NO_FIX)
    assert _verify(ctx).json()["result"] == "fail"
    body = _get_ver(ctx).json()
    assert body["result"] == "fail" and body["repair_status"] == "rejected"
    assert "target_finding_still_present" in body["reasons"]
    exp = body["explanation"]
    assert "塞がっていません" in exp["headline"]
    texts = {x["code"]: x for x in exp["reasons"]}
    assert texts["target_finding_still_present"]["known"] is True
    assert texts["target_finding_still_present"]["text"]
    _assert_no_forbidden(body)


def test_external_style_finding_with_repro_tests(rctx: Ctx) -> None:
    _use(rctx, SuiteFakeRunner())
    _approve(rctx, FIX)
    # AL-072 / ADR-026 Q2: 再現テストだけが根拠の確認は unknown（従来は pass）
    assert _verify(rctx).json()["result"] == "unknown"
    body = _get_ver(rctx).json()
    assert body["result"] == "unknown" and body["repair_status"] != "verified"
    assert body["reasons"] == ["repro_only_in_process"]
    assert body["test_basis"] == "in_process"
    assert body["repro"]["used"] is True
    assert body["repro"]["baseline"] == "failed" and body["repro"]["candidate"] == "passed"
    assert body["repro"]["baseline_label"] == "不合格"
    assert body["repro"]["candidate_label"] == "合格"
    assert len(body["explanation"]["steps"]) == 5
    assert body["explanation"]["repro_expectation"]


def test_unknown_never_looks_like_success(rctx: Ctx) -> None:
    _use(rctx, SuiteFakeRunner(base_repro=SuiteFakeRunner().cand_repro))  # 元で合格 = 再現できない
    _approve(rctx, FIX)
    assert _verify(rctx).json()["result"] == "unknown"
    body = _get_ver(rctx).json()
    assert body["result"] == "unknown" and body["repair_status"] != "verified"
    exp = body["explanation"]
    assert exp["headline"] == "確かめられませんでした"
    assert "塞がった" not in exp["headline"]
    codes = {x["code"] for x in exp["reasons"]}
    assert {"repro_does_not_reproduce", "target_not_in_baseline"} <= codes
    assert all(x["known"] and x["text"] for x in exp["reasons"])
    _assert_no_forbidden(body)


def test_unexpected_reason_code_uses_fallback(ctx: Ctx) -> None:
    from aegis_api.db.models import Verification

    _approve(ctx, FIX)
    _verify(ctx)
    engine, db = _db(ctx)
    with db:
        ver = db.scalars(select(Verification)).one()
        ver.reason = "ok,some_future_reason"
        db.commit()
    engine.dispose()
    reasons = _get_ver(ctx).json()["explanation"]["reasons"]
    assert reasons[1]["code"] == "some_future_reason" and reasons[1]["known"] is False
    assert "説明がまだ用意されていない" in reasons[1]["text"]


# --- 修正の一覧 ------------------------------------------------------------------------


def test_list_repairs_with_latest_result_and_pagination(ctx: Ctx) -> None:
    pid = _pid(ctx)
    r = ctx.h.client.get(f"/api/v1/projects/{pid}/repairs")
    assert r.status_code == 200
    (item,) = r.json()["items"]
    assert item["id"] == ctx.repair_id and item["verification_result"] is None
    assert item["finding"]["id"] == ctx.finding_id and item["finding"]["headline"]
    _approve(ctx, FIX)
    _verify(ctx)
    # 2 件目の修正（未確認）を足して、ページ送りを確かめる
    ctx.h.clock.advance(minutes=1)
    draft = ctx.h.client.post(
        f"/api/v1/findings/{ctx.finding_id}/repairs",
        json={"base_sha": ctx.sha, "code_excerpt": "x", "summary": "y"},
        headers=ctx.h.write_headers(ctx.csrf),
    )
    assert draft.status_code == 202, draft.text
    first = ctx.h.client.get(f"/api/v1/projects/{pid}/repairs?limit=1").json()
    assert first["items"][0]["id"] == draft.json()["repair_id"]
    assert first["items"][0]["verification_result"] is None
    assert first["next_cursor"]
    second = ctx.h.client.get(
        f"/api/v1/projects/{pid}/repairs?limit=1&cursor={first['next_cursor']}"
    ).json()
    assert second["items"][0]["id"] == ctx.repair_id
    assert second["items"][0]["verification_result"] == "pass"
    assert second["items"][0]["status"] == "verified"
    assert second["next_cursor"] is None
    # 別のプロジェクトの修正は混ざらない
    other = ctx.h.client.get(f"/api/v1/projects/{uuid.uuid4()}/repairs").json()
    assert other["items"] == []
    bad = ctx.h.client.get(f"/api/v1/projects/{pid}/repairs?cursor=@@")
    assert bad.status_code == 422


def test_list_repairs_does_not_leak_proposal(ctx: Ctx) -> None:
    pid = _pid(ctx)
    engine, db = _db(ctx)
    with db:
        rep = db.get(Repair, uuid.UUID(ctx.repair_id))
        assert rep is not None
        rep.rationale = f"note {SECRET}"
        db.commit()
    engine.dispose()
    raw = ctx.h.client.get(f"/api/v1/projects/{pid}/repairs").text
    assert SECRET not in raw and "rationale" not in raw


# --- 指摘の出どころ --------------------------------------------------------------------


def test_findings_show_source(ctx: Ctx) -> None:
    pid = _pid(ctx)
    items = ctx.h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]
    assert items and {i["source"] for i in items} == {"aegis"}
    assert {i["source_name"] for i in items} == {None}
    engine, db = _db(ctx)
    with db:
        f = db.get(Finding, uuid.UUID(ctx.finding_id))
        assert f is not None
        f.explanation_rule_id = "external:ext-tool.v2/some.rule/x"
        db.commit()
    engine.dispose()
    items = ctx.h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]
    ext = [i for i in items if i["id"] == ctx.finding_id]
    assert ext[0]["source"] == "external" and ext[0]["source_name"] == "ext-tool.v2"
    rep = ctx.h.client.get(f"/api/v1/projects/{pid}/repairs").json()["items"][0]
    assert rep["finding"]["source"] == "external"
    assert rep["finding"]["source_name"] == "ext-tool.v2"


def test_sarif_import_findings_are_marked_external(tmp_path: Path) -> None:
    from tests.api_support import make_harness
    from tests.repo_support import make_repo

    allowed = tmp_path / "work"
    allowed.mkdir()
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf = h.login()
        head = make_repo(allowed / "app", {"app/main.py": "print('hello')\n"})
        pid = h.client.post(
            "/api/v1/projects",
            json={"name": "app", "local_root_ref": str(allowed / "app"), "owner_attestation": True},
            headers=h.write_headers(csrf),
        ).json()["id"]
        h.client.put(
            f"/api/v1/projects/{pid}/policy",
            json={
                "allowed_profile": "python-static-v1",
                "allowed_operations": ["start_static_scan", "import_findings"],
                "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
            },
            headers=h.write_headers(csrf),
        )
        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "x"}},
                    "results": [
                        {
                            "ruleId": "ext.rule.a",
                            "level": "error",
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
        r = h.client.post(
            f"/api/v1/projects/{pid}/imports/sarif",
            json={"commit_sha": head, "source_name": "review-team", "sarif": sarif},
            headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
        )
        assert r.status_code == 201, r.text
        (item,) = h.client.get(f"/api/v1/projects/{pid}/findings").json()["items"]
        assert item["source"] == "external" and item["source_name"] == "review-team"
