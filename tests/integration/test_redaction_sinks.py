"""AL-118（AL-101 G4-F2・F3・F6）: 秘密らしい値を残していた保存先・出力の回帰試験（T06 / NFR06）。

- G4-F2: ファイル名・ディレクトリ名の秘密らしい値が observations.relative_path に原文で残った。
- G4-F3: 承認した差分が原文のまま artifacts/patches/*.diff に書き出され、期限もなかった。
- G4-F6: JSON のレポートと、利用者が書く判断理由（decision_reason）が再マスクされなかった。
合成値だけを使う。外部ネットワークは使わない。
"""

from __future__ import annotations

import hashlib
import json
import string
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import func, select

from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import AuditEvent, Finding, Repair
from aegis_api.db.models import Observation as ObsRow
from aegis_api.ingest import ingest_result, stored_path
from aegis_api.repairs import RepairError, store_patch_artifact
from aegis_api.reporting import FindingSummary, Report, ScannerSummary
from aegis_core.scanning import Category, Observation, ScannerKind, ScannerResult
from aegis_core.states import Confidence, ScannerRunStatus, Severity
from tests.api_support import T0, Harness, make_harness
from tests.integration.test_ai_send_redaction_api import SYNTH_PATH_PART, _db_bytes, _imported
from tests.integration.test_ingest import _new_run
from tests.integration.test_ingest import ctx as ctx  # fixture の再利用
from tests.integration.test_model_providers_api import _draft, _send
from tests.integration.test_model_providers_api import _setup as _model_setup
from tests.integration.test_repairs_send import SHA
from tests.model_server_support import FakeModelServer, fake_api_key, proposal_json

pytestmark = pytest.mark.safety

_AD = string.ascii_letters + string.digits
TOKEN = "gh" + "p_" + "".join(_AD[(i * 7 + 2) % len(_AD)] for i in range(36))
SHORT = "Xk9" + "!mQ2" + "#vL"
KEY_ENV = "AEGIS_TEST_MODEL_KEY"


@pytest.fixture(autouse=True)
def _fake_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(KEY_ENV, fake_api_key())


# -- G4-F2: 相対パス ---------------------------------------------------------------------


def test_secret_like_path_component_not_stored_raw_in_db(tmp_path: Path) -> None:
    """G4 の調査（probe/test_g4_path_persist.py）の再現。

    SARIF の取り込みで、秘密らしいパスの原文を DB に保存しない。
    """

    srv = FakeModelServer(kind="openai", content=proposal_json())
    with _imported(tmp_path, srv) as (h, _csrf, _fid, _sha):
        db = _db_bytes(h)
        assert SYNTH_PATH_PART.encode() not in db
        assert b"app/[REDACTED:high_entropy]/settings.py" in db


def _obs(path: str, line: int) -> Observation:
    return Observation(
        rule_id="aegis.test.secret-path",
        relative_path=path,
        line=line,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SECRETS,
        safe_summary="possible secret committed in source",
        evidence_digest=hashlib.sha256(path.encode()).hexdigest(),
    )


def _result(obs: tuple[Observation, ...]) -> ScannerResult:
    return ScannerResult(
        scanner="s1",
        kind=ScannerKind.STATIC,
        version="1",
        rule_namespace="aegis",
        status=ScannerRunStatus.SUCCESS,
        observations=obs,
    )


def test_masked_path_keeps_dedup_by_original_path(ctx) -> None:  # type: ignore[no-untyped-def]
    """指紋は保存前の元のパスで作る。伏せた形が同じになる別々のパスを 1 件に統合しない。"""

    h, pid, rid = ctx
    a = f"keys/{TOKEN}.json"
    b = "keys/" + "gh" + "p_" + "".join(_AD[(i * 5 + 1) % len(_AD)] for i in range(36)) + ".json"
    assert stored_path(a) == stored_path(b)  # 伏せた形は同じ
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            ingest_result(db, run_id=rid, project_id=pid, result=_result((_obs(a, 1),)), now=T0)
            rid2 = _new_run(db, pid, "al118-key-2")
            ingest_result(
                db,
                run_id=rid2,
                project_id=pid,
                result=_result((_obs(a, 1), _obs(b, 1))),
                now=T0.replace(hour=13),
            )
            db.commit()
            # a は 2 回観測して 1 件に統合、b は別の指摘
            assert db.scalar(select(func.count()).select_from(Finding)) == 2
            assert db.scalar(select(func.count()).select_from(ObsRow)) == 3
            paths = set(db.scalars(select(ObsRow.relative_path)))
            assert paths == {stored_path(a)} and TOKEN not in stored_path(a)
            assert stored_path(a).startswith("keys/") and stored_path(a).endswith(".json")
    finally:
        engine.dispose()


def test_stored_path_respects_db_length_limit() -> None:
    long_path = "/".join(["pw=abcd"] * 500)  # 伏せると長くなる形
    assert len(long_path) <= 4096
    out = stored_path(long_path)
    assert len(out) <= 4096 and "abcd" not in out


# -- G4-F3: 承認した差分 -----------------------------------------------------------------


@pytest.fixture
def model_ctx(tmp_path: Path) -> Iterator[tuple[Harness, str, str]]:
    with _model_setup(tmp_path, FakeModelServer(kind="openai", content=proposal_json())) as c:
        yield c


def _awaiting(h: Harness, csrf: str, fid: str) -> str:
    draft = _draft(h, csrf, fid, "run(x)")
    r = _send(h, csrf, draft, "run(x)")
    assert r.status_code == 202, r.text
    return str(draft["repair_id"])


def _secret_diff(line: str) -> str:
    return (
        "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n+++ b/app/tasks.py\n"
        f"@@ -1 +1 @@\n-{line}\n+API_KEY = os.environ['API_KEY']\n"
    )


@pytest.mark.parametrize(
    "line",
    [f'API_KEY = "{TOKEN}"', f'DB_PASS = "{SHORT}"', f"password: '{SHORT}'"],
)
def test_diff_with_secret_is_refused_and_not_written(
    model_ctx: tuple[Harness, str, str], line: str
) -> None:
    h, csrf, fid = model_ctx
    rid = _awaiting(h, csrf, fid)
    r = h.client.post(
        f"/api/v1/repairs/{rid}/approve",
        json={"diff_text": _secret_diff(line), "base_sha": SHA},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422 and r.json()["code"] == "diff_contains_secret"
    assert TOKEN not in r.text and SHORT not in r.text
    patches = h.settings.artifacts_dir / "patches"
    assert not patches.exists() or not list(patches.iterdir())
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            repair = db.get(Repair, uuid.UUID(rid))
            assert repair is not None and repair.status == "awaiting_approval"
            assert repair.patch_artifact_id is None
            denied = [
                json.loads(a.metadata_redacted)
                for a in db.scalars(select(AuditEvent).where(AuditEvent.action == "repair.approve"))
            ]
            assert denied == [{"reason": "diff_contains_secret"}]
    finally:
        engine.dispose()
    assert TOKEN.encode() not in _db_bytes(h) and SHORT.encode() not in _db_bytes(h)


def test_clean_diff_is_still_approved_and_stored(model_ctx: tuple[Harness, str, str]) -> None:
    h, csrf, fid = model_ctx
    rid = _awaiting(h, csrf, fid)
    diff = (
        "diff --git a/app/tasks.py b/app/tasks.py\n--- a/app/tasks.py\n+++ b/app/tasks.py\n"
        "@@ -1 +1 @@\n-run(user_input)\n+run(validate(user_input))\n"
    )
    r = h.client.post(
        f"/api/v1/repairs/{rid}/approve",
        json={"diff_text": diff, "base_sha": SHA},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text
    [stored] = list((h.settings.artifacts_dir / "patches").iterdir())
    assert stored.read_text() == diff  # 適用に使うため原文のまま（秘密がないことは確認済み）


def test_store_patch_artifact_refuses_secret_text(tmp_path: Path) -> None:
    """多重防御: approve_patch を通らずに呼ばれても書き出さない。"""

    for h in make_harness(tmp_path):
        engine = make_engine(h.settings.db_path)
        try:
            with make_session_factory(engine)() as db, pytest.raises(RepairError) as ei:
                store_patch_artifact(db, h.settings.artifacts_dir, _secret_diff(TOKEN), T0)
            assert ei.value.code == "diff_contains_secret"
        finally:
            engine.dispose()
        assert not (h.settings.artifacts_dir / "patches").exists()


# -- G4-F6: 判断理由と JSON のレポート ------------------------------------------------------


def test_decision_reason_is_redacted_before_storing(model_ctx: tuple[Harness, str, str]) -> None:
    h, csrf, fid = model_ctx
    r = h.client.patch(
        f"/api/v1/findings/{fid}",
        json={"decision": "false_positive", "reason": f"test key {TOKEN} and password={SHORT}"},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 200, r.text
    assert TOKEN not in r.text and SHORT not in r.text
    assert r.json()["decision_reason"].startswith("test key [REDACTED:")
    assert TOKEN.encode() not in _db_bytes(h) and SHORT.encode() not in _db_bytes(h)


def test_json_report_is_redacted_but_identifiers_survive() -> None:
    run_id = str(uuid.UUID(int=0x1234_5678_9ABC_DEF0_1234_5678_9ABC_DEF0))
    fid = str(uuid.UUID(int=0x0FED_CBA9_8765_4321_0FED_CBA9_8765_4321))
    sha = "5d2cf530714792d895a3c0b5d132cf8485e5d1f6"
    report = Report(
        run_id=run_id,
        project=f"proj token={SHORT}",
        commit_sha=sha,
        generated_at="2026-12-03T00:00:00+00:00",
        run_status="completed",
        scanners=[ScannerSummary("s1", f"v {TOKEN}", "success", 1, None)],
        findings=[FindingSummary(fid, "secrets", "秘密", "high", "new", f"見出し {TOKEN}")],
        not_scanned=[f"x: api_key={SHORT}"],
        limitations=["制限"],
    )
    out = report.to_safe_dict()
    text = json.dumps(out, ensure_ascii=False)
    assert TOKEN not in text and SHORT not in text
    assert out["run_id"] == run_id and out["commit_sha"] == sha
    assert out["generated_at"] == "2026-12-03T00:00:00+00:00"
    assert out["findings"][0]["id"] == fid  # type: ignore[index]
    assert out["limitations"] == ["制限"]
