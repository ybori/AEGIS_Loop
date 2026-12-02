"""AL-016 / T08: 同じ観測の再登録で統合しつつ出現履歴を保持。"""

import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from aegis_adapters.base import ScanRequest
from aegis_adapters.mock import MockScanner
from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Finding
from aegis_api.db.models import Observation as ObsRow
from aegis_api.ingest import ingest_result
from aegis_core.scanning import (
    Category,
    Observation,
    ScannerKind,
    ScannerResult,
)
from aegis_core.states import Confidence, ScannerRunStatus, Severity
from tests.api_support import T0, make_harness
from tests.repo_support import make_repo

pytestmark = pytest.mark.safety


@pytest.fixture
def ctx(tmp_path: Path) -> Iterator[tuple[object, uuid.UUID, uuid.UUID]]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    for h in make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    ):
        csrf = h.login()
        make_repo(allowed / "app")
        pid = h.client.post(
            "/api/v1/projects",
            json={"name": "s", "local_root_ref": str(allowed / "app"), "owner_attestation": True},
            headers=h.write_headers(csrf),
        ).json()["id"]
        h.client.put(
            f"/api/v1/projects/{pid}/policy",
            json={
                "allowed_profile": "python-static-v1",
                "allowed_operations": ["start_static_scan"],
                "expires_at": (h.clock.now + timedelta(days=1)).isoformat(),
            },
            headers=h.write_headers(csrf),
        )
        rid = h.client.post(
            f"/api/v1/projects/{pid}/runs",
            json={
                "commit_sha": "a" * 40,
                "profile": "python-static-v1",
                "idempotency_key": "ingest-key-1",
            },
            headers=h.write_headers(csrf),
        ).json()["id"]
        yield h, uuid.UUID(pid), uuid.UUID(rid)
        break


def _engine(h: object):  # type: ignore[no-untyped-def]
    return make_engine(h.settings.db_path)  # type: ignore[attr-defined]


def _new_run(db, pid: uuid.UUID, key: str) -> uuid.UUID:  # type: ignore[no-untyped-def]
    """再観測を模す後続 run を 1 件作る（別 run でないと scanner_runs が一意制約に当たる）。"""
    from aegis_api.db.models import Policy, Run
    from aegis_core.states import RunStatus, RunTrigger

    pol = db.scalars(select(Policy).where(Policy.project_id == pid)).first()
    run = Run(
        project_id=pid,
        policy_id=pol.id,
        commit_sha="b" * 40,
        trigger=RunTrigger.MANUAL.value,
        status=RunStatus.QUEUED.value,
        idempotency_key=key,
        created_at=T0,
    )
    db.add(run)
    db.flush()
    return run.id


def test_ingest_creates_findings_and_observations(ctx) -> None:  # type: ignore[no-untyped-def]
    h, pid, rid = ctx
    engine = _engine(h)
    try:
        with make_session_factory(engine)() as db:
            sr = ingest_result(
                db,
                run_id=rid,
                project_id=pid,
                result=MockScanner().scan(
                    ScanRequest(
                        snapshot_dir=Path("."), profile="python-static-v1", project_id=str(pid)
                    )
                ),
                now=T0,
            )
            db.commit()
            assert db.scalar(select(func.count()).select_from(Finding)) == 2
            assert db.scalar(select(func.count()).select_from(ObsRow)) == 2
            assert sr.scanner == "mock"
    finally:
        engine.dispose()


def test_same_observation_merges_but_keeps_history(ctx) -> None:  # type: ignore[no-untyped-def]
    h, pid, rid = ctx
    engine = _engine(h)
    try:
        req = ScanRequest(snapshot_dir=Path("."), profile="python-static-v1", project_id=str(pid))
        with make_session_factory(engine)() as db:
            ingest_result(db, run_id=rid, project_id=pid, result=MockScanner().scan(req), now=T0)
            rid2 = _new_run(db, pid, "ingest-key-2")
            # 2 回目の取り込み（同じ観測・別 run）
            ingest_result(
                db,
                run_id=rid2,
                project_id=pid,
                result=MockScanner().scan(req),
                now=T0.replace(hour=13),
            )
            db.commit()
            # Finding は統合（2 件のまま）、Observation は履歴として増える（4 件）
            assert db.scalar(select(func.count()).select_from(Finding)) == 2
            assert db.scalar(select(func.count()).select_from(ObsRow)) == 4
            f = db.scalars(select(Finding)).first()
            assert f is not None and f.last_seen.hour == 13 and f.first_seen.hour == 12
    finally:
        engine.dispose()


def _result(obs: tuple[Observation, ...], scanner: str = "s1", ns: str = "aegis") -> ScannerResult:
    return ScannerResult(
        scanner=scanner,
        kind=ScannerKind.STATIC,
        version="1",
        rule_namespace=ns,
        status=ScannerRunStatus.SUCCESS,
        observations=obs,
    )


def test_different_tools_not_auto_merged(ctx) -> None:  # type: ignore[no-untyped-def]
    h, pid, rid = ctx
    engine = _engine(h)
    o = Observation(
        rule_id="r",
        relative_path="app/x.py",
        line=1,
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        category=Category.OTHER,
        safe_summary="x",
        evidence_digest="a" * 64,
    )
    try:
        with make_session_factory(engine)() as db:
            ingest_result(
                db, run_id=rid, project_id=pid, result=_result((o,), ns="semgrep"), now=T0
            )
            rid2 = _new_run(db, pid, "ingest-key-2b")
            ingest_result(
                db, run_id=rid2, project_id=pid, result=_result((o,), ns="gitleaks"), now=T0
            )
            db.commit()
            assert db.scalar(select(func.count()).select_from(Finding)) == 2  # 別名前空間→別指紋
    finally:
        engine.dispose()


def test_resolved_finding_reopens_on_reobservation(ctx) -> None:  # type: ignore[no-untyped-def]
    h, pid, rid = ctx
    from aegis_core.states import FindingStatus

    engine = _engine(h)
    o = Observation(
        rule_id="r",
        relative_path="app/x.py",
        line=1,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.INPUT,
        safe_summary="x",
        evidence_digest="a" * 64,
    )
    try:
        with make_session_factory(engine)() as db:
            ingest_result(db, run_id=rid, project_id=pid, result=_result((o,)), now=T0)
            f = db.scalars(select(Finding)).first()
            assert f is not None
            f.status = FindingStatus.RESOLVED.value
            rid2 = _new_run(db, pid, "ingest-key-2c")
            db.commit()
            ingest_result(
                db, run_id=rid2, project_id=pid, result=_result((o,)), now=T0.replace(hour=14)
            )
            db.commit()
            db.refresh(f)
            assert f.status == FindingStatus.REOPENED.value
    finally:
        engine.dispose()


def test_severity_not_downgraded_on_merge(ctx) -> None:  # type: ignore[no-untyped-def]
    h, pid, rid = ctx
    engine = _engine(h)
    base = dict(
        rule_id="r",
        relative_path="app/x.py",
        line=1,
        confidence=Confidence.LOW,
        category=Category.OTHER,
        safe_summary="x",
        evidence_digest="a" * 64,
    )
    high = Observation(severity=Severity.HIGH, **base)  # type: ignore[arg-type]
    low = Observation(severity=Severity.LOW, **base)  # type: ignore[arg-type]
    try:
        with make_session_factory(engine)() as db:
            ingest_result(db, run_id=rid, project_id=pid, result=_result((high,)), now=T0)
            rid2 = _new_run(db, pid, "ingest-key-2d")
            ingest_result(
                db, run_id=rid2, project_id=pid, result=_result((low,)), now=T0.replace(hour=15)
            )
            db.commit()
            f = db.scalars(select(Finding)).first()
            assert f is not None and f.severity == "high"  # 弱めない
    finally:
        engine.dispose()
