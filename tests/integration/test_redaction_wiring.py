"""AL-010 / T06: 監査記録とログに秘密値が入らない（API 経由）。"""

import logging
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.api_support import Harness, make_harness

pytestmark = pytest.mark.safety

SECRET_PW = "sup3r" + "-" + "s3cret" + "-" + "passw0rd" + "-xyz"  # synthetic


@pytest.fixture
def h(tmp_path: Path) -> Iterator[Harness]:
    yield from make_harness(tmp_path)


def test_audit_metadata_is_redacted(h: Harness) -> None:
    from aegis_api.db.audit import record_audit
    from aegis_api.db.engine import make_engine, make_session_factory
    from aegis_core.states import AuditOutcome

    engine = make_engine(h.settings.db_path)
    with make_session_factory(engine)() as db:
        record_audit(
            db,
            actor="local-user",
            action="probe",
            entity_type="t",
            entity_id=None,
            outcome=AuditOutcome.SUCCESS,
            at=h.clock.now,
            metadata={"password": SECRET_PW, "note": "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0KlMnOp"},
        )
        db.commit()
    engine.dispose()
    con = sqlite3.connect(h.settings.db_path)
    try:
        blob = con.execute("SELECT metadata_redacted FROM audit_events").fetchall()
    finally:
        con.close()
    text = str(blob)
    assert SECRET_PW not in text and "A1b2C3d4E5f6" not in text
    assert "REDACTED" in text


def test_logs_are_redacted(h: Harness, caplog: pytest.LogCaptureFixture) -> None:
    from aegis_api.logging_redaction import install_log_redaction

    install_log_redaction()
    caplog.set_level(logging.DEBUG)
    logging.getLogger("aegis.test").warning("leaking password=%s", SECRET_PW)
    assert SECRET_PW not in caplog.text
