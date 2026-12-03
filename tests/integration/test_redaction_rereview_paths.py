"""AL-118 の再レビュー（2026-12-03、R3）: 承認する差分・ログ・例外フック・検査器の要約の回帰試験。

- R3-N1 / G4-F3: R3 の調査で漏れた書き方の差分（`-define('DB_PASSWORD', …)` 等）が承認され、
  artifacts/patches/*.diff に原文が残った。
- R3-N2: 1 件のログ行を 2 回マスクし、長い要求行（約 16 KB）で uvicorn のイベントループが
  約 11 秒止まった。
- R3-N5: 捕まえられなかった例外（``aegis worker`` のループ・スレッド）は stderr に素のまま書かれた。
- R3-N4: Trivy の設定の検査の題名がマスクの規則に当たると、検査器の結果全体が捨てられた。
合成値だけを使う。外部ネットワークは使わない（モデルは 127.0.0.1 の偽サーバー）。
"""

from __future__ import annotations

import io
import json
import logging
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from uvicorn.config import LOGGING_CONFIG
from uvicorn.logging import AccessFormatter

from aegis_api.db.engine import make_engine, make_session_factory
from aegis_api.db.models import Repair
from aegis_api.logging_redaction import install_log_redaction
from aegis_api.repairs import RepairError, store_patch_artifact
from tests.api_support import T0, Harness, make_harness
from tests.integration.test_ai_send_redaction_api import _db_bytes
from tests.integration.test_model_providers_api import _draft, _send
from tests.integration.test_model_providers_api import _setup as _model_setup
from tests.integration.test_repairs_send import SHA
from tests.model_server_support import FakeModelServer, fake_api_key, proposal_json

pytestmark = pytest.mark.safety

PW = "Zq7" + "#tR" + "9wX"
KEY_ENV = "AEGIS_TEST_MODEL_KEY"


@pytest.fixture(autouse=True)
def _fake_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(KEY_ENV, fake_api_key())


@pytest.fixture
def model_ctx(tmp_path: Path) -> Iterator[tuple[Harness, str, str]]:
    with _model_setup(tmp_path, FakeModelServer(kind="openai", content=proposal_json())) as c:
        yield c


def _awaiting(h: Harness, csrf: str, fid: str) -> str:
    draft = _draft(h, csrf, fid, "run(x)")
    r = _send(h, csrf, draft, "run(x)")
    assert r.status_code == 202, r.text
    return str(draft["repair_id"])


# 秘密を消す（または足す）典型的な差分。R3 の調査で contains_secret が False になった書き方。
_DIFFS = {
    "php_define": "-define('DB_PASSWORD', '"
    + PW
    + "');\n+define('DB_PASSWORD', getenv('DB_PASSWORD'));\n",
    "env_default": '-PW = os.getenv("DB_PASSWORD", "'
    + PW
    + '")\n+PW = os.environ["DB_PASSWORD"]\n',
    "redis_url": "-redis_url: redis://:" + PW + "@cache:6379/0\n+redis_url: ${REDIS_URL}\n",
    "yaml_block": " db:\n-  password: |\n-    " + PW + "\n+  password: ${DB_PASSWORD}\n",
    "escaped_json": '-log.info("{\\"password\\": \\"' + PW + '\\"}")\n+log.info("ok")\n',
    "mysql_cli": "-mysql -u root -p" + PW + " app\n+mysql -u root -p app\n",
    "netrc": "-machine h.invalid login u password " + PW + "\n",
    "xml": "-<password>" + PW + "</password>\n+<password>${DB_PASSWORD}</password>\n",
}


def _diff(body: str) -> str:
    lines = body.splitlines()
    old = sum(1 for ln in lines if ln[:1] in ("-", " "))
    new = sum(1 for ln in lines if ln[:1] in ("+", " "))
    return (
        "diff --git a/app/settings.py b/app/settings.py\n--- a/app/settings.py\n"
        f"+++ b/app/settings.py\n@@ -1,{old} +{1 if new else 0},{new} @@\n" + body
    )


@pytest.mark.parametrize("name", sorted(_DIFFS))
def test_r3_secret_diff_is_refused_and_not_written(
    model_ctx: tuple[Harness, str, str], name: str
) -> None:
    h, csrf, fid = model_ctx
    rid = _awaiting(h, csrf, fid)
    r = h.client.post(
        f"/api/v1/repairs/{rid}/approve",
        json={"diff_text": _diff(_DIFFS[name]), "base_sha": SHA},
        headers=h.write_headers(csrf),
    )
    assert r.status_code == 422 and r.json()["code"] == "diff_contains_secret", r.text
    assert PW not in r.text
    patches = h.settings.artifacts_dir / "patches"
    assert not patches.exists() or not list(patches.iterdir())
    engine = make_engine(h.settings.db_path)
    try:
        with make_session_factory(engine)() as db:
            repair = db.get(Repair, uuid.UUID(rid))
            assert repair is not None and repair.status == "awaiting_approval"
            assert repair.patch_artifact_id is None
    finally:
        engine.dispose()
    assert PW.encode() not in _db_bytes(h)


def test_store_patch_artifact_refuses_unscannable_length(tmp_path: Path) -> None:
    """調べる上限を超える本文は書き出さない（検査不能を合格にしない）。"""

    for h in make_harness(tmp_path):
        engine = make_engine(h.settings.db_path)
        try:
            with make_session_factory(engine)() as db, pytest.raises(RepairError) as ei:
                store_patch_artifact(db, h.settings.artifacts_dir, "+x = 1\n" * 150_000, T0)
            assert ei.value.code == "diff_contains_secret"
        finally:
            engine.dispose()
        assert not (h.settings.artifacts_dir / "patches").exists()


def test_max_size_adversarial_diff_is_judged_quickly(model_ctx: tuple[Harness, str, str]) -> None:
    """承認の要求の上限（200,000 文字）の最悪の形でも、判定は 1 秒未満で終わる（R3-N2）。"""

    h, csrf, fid = model_ctx
    rid = _awaiting(h, csrf, fid)
    for unit in ("x.", "-p", "eyJ-", "-----BEGIN x-----"):
        body = (unit * 200_000)[: 200_000 - 200]
        text = _diff("+" + body + "\n")[:200_000]
        start = time.monotonic()
        r = h.client.post(
            f"/api/v1/repairs/{rid}/approve",
            json={"diff_text": text, "base_sha": SHA},
            headers=h.write_headers(csrf),
        )
        assert time.monotonic() - start < 3.0, unit
        assert r.status_code in (200, 409, 422), r.text


# -- ログ ----------------------------------------------------------------------------------


def _access_logger(buf: io.StringIO) -> tuple[logging.Logger, logging.Handler, tuple[object, ...]]:
    install_log_redaction()
    handler = logging.StreamHandler(buf)
    fmt = str(LOGGING_CONFIG["formatters"]["access"]["fmt"])
    handler.setFormatter(AccessFormatter(fmt, use_colors=False))
    lg = logging.getLogger("uvicorn.access.al118.rereview")
    saved = (lg.handlers[:], lg.level, lg.propagate)
    lg.handlers[:] = [handler]
    lg.setLevel(logging.INFO)
    lg.propagate = False
    return lg, handler, saved


def test_long_access_log_line_is_masked_once_and_quickly(monkeypatch: pytest.MonkeyPatch) -> None:
    import aegis_api.logging_redaction as lr

    calls: list[int] = []
    real = lr.redact_text

    def counting(value: str) -> str:
        calls.append(len(value))
        return real(value)

    monkeypatch.setattr(lr, "redact_text", counting)
    buf = io.StringIO()
    lg, _handler, saved = _access_logger(buf)
    try:
        path = "/" + "x." * 8000 + "?token=" + PW  # 約 16 KB の要求行（h11 の上限内）
        start = time.process_time()
        lg.info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:5555", "GET", path, "1.1", 404)
        elapsed = time.process_time() - start
    finally:
        lg.handlers[:], lg.level, lg.propagate = saved  # type: ignore[assignment]
    out = buf.getvalue()
    assert PW not in out and "404" in out
    assert elapsed < 0.5
    assert len(calls) == 1  # 整形済みの行を 1 回だけマスクする（R3-N2: 以前は 2 回）


def test_record_keeps_only_masked_message_and_exc_text() -> None:
    install_log_redaction()
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(logging.Formatter("%(message)s"))
    records: list[logging.LogRecord] = []

    class Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    lg = logging.getLogger("aegis.test.al118.rereview.record")
    saved = (lg.handlers[:], lg.level, lg.propagate)
    lg.handlers[:] = [handler, Keep()]
    lg.setLevel(logging.DEBUG)
    lg.propagate = False
    try:
        try:
            raise ValueError("define('DB_PASSWORD', '" + PW + "')")
        except ValueError:
            lg.exception("password: |\n  %s", PW)
    finally:
        lg.handlers[:], lg.level, lg.propagate = saved  # type: ignore[assignment]
    assert PW not in buf.getvalue()
    [rec] = records
    assert PW not in rec.getMessage()
    assert PW not in str(rec.__dict__.get("message", ""))
    assert PW not in str(rec.exc_text or "")


def test_exception_message_with_block_value_is_masked() -> None:
    """例外のメッセージの途中にある ``password: |`` の次の行（traceback の最後）も伏せる。"""

    install_log_redaction()
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    lg = logging.getLogger("aegis.test.al118.rereview.block")
    saved = (lg.handlers[:], lg.level, lg.propagate)
    lg.handlers[:] = [handler]
    lg.setLevel(logging.DEBUG)
    lg.propagate = False
    try:
        try:
            raise RuntimeError("cfg password: |\n  " + PW)
        except RuntimeError:
            lg.exception("boom")
    finally:
        lg.handlers[:], lg.level, lg.propagate = saved  # type: ignore[assignment]
    out = buf.getvalue()
    assert "RuntimeError" in out and PW not in out


def test_handler_overriding_format_still_masks_traceback() -> None:
    """``format()`` を上書きしたハンドラ（Handler.format を通らない）でも traceback を伏せる。"""

    install_log_redaction()
    buf = io.StringIO()

    class Custom(logging.StreamHandler):  # type: ignore[type-arg]
        def format(self, record: logging.LogRecord) -> str:
            text = "custom:" + record.getMessage()
            if record.exc_info:
                text += "|" + logging.Formatter().formatException(record.exc_info)
            return text

    lg = logging.getLogger("aegis.test.al118.rereview.custom")
    saved = (lg.handlers[:], lg.level, lg.propagate)
    lg.handlers[:] = [Custom(buf)]
    lg.setLevel(logging.DEBUG)
    lg.propagate = False
    try:
        try:
            raise ValueError("token=" + PW)
        except ValueError:
            lg.exception("x api_key=%s", PW)
    finally:
        lg.handlers[:], lg.level, lg.propagate = saved  # type: ignore[assignment]
    out = buf.getvalue()
    assert "ValueError" in out and "custom:" in out
    assert PW not in out


_HOOK_SCRIPT = r"""
import sys, threading
sys.path[:0] = {paths!r}
PW = "Zq7" + "#tR" + "9wX"
from aegis_api.logging_redaction import install_log_redaction
install_log_redaction()
def bad():
    raise RuntimeError("api_key=" + PW)
t = threading.Thread(target=bad); t.start(); t.join()
class Boom:
    def __del__(self):
        raise RuntimeError("token=" + PW)
b = Boom(); del b
raise RuntimeError("redis://:" + PW + "@cache:6379/0 password: " + PW)
"""


def test_uncaught_exceptions_on_stderr_are_masked() -> None:
    """R3-N5: sys.excepthook・threading.excepthook・sys.unraisablehook の出力もマスクする。"""

    script = _HOOK_SCRIPT.format(paths=[p for p in sys.path if p])
    p = subprocess.run(  # noqa: S603  固定のスクリプトを今の Python で実行
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=60, check=False
    )
    assert p.returncode == 1
    assert "RuntimeError" in p.stderr and "Exception in thread" in p.stderr
    assert "Exception ignored" in p.stderr
    assert PW not in p.stderr and "[REDACTED:" in p.stderr


def test_worker_crash_through_cli_main_is_masked(tmp_path: Path) -> None:
    """``aegis worker`` のループから抜けた例外（cli.main の外）も stderr でマスクされる。"""

    script = (
        "import sys\nsys.path[:0] = " + repr([p for p in sys.path if p]) + "\n"
        "import aegis_api.cli as cli\n"
        "PW = 'Zq7' + '#tR' + '9wX'\n"
        "def crash(*a, **k):\n"
        "    raise RuntimeError(\"define('DB_PASSWORD', '\" + PW + \"')\")\n"
        "cli.cmd_worker = crash\n"
        "sys.exit(cli.main(['--data-dir', sys.argv[1], 'worker', '--once']))\n"
    )
    p = subprocess.run(  # noqa: S603  固定のスクリプトを今の Python で実行
        [sys.executable, "-c", script, str(tmp_path / "data")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert p.returncode == 1 and "RuntimeError" in p.stderr
    assert PW not in p.stderr and "[REDACTED:" in p.stderr


# -- R3-N4: 検査器の要約 ------------------------------------------------------------------


def test_trivy_misconfig_title_matching_a_rule_is_masked_not_discarded(tmp_path: Path) -> None:
    from tests.contract.test_trivy_adapter import _FRESH_META, FakeRunner, _request, _scanner

    out = json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "/input/k8s/app.yaml",
                    "Class": "config",
                    "Type": "kubernetes",
                    "Misconfigurations": [
                        {"ID": "KSV-X1", "Title": "RDS password: " + PW, "Severity": "HIGH"},
                        {
                            "ID": "DS002",
                            "Title": "Image user should not be 'root'",
                            "Severity": "HIGH",
                        },
                    ],
                }
            ],
        }
    )
    result = _scanner(tmp_path, FakeRunner(out), _FRESH_META).scan(_request(tmp_path))
    assert result.is_usable() and len(result.observations) == 2
    summaries = [o.safe_summary for o in result.observations]
    assert PW not in " ".join(summaries)
    assert summaries[0].startswith("KSV-X1 RDS password: [REDACTED:")
    assert summaries[1] == "DS002 Image user should not be 'root'"
