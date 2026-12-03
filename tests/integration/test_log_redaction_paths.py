"""AL-118（AL-101 G4-F4）: traceback と uvicorn のアクセスログもマスクを通る（T06 / NFR06）。

以前は getMessage() の結果だけをマスクしていたため、例外の本文（exc_info）と、uvicorn の
AccessFormatter が組み立てる要求行（クエリ文字列）が素のまま書き出された。合成値だけを使う。
"""

from __future__ import annotations

import io
import logging
import string
from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from uvicorn.config import LOGGING_CONFIG
from uvicorn.logging import AccessFormatter, DefaultFormatter

from aegis_api.logging_redaction import install_log_redaction

pytestmark = pytest.mark.safety

_AD = string.ascii_letters + string.digits
GH = "gh" + "p_" + "".join(_AD[(i * 7 + 1) % len(_AD)] for i in range(36))
SHORT = "Xk9" + "!mQ2" + "#vL"


@pytest.fixture
def capture() -> Iterator[tuple[io.StringIO, logging.StreamHandler[io.StringIO]]]:
    install_log_redaction()
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    yield buf, handler


@contextmanager
def _isolated_logger(name: str, handler: logging.Handler) -> Iterator[logging.Logger]:
    lg = logging.getLogger(name)
    saved = (lg.handlers[:], lg.level, lg.propagate)
    lg.handlers[:] = [handler]
    lg.setLevel(logging.DEBUG)
    lg.propagate = False
    try:
        yield lg
    finally:
        lg.handlers[:], lg.level, lg.propagate = saved[0], saved[1], saved[2]


def test_exception_traceback_is_redacted(
    capture: tuple[io.StringIO, logging.StreamHandler[io.StringIO]],
) -> None:
    buf, handler = capture
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    with _isolated_logger("aegis.test.al118.exc", handler) as lg:
        try:
            raise ValueError(f"bad value {GH} and password={SHORT}")
        except ValueError:
            lg.exception("failed while handling request")
    out = buf.getvalue()
    assert "Traceback" in out and "ValueError" in out  # 例外の種類は残る
    assert GH not in out and SHORT not in out
    assert "[REDACTED:" in out


def test_stack_info_and_uvicorn_default_formatter_are_redacted(
    capture: tuple[io.StringIO, logging.StreamHandler[io.StringIO]],
) -> None:
    buf, handler = capture
    handler.setFormatter(DefaultFormatter("%(levelprefix)s %(message)s", use_colors=False))
    with _isolated_logger("uvicorn.error", handler) as lg:
        try:
            raise RuntimeError(f"Exception in ASGI application: token={SHORT}")
        except RuntimeError:
            lg.error("Exception in ASGI application\n", exc_info=True, stack_info=True)
    out = buf.getvalue()
    assert "Exception in ASGI application" in out
    assert SHORT not in out


def test_uvicorn_access_log_query_string_is_redacted(
    capture: tuple[io.StringIO, logging.StreamHandler[io.StringIO]],
) -> None:
    buf, handler = capture
    fmt = str(LOGGING_CONFIG["formatters"]["access"]["fmt"])
    handler.setFormatter(AccessFormatter(fmt, use_colors=False))
    with _isolated_logger("uvicorn.access", handler) as lg:
        # uvicorn の httptools/h11 実装と同じ引数の形
        lg.info(
            '%s - "%s %s HTTP/%s" %d',
            "127.0.0.1:50000",
            "GET",
            f"/api/v1/x?token={SHORT}&gh={GH}",
            "1.1",
            200,
        )
    out = buf.getvalue()
    assert "GET /api/v1/x?" in out and "200" in out
    assert GH not in out and SHORT not in out


def test_unformattable_record_is_not_written_raw(
    capture: tuple[io.StringIO, logging.StreamHandler[io.StringIO]],
) -> None:
    buf, handler = capture

    class Broken(logging.Formatter):
        def format(self, record: logging.LogRecord) -> str:
            raise RuntimeError(f"formatter broke on {GH}")

    handler.setFormatter(Broken())
    with _isolated_logger("aegis.test.al118.broken", handler) as lg:
        lg.warning("x %s", GH)
    out = buf.getvalue()
    assert GH not in out
    assert "[REDACTED:log_format_error]" in out
