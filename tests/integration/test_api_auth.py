"""AL-005 / T19: 未認証・CSRF・Origin 不一致の変更を拒否し、ログに秘密を残さない。"""

import logging
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aegis_api.auth import CSRF_COOKIE, SESSION_COOKIE
from aegis_api.cli import BIND_HOST, uvicorn_options
from aegis_api.main import NotMigratedError, create_app
from aegis_api.settings import Settings
from tests.api_support import BASE_URL, ORIGIN, Harness, make_harness

pytestmark = pytest.mark.safety


@pytest.fixture
def h(tmp_path: Path) -> Iterator[Harness]:
    yield from make_harness(tmp_path)


def _assert_error(r: object, status: int, code: str) -> None:
    resp = r  # httpx.Response
    assert resp.status_code == status, resp.text  # type: ignore[attr-defined]
    body = resp.json()  # type: ignore[attr-defined]
    assert body["code"] == code
    assert set(body) == {"code", "message", "request_id"}
    assert "Traceback" not in resp.text  # type: ignore[attr-defined]


def test_unauthenticated_read_rejected(h: Harness) -> None:
    _assert_error(h.client.get("/api/v1/me"), 401, "unauthenticated")


def test_session_status_reports_unauthenticated(h: Harness) -> None:
    assert h.client.get("/api/v1/session").json() == {"authenticated": False, "expires_at": None}


def test_login_sets_httponly_strict_cookies(h: Harness) -> None:
    r = h.client.post("/api/v1/session", json={"secret": h.secret}, headers={"Origin": ORIGIN})
    assert r.status_code == 200
    cookies = r.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith(SESSION_COOKIE + "="))
    csrf_cookie = next(c for c in cookies if c.startswith(CSRF_COOKIE + "="))
    assert "HttpOnly" in session_cookie and "SameSite=strict" in session_cookie
    assert "HttpOnly" not in csrf_cookie and "SameSite=strict" in csrf_cookie
    assert h.client.get("/api/v1/me").json() == {"actor": "local-user"}


def test_wrong_secret_rejected_and_audited_without_secret(h: Harness) -> None:
    bad = "not-the-secret-" + "x" * 20
    r = h.client.post("/api/v1/session", json={"secret": bad}, headers={"Origin": ORIGIN})
    _assert_error(r, 401, "invalid_credentials")
    raw = h.settings.db_path.read_bytes() + (
        h.settings.db_path.with_name("aegis.sqlite-wal").read_bytes()
        if h.settings.db_path.with_name("aegis.sqlite-wal").exists()
        else b""
    )
    assert bad.encode() not in raw
    assert h.secret.encode() not in raw


@pytest.mark.parametrize("origin", [None, "http://evil.example", "http://127.0.0.1:9999", "null"])
def test_login_requires_allowed_origin(h: Harness, origin: str | None) -> None:
    headers = {} if origin is None else {"Origin": origin}
    r = h.client.post("/api/v1/session", json={"secret": h.secret}, headers=headers)
    _assert_error(r, 403, "bad_origin")


def test_change_without_csrf_rejected(h: Harness) -> None:
    h.login()
    _assert_error(
        h.client.delete("/api/v1/session", headers=h.write_headers(None)), 403, "csrf_failed"
    )


def test_change_with_wrong_csrf_rejected(h: Harness) -> None:
    h.login()
    r = h.client.delete("/api/v1/session", headers=h.write_headers("forged-token"))
    _assert_error(r, 403, "csrf_failed")


def test_csrf_from_other_session_rejected(h: Harness, tmp_path: Path) -> None:
    first = h.login()
    h.client.cookies.clear()
    h.login()
    h.client.cookies.set(CSRF_COOKIE, first)
    r = h.client.delete("/api/v1/session", headers=h.write_headers(first))
    _assert_error(r, 403, "csrf_failed")


def test_change_with_bad_origin_rejected_even_with_csrf(h: Harness) -> None:
    csrf = h.login()
    r = h.client.delete(
        "/api/v1/session", headers={"Origin": "http://evil.example", "X-CSRF-Token": csrf}
    )
    _assert_error(r, 403, "bad_origin")


def test_logout_with_csrf_revokes_session(h: Harness) -> None:
    csrf = h.login()
    assert h.client.delete("/api/v1/session", headers=h.write_headers(csrf)).status_code == 204
    _assert_error(h.client.get("/api/v1/me"), 401, "unauthenticated")


def test_stolen_cookie_after_logout_is_useless(h: Harness) -> None:
    csrf = h.login()
    token = h.client.cookies.get(SESSION_COOKIE)
    h.client.delete("/api/v1/session", headers=h.write_headers(csrf))
    h.client.cookies.set(SESSION_COOKIE, token or "")
    _assert_error(h.client.get("/api/v1/me"), 401, "unauthenticated")


def test_session_expires(h: Harness) -> None:
    h.login()
    h.clock.advance(hours=12)
    _assert_error(h.client.get("/api/v1/me"), 401, "unauthenticated")


@pytest.mark.parametrize(
    "host", ["evil.example", "evil.example:8765", "127.0.0.1:9999", "0.0.0.0:8765"]
)
def test_dns_rebinding_host_rejected(h: Harness, host: str) -> None:
    _assert_error(h.client.get("/api/v1/session", headers={"Host": host}), 400, "bad_host")


def test_non_loopback_client_rejected(tmp_path: Path) -> None:
    for harness in make_harness(tmp_path):
        remote = TestClient(harness.client.app, base_url=BASE_URL, client=("192.168.1.10", 50000))
        _assert_error(remote.get("/api/v1/session"), 403, "non_loopback")


def test_login_rate_limited(h: Harness) -> None:
    for _ in range(10):
        h.client.post("/api/v1/session", json={"secret": "wrong"}, headers={"Origin": ORIGIN})
    r = h.client.post("/api/v1/session", json={"secret": h.secret}, headers={"Origin": ORIGIN})
    _assert_error(r, 429, "rate_limited")
    h.clock.advance(minutes=6)
    assert (
        h.client.post(
            "/api/v1/session", json={"secret": h.secret}, headers={"Origin": ORIGIN}
        ).status_code
        == 200
    )


def test_validation_error_does_not_echo_input(h: Harness) -> None:
    probe = "SECRET-LOOKING-VALUE-123"
    r = h.client.post(
        "/api/v1/session", json={"secret": probe, "extra": probe}, headers={"Origin": ORIGIN}
    )
    _assert_error(r, 422, "validation_error")
    assert probe not in r.text


def test_logs_do_not_contain_secret(h: Harness, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    h.login()
    h.client.post(
        "/api/v1/session", json={"secret": "wrong-" + h.secret[:5]}, headers={"Origin": ORIGIN}
    )
    assert h.secret not in caplog.text


def test_security_headers_present(h: Harness) -> None:
    r = h.client.get("/api/v1/session")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-request-id"]


def test_docs_and_openapi_not_exposed(h: Harness) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert h.client.get(path).status_code == 404


def test_reset_secret_revokes_sessions(h: Harness) -> None:
    from aegis_api.auth import set_login_secret
    from aegis_api.db.engine import make_engine, make_session_factory

    h.login()
    engine = make_engine(h.settings.db_path)
    with make_session_factory(engine)() as db:
        set_login_secret(db, h.clock())
        db.commit()
    engine.dispose()
    _assert_error(h.client.get("/api/v1/me"), 401, "unauthenticated")


def test_unmigrated_db_refuses_to_start(tmp_path: Path) -> None:
    with pytest.raises(NotMigratedError):
        create_app(Settings(data_dir=tmp_path / "empty"))


def test_serve_binds_loopback_only(tmp_path: Path) -> None:
    opts = uvicorn_options(tmp_path)
    assert opts["host"] == BIND_HOST == "127.0.0.1"
    assert opts["proxy_headers"] is False
