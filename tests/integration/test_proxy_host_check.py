"""AL-060 / NFR02, T19: 画面の中継（Next.js の rewrite）経由でも元の Host を許可一覧で検査する。

中継は Host を API の宛先（127.0.0.1:<api_port>）に書き換え、元の Host を
X-Forwarded-Host に入れる（利用者が送った値は上書き）。X-Forwarded-For は、画面の proxy.ts が
動くときだけ Next.js が接続元を入れる（利用者の値があればそのまま）。利用者の値は画面側の
redirects で締め出す。Forwarded はそのまま通る（Next.js 16.4.6 で実測。
docs/evidence/AL-060-proxy-host-check.md）。ここでは中継が API に届ける要求を再現して
API 側の検査を試験する（中継そのものを起動した確認は証跡に手順と結果を残した）。
"""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aegis_api.auth import SESSION_COOKIE
from tests.api_support import BASE_URL, ORIGIN, Harness, make_harness

pytestmark = pytest.mark.safety

# 中継が API に送る Host（AEGIS_API_PORT の既定 8765）。元の Host は X-Forwarded-Host に入る
PROXIED_HOST = "127.0.0.1:8765"


@pytest.fixture
def h(tmp_path: Path) -> Iterator[Harness]:
    yield from make_harness(tmp_path)


def _proxied(browser_host: str, **extra: str) -> dict[str, str]:
    return {"Host": PROXIED_HOST, "X-Forwarded-Host": browser_host, **extra}


def _assert_error(r: object, status: int, code: str) -> None:
    resp = r  # httpx.Response
    assert resp.status_code == status, resp.text  # type: ignore[attr-defined]
    body = resp.json()  # type: ignore[attr-defined]
    assert body["code"] == code
    assert set(body) == {"code", "message", "request_id"}


# --- 中継経由の DNS リバインディング（元の Host が許可一覧に無い）は拒否 ---


@pytest.mark.parametrize(
    "browser_host",
    [
        "evil.example",
        "evil.example:3000",
        "127.0.0.1:3000.evil.example",
        "127.0.0.1:9999",
        "127.0.0.2:3000",
        "0.0.0.0:3000",
        "localhost:80",
        "localhost.:3000",
        "",  # Host なしの HTTP/1.0 要求で中継が付ける値（実測）
        "127.0.0.1:3000, evil.example",
        "evil.example, 127.0.0.1:3000",
        "127.0.0.1:3000,",
    ],
)
def test_proxied_foreign_host_rejected(h: Harness, browser_host: str) -> None:
    h.login()
    _assert_error(h.client.get("/api/v1/me", headers=_proxied(browser_host)), 400, "bad_host")


def test_any_of_repeated_forwarded_host_headers_checked(h: Harness) -> None:
    h.login()
    r = h.client.get(
        "/api/v1/me",
        headers=[
            ("Host", PROXIED_HOST),
            ("X-Forwarded-Host", "127.0.0.1:3000"),
            ("X-Forwarded-Host", "evil.example:3000"),
        ],
    )
    _assert_error(r, 400, "bad_host")


def test_proxied_rebinding_login_rejected_before_origin_check(h: Harness) -> None:
    # 攻撃ページが Origin を許可値に見せかけても（中継は Origin を書き換えない）、
    # 元の Host の検査で止まる
    r = h.client.post(
        "/api/v1/session",
        json={"secret": h.secret},
        headers=_proxied("evil.example:3000", Origin=ORIGIN),
    )
    _assert_error(r, 400, "bad_host")
    assert not any(c.startswith(SESSION_COOKIE) for c in r.headers.get_list("set-cookie"))


def test_proxied_rebinding_write_rejected_with_valid_csrf(h: Harness) -> None:
    csrf = h.login()
    r = h.client.delete(
        "/api/v1/session", headers=_proxied("evil.example:3000", **h.write_headers(csrf))
    )
    _assert_error(r, 400, "bad_host")
    assert h.client.get("/api/v1/me").status_code == 200  # セッションは残っている


# --- 許可一覧のループバックの Host なら、中継経由の通常操作はこれまでどおり ---


@pytest.mark.parametrize(
    "browser_host",
    ["127.0.0.1:3000", "localhost:3000", "[::1]:3000", "LOCALHOST:3000", "127.0.0.1:8765"],
)
def test_proxied_loopback_host_allowed(h: Harness, browser_host: str) -> None:
    h.login()
    r = h.client.get("/api/v1/me", headers=_proxied(browser_host))
    assert r.status_code == 200, r.text


def test_proxied_login_and_write_flow_works(h: Harness) -> None:
    r = h.client.post(
        "/api/v1/session",
        json={"secret": h.secret},
        headers=_proxied("127.0.0.1:3000", Origin=ORIGIN),
    )
    assert r.status_code == 200, r.text
    csrf = h.client.cookies.get("aegis_csrf")
    assert csrf
    assert h.client.get("/api/v1/me", headers=_proxied("127.0.0.1:3000")).status_code == 200
    r = h.client.delete(
        "/api/v1/session", headers=_proxied("127.0.0.1:3000", **h.write_headers(csrf))
    )
    assert r.status_code in (200, 204), r.text


def test_proxied_origin_and_csrf_checks_still_apply(h: Harness) -> None:
    csrf = h.login()
    # 元の Host が正しくても、Origin が違えば拒否（中継経由でも Origin 検査は緩めない）
    r = h.client.delete(
        "/api/v1/session",
        headers=_proxied(
            "127.0.0.1:3000", Origin="http://evil.example:3000", **{"X-CSRF-Token": csrf}
        ),
    )
    _assert_error(r, 403, "bad_origin")
    # CSRF トークンなしも拒否
    r = h.client.delete("/api/v1/session", headers=_proxied("127.0.0.1:3000", Origin=ORIGIN))
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


# --- 利用者が送った転送元ヘッダーで検査をすり抜けられない ---


@pytest.mark.parametrize("xff", ["127.0.0.1", "::1", "127.0.0.1, ::1"])
def test_forged_loopback_forwarded_for_does_not_bypass_host_check(h: Harness, xff: str) -> None:
    h.login()
    r = h.client.get(
        "/api/v1/me", headers=_proxied("evil.example:3000", **{"X-Forwarded-For": xff})
    )
    _assert_error(r, 400, "bad_host")
    # 直接の要求の Host 偽装も同じ（X-Forwarded-For は拒否側にしか働かない）
    r = h.client.get("/api/v1/me", headers={"Host": "evil.example", "X-Forwarded-For": xff})
    _assert_error(r, 400, "bad_host")


def test_forged_forwarded_host_does_not_bypass_direct_host_check(h: Harness) -> None:
    # 直接 API に届いた要求で、Host が外部名なら X-Forwarded-Host を許可値にしても拒否
    h.login()
    r = h.client.get(
        "/api/v1/me", headers={"Host": "evil.example:8765", "X-Forwarded-Host": "127.0.0.1:3000"}
    )
    _assert_error(r, 400, "bad_host")


def test_non_loopback_client_rejected_even_with_forged_forwarding(h: Harness) -> None:
    with TestClient(h.client.app, base_url=BASE_URL, client=("192.0.2.10", 40000)) as remote:  # type: ignore[arg-type]
        r = remote.get(
            "/api/v1/session",
            headers=_proxied("127.0.0.1:3000", **{"X-Forwarded-For": "127.0.0.1"}),
        )
    _assert_error(r, 403, "non_loopback")


@pytest.mark.parametrize(
    "forwarded",
    [
        "for=127.0.0.1",
        "host=127.0.0.1:3000",
        "for=127.0.0.1;host=127.0.0.1:3000;proto=http",
        "for=203.0.113.5;host=evil.example",
        "",
    ],
)
def test_untrusted_forwarded_header_rejected(h: Harness, forwarded: str) -> None:
    # RFC 7239 の Forwarded は中継も API も付けず、確かめる手段が無いので受け付けない
    h.login()
    for headers in ({"Forwarded": forwarded}, _proxied("127.0.0.1:3000", Forwarded=forwarded)):
        _assert_error(h.client.get("/api/v1/me", headers=headers), 400, "untrusted_forwarding")


def test_proxied_forwarded_for_non_loopback_still_rejected(h: Harness) -> None:
    # AL-046 の多重防御（転送元がループバック以外なら拒否）は中継経由でも残る
    r = h.client.get(
        "/api/v1/me", headers=_proxied("127.0.0.1:3000", **{"X-Forwarded-For": "203.0.113.5"})
    )
    _assert_error(r, 403, "non_loopback")


# --- 中継を通らない直接の要求は従来どおり ---


def test_direct_request_without_forwarding_headers_unchanged(h: Harness) -> None:
    assert h.client.get("/api/v1/session").status_code == 200
    csrf = h.login()
    assert h.client.get("/api/v1/me").json() == {"actor": "local-user"}
    for host in ("127.0.0.1:8765", "localhost:8765", "[::1]:8765", "127.0.0.1:3000"):
        assert h.client.get("/api/v1/me", headers={"Host": host}).status_code == 200, host
    _assert_error(h.client.get("/api/v1/me", headers={"Host": "evil.example"}), 400, "bad_host")
    r = h.client.delete("/api/v1/session", headers=h.write_headers(csrf))
    assert r.status_code in (200, 204), r.text


# --- 実測した中継の要求の形（proxy.ts あり、next start）をそのまま再現 ---


def _measured(xff: str) -> dict[str, str]:
    return _proxied(
        "127.0.0.1:3000",
        **{"X-Forwarded-Port": "3000", "X-Forwarded-Proto": "http", "X-Forwarded-For": xff},
    )


def test_measured_proxy_request_from_loopback_allowed(h: Harness) -> None:
    h.login()
    assert h.client.get("/api/v1/me", headers=_measured("127.0.0.1")).status_code == 200


@pytest.mark.parametrize("xff", ["127.0.0.2", "192.0.2.10", "::ffff:127.0.0.1"])
def test_measured_proxy_request_from_non_loopback_rejected(h: Harness, xff: str) -> None:
    # 画面が誤ってループバック以外に公開された場合、Next.js が入れた接続元で拒否する
    h.login()
    _assert_error(h.client.get("/api/v1/me", headers=_measured(xff)), 403, "non_loopback")
