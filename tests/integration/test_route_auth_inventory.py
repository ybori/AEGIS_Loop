"""AL-116（G2-F11, G2-F12）/ T19: 全ての変更操作の経路が認証と CSRF を要求する。

従来の試験は一部の経路の見本だけを確かめていた。ここではアプリに組み込まれた全経路を列挙し、
変更操作（POST/PUT/PATCH/DELETE）ごとに、セッション無しは 401、セッションはあるが CSRF
トークンが無ければ 403 になることを確かめる（例外はログインだけ）。今後 CurrentSession を
付け忘れた経路が加わると、この試験が失敗する。
"""

import re
import uuid
from collections.abc import Iterable, Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute

from aegis_api.security import UNSAFE_METHODS
from tests.api_support import ORIGIN, Harness, make_harness

pytestmark = pytest.mark.safety

# 認証前に呼ぶ必要がある経路（ログイン）。ここへの追加はレビューで理由を確かめること
UNAUTHENTICATED = frozenset({("POST", "/api/v1/session")})
_PARAM = re.compile(r"\{[^}]+\}")


@pytest.fixture
def h(tmp_path: Path) -> Iterator[Harness]:
    allowed = tmp_path / "work"
    allowed.mkdir()
    yield from make_harness(
        tmp_path, allowed_roots=(allowed,), accept_static_container_boundary=True
    )


def _walk(routes: Iterable[object], prefix: str = "") -> Iterator[tuple[str, str]]:
    """組み込まれた全経路の (メソッド, パス)。

    FastAPI 0.165 は include_router した経路を内部の入れ物（original_router / include_context）で
    包むため、それも辿る。知らない種類の経路があれば失敗させる（検査不能を合格にしない）。
    """

    for route in routes:
        if isinstance(route, APIRoute):
            for method in route.methods:
                yield method, prefix + route.path
        elif hasattr(route, "original_router"):
            context = getattr(route, "include_context", None)
            child = prefix + str(getattr(context, "prefix", ""))
            yield from _walk(route.original_router.routes, child)
        else:
            raise AssertionError(f"unknown route type: {type(route).__name__}")


def _all_routes(h: Harness) -> set[tuple[str, str]]:
    app = h.client.app
    assert isinstance(app, FastAPI)
    found = set(_walk(app.routes))
    # 辿り方の取りこぼしが無いこと: 公開しない OpenAPI 定義（openapi_url=None）とも照合する
    documented = {
        (method.upper(), path) for path, ops in app.openapi()["paths"].items() for method in ops
    }
    assert documented <= found
    return found


def _unsafe_routes(h: Harness) -> list[tuple[str, str]]:
    return sorted((m, p) for m, p in _all_routes(h) if m in UNSAFE_METHODS)


def _url(path: str) -> str:
    # パス引数は全て未登録の UUID（認証より先に存在確認へ進まないことも併せて確かめる）
    return _PARAM.sub(lambda _m: str(uuid.uuid4()), path)


def test_inventory_is_not_empty_and_login_is_the_only_exception(h: Harness) -> None:
    routes = _unsafe_routes(h)
    assert len(routes) >= 15
    assert set(routes) >= UNAUTHENTICATED


def test_every_unsafe_route_requires_session_then_csrf(h: Harness) -> None:
    routes = [r for r in _unsafe_routes(h) if r not in UNAUTHENTICATED]
    no_session: dict[tuple[str, str], tuple[int, str]] = {}
    for method, path in routes:
        r = h.client.request(method, _url(path), headers={"Origin": ORIGIN})
        no_session[(method, path)] = (r.status_code, r.json().get("code"))
    assert {k: v for k, v in no_session.items() if v != (401, "unauthenticated")} == {}

    h.login()
    no_csrf: dict[tuple[str, str], tuple[int, str]] = {}
    for method, path in routes:
        r = h.client.request(method, _url(path), headers={"Origin": ORIGIN})
        no_csrf[(method, path)] = (r.status_code, r.json().get("code"))
    assert {k: v for k, v in no_csrf.items() if v != (403, "csrf_failed")} == {}


@pytest.mark.parametrize(
    "origins",
    [
        [ORIGIN, "http://evil.example"],
        ["http://evil.example", ORIGIN],
        [ORIGIN, ORIGIN],
    ],
)
def test_duplicate_origin_headers_rejected(h: Harness, origins: list[str]) -> None:
    """G2-F12: Origin が複数付いた変更要求は、先頭の値に依らず拒否する。"""

    csrf = h.login()
    headers = [("Origin", o) for o in origins] + [("X-CSRF-Token", csrf)]
    r = h.client.request("DELETE", "/api/v1/session", headers=headers)
    assert r.status_code == 403 and r.json()["code"] == "bad_origin"
    # 拒否された要求ではログアウトしていない
    assert h.client.get("/api/v1/me").status_code == 200


def test_single_allowed_origin_still_accepted(h: Harness) -> None:
    csrf = h.login()
    r = h.client.request("DELETE", "/api/v1/session", headers=h.write_headers(csrf))
    assert r.status_code == 204
