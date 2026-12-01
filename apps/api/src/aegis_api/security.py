"""管理 API の入口の守り（AL-005 / NFR02, T19）。

全リクエスト:
- 接続元がループバック以外なら拒否（バインド設定の誤りに対する多重防御）
- Host ヘッダーが許可一覧（localhost 系 + 既定ポート）以外なら拒否（DNS リバインディング対策）
変更操作（POST/PUT/PATCH/DELETE）:
- Origin ヘッダーが許可一覧に一致しなければ拒否（欠落も拒否）
応答:
- キャッシュ禁止・MIME 推測禁止・リファラー送信なし・API 用の厳格な CSP
"""

from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response

from .errors import error_response
from .settings import Settings

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
LOOPBACK_CLIENTS = frozenset({"127.0.0.1", "::1"})

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def install_security_middleware(app: FastAPI, settings: Settings) -> None:
    allowed_hosts = settings.allowed_hosts
    allowed_origins = settings.allowed_origins

    @app.middleware("http")
    async def _guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request.state.request_id = secrets.token_hex(8)
        client = request.client.host if request.client else None
        response: Response
        # 画面サーバー（Next.js）の中継（AL-046）を経由しても、
        # 元の接続元がループバックでなければ拒否する。
        # 中継が誤って外部向けに公開された場合の多重防御。偽装されても拒否側にしか働かない。
        forwarded = [
            p.strip()
            for h in request.headers.getlist("x-forwarded-for")
            for p in h.split(",")
            if p.strip()
        ]
        if client not in LOOPBACK_CLIENTS or any(f not in LOOPBACK_CLIENTS for f in forwarded):
            response = error_response(request, 403, "non_loopback", "local access only")
        elif request.headers.get("host", "").lower() not in allowed_hosts:
            response = error_response(request, 400, "bad_host", "unexpected host header")
        elif request.method in UNSAFE_METHODS and (
            request.headers.get("origin", "") not in allowed_origins
        ):
            response = error_response(request, 403, "bad_origin", "origin not allowed")
        else:
            response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        response.headers["X-Request-ID"] = request.state.request_id
        return response
