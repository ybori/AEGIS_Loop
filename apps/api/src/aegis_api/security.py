"""管理 API の入口の守り（AL-005 / NFR02, T19）。

全リクエスト:
- 接続元がループバック以外なら拒否（バインド設定の誤りに対する多重防御）
- Host ヘッダーが許可一覧（localhost 系 + 既定ポート）以外なら拒否（DNS リバインディング対策）
- 画面の中継（Next.js の rewrite）は Host を API の宛先に書き換え、元の Host を X-Forwarded-Host に
  入れて送る（AL-060 で実測）。X-Forwarded-Host があれば全ての値を Host と同じ許可一覧で検査し、
  空・不一致なら拒否する。付いていない直接の要求は従来どおり Host だけを検査する
- 検査できない転送ヘッダー（RFC 7239 の Forwarded）が付いた要求は拒否する（AL-060）
変更操作（POST/PUT/PATCH/DELETE）:
- Origin ヘッダーが許可一覧に一致しなければ拒否（欠落・複数も拒否）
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


def _header_values(request: Request, name: str) -> list[str] | None:
    """同名ヘッダーを全て集め、カンマで分けた各値を返す。ヘッダーが無ければ None。

    空の値も残す（「付いているが空」を許可扱いにしないため）。
    """
    raw = request.headers.getlist(name)
    if not raw:
        return None
    return [p.strip().lower() for h in raw for p in h.split(",")]


def _single_allowed_origin(request: Request, allowed_origins: frozenset[str]) -> bool:
    """Origin がちょうど 1 つ付き、許可一覧に一致するか（AL-116 / G2-F12）。

    同名ヘッダーが複数あると先頭の値だけが読まれていた。ブラウザーは複数付けないため、
    複数あれば値に依らず拒否する。
    """
    origins = request.headers.getlist("origin")
    return len(origins) == 1 and origins[0] in allowed_origins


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
        # 中継経由の要求の元の Host（AL-060）。中継は利用者が送った値を元の Host で上書きする。
        # 直接 API に送られた値も、許可一覧に入っていなければ拒否側にしか働かない。
        forwarded_hosts = _header_values(request, "x-forwarded-host")
        if client not in LOOPBACK_CLIENTS or any(f not in LOOPBACK_CLIENTS for f in forwarded):
            response = error_response(request, 403, "non_loopback", "local access only")
        elif request.headers.get("host", "").lower() not in allowed_hosts or (
            forwarded_hosts is not None and any(h not in allowed_hosts for h in forwarded_hosts)
        ):
            response = error_response(request, 400, "bad_host", "unexpected host header")
        elif "forwarded" in request.headers:
            # 中継（Next.js）も API もこのヘッダーを付けず、値を確かめる手段も無い（AL-060）
            response = error_response(
                request, 400, "untrusted_forwarding", "forwarding header not accepted"
            )
        elif request.method in UNSAFE_METHODS and not _single_allowed_origin(
            request, allowed_origins
        ):
            response = error_response(request, 403, "bad_origin", "origin not allowed")
        else:
            response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        response.headers["X-Request-ID"] = request.state.request_id
        return response
