"""週刊まとめ出力（AL-033 / FR18）。GET /digest?format=json|markdown。"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from ..deps import DB, CurrentSession, Now
from ..digest import build_weekly_digest
from ..digest import render_markdown as render_digest_md

router = APIRouter(prefix="/api/v1", tags=["digest"])


@router.get("/digest", response_model=None)
def get_digest(
    request: Request,
    session: CurrentSession,
    db: DB,
    now: Now,
    format: Literal["json", "markdown"] = "json",
    days: int = 7,
) -> JSONResponse | PlainTextResponse:
    days = max(1, min(days, 90))
    digest = build_weekly_digest(db, now=now, lib=request.app.state.explanations, days=days)
    if format == "markdown":
        return PlainTextResponse(
            render_digest_md(digest), media_type="text/markdown; charset=utf-8"
        )
    return JSONResponse(content=digest.to_dict())
