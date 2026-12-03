"""レポート出力（AL-018 / FR15, FR17）。GET /runs/{id}/report?format=json|markdown。"""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from ..deps import DB, CurrentSession, Now
from ..errors import ApiError
from ..reporting import build_report, render_markdown

router = APIRouter(prefix="/api/v1", tags=["reports"])


@router.get("/runs/{run_id}/report", response_model=None)
def get_report(
    run_id: uuid.UUID,
    request: Request,
    session: CurrentSession,
    db: DB,
    now: Now,
    format: Literal["json", "markdown"] = "json",
) -> JSONResponse | PlainTextResponse:
    try:
        report = build_report(db, run_id=run_id, lib=request.app.state.explanations, now=now)
    except KeyError as e:
        raise ApiError(404, "not_found", "run not found") from e
    if format == "markdown":
        return PlainTextResponse(render_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(content=report.to_safe_dict())  # 識別子以外を再マスク（AL-118）
