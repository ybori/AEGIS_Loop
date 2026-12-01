"""認証確認用（GET /api/v1/me）。"""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

from ..deps import CurrentSession

router = APIRouter(prefix="/api/v1", tags=["me"])


class Me(BaseModel):
    actor: str


@router.get("/me", response_model=Me)
def me(session: CurrentSession) -> Me:
    return Me(actor=session.actor)
