"""FastAPI の依存関係: DB セッション、時刻、認証済みセッション。"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.orm import Session, sessionmaker

from .auth import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE, csrf_matches, find_session
from .clock import Clock
from .db.models import AuthSession
from .errors import ApiError
from .security import UNSAFE_METHODS


def get_db(request: Request) -> Iterator[Session]:
    factory: sessionmaker[Session] = request.app.state.session_factory
    with factory() as db:
        yield db


def get_now(request: Request) -> datetime:
    clock: Clock = request.app.state.clock
    return clock()


DB = Annotated[Session, Depends(get_db)]
Now = Annotated[datetime, Depends(get_now)]


def require_session(request: Request, db: DB, now: Now) -> AuthSession:
    """認証済みセッションを要求する。変更操作では CSRF トークンも検証する。"""

    session = find_session(db, request.cookies.get(SESSION_COOKIE), now)
    if session is None:
        raise ApiError(401, "unauthenticated", "login required")
    if request.method in UNSAFE_METHODS and not csrf_matches(
        session, request.headers.get(CSRF_HEADER), request.cookies.get(CSRF_COOKIE)
    ):
        raise ApiError(403, "csrf_failed", "csrf token missing or invalid")
    return session


CurrentSession = Annotated[AuthSession, Depends(require_session)]
