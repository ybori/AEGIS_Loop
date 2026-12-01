"""ログイン・ログアウト（/api/v1/session）。"""

from __future__ import annotations

import contextlib
import threading
from collections import deque
from datetime import datetime

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from aegis_core.states import AuditOutcome

from ..auth import (
    ACTOR,
    CSRF_COOKIE,
    SESSION_COOKIE,
    create_session,
    find_session,
    verify_login_secret,
)
from ..db.audit import record_audit
from ..deps import DB, CurrentSession, Now
from ..errors import ApiError
from ..settings import Settings

router = APIRouter(prefix="/api/v1/session", tags=["session"])


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    secret: str = Field(min_length=1, max_length=256)


class SessionState(BaseModel):
    authenticated: bool
    expires_at: datetime | None = None


class LoginResult(BaseModel):
    authenticated: bool
    expires_at: datetime
    csrf_token: str


_LOGIN_LOCK = threading.Lock()


def _failures(request: Request) -> deque[datetime]:
    q: deque[datetime] = request.app.state.login_failures
    return q


@router.get("", response_model=SessionState)
def get_session(request: Request, db: DB, now: Now) -> SessionState:
    s = find_session(db, request.cookies.get(SESSION_COOKIE), now)
    if s is None:
        return SessionState(authenticated=False)
    return SessionState(authenticated=True, expires_at=s.expires_at)


@router.post("", response_model=LoginResult)
def login(
    body: LoginRequest, request: Request, response: Response, db: DB, now: Now
) -> LoginResult:
    settings: Settings = request.app.state.settings
    failures = _failures(request)
    # 失敗枠の確認と予約を排他で行う。照合（scrypt）は時間がかかるため、確認と記録の間に
    # 並列で照合が走ると上限を超えて試行できた（レッドチーム: 60 並列で 13 回照合）。
    with _LOGIN_LOCK:
        while failures and now - failures[0] > settings.login_failure_window:
            failures.popleft()
        limited = len(failures) >= settings.login_max_failures
        if not limited:
            failures.append(now)  # 照合前に 1 枠予約し、成功したら返す
    if limited:
        record_audit(
            db,
            actor="anonymous",
            action="auth.login",
            entity_type="session",
            entity_id=None,
            outcome=AuditOutcome.DENIED,
            at=now,
            metadata={"reason": "rate_limited"},
        )
        db.commit()
        raise ApiError(429, "rate_limited", "too many failed attempts; try again later")
    if not verify_login_secret(db, body.secret):
        record_audit(
            db,
            actor="anonymous",
            action="auth.login",
            entity_type="session",
            entity_id=None,
            outcome=AuditOutcome.DENIED,
            at=now,
            metadata={"reason": "invalid_credentials"},
        )
        db.commit()
        raise ApiError(401, "invalid_credentials", "invalid login secret")
    with _LOGIN_LOCK, contextlib.suppress(ValueError):  # 窓から外れて除かれていれば無視
        failures.remove(now)
    issued = create_session(db, now, now + settings.session_ttl)
    record_audit(
        db,
        actor=ACTOR,
        action="auth.login",
        entity_type="session",
        entity_id=issued.session_id,
        outcome=AuditOutcome.SUCCESS,
        at=now,
    )
    db.commit()
    max_age = int(settings.session_ttl.total_seconds())
    response.set_cookie(
        SESSION_COOKIE,
        issued.token,
        max_age=max_age,
        path="/",
        httponly=True,
        samesite="strict",
        secure=False,
    )
    # CSRF トークンは画面の JavaScript が読んでヘッダーに載せるため HttpOnly にしない
    response.set_cookie(
        CSRF_COOKIE,
        issued.csrf_token,
        max_age=max_age,
        path="/",
        httponly=False,
        samesite="strict",
        secure=False,
    )
    return LoginResult(
        authenticated=True, expires_at=issued.expires_at, csrf_token=issued.csrf_token
    )


@router.delete("", status_code=204)
def logout(session: CurrentSession, response: Response, db: DB, now: Now) -> Response:
    session.revoked_at = now
    record_audit(
        db,
        actor=session.actor,
        action="auth.logout",
        entity_type="session",
        entity_id=str(session.id),
        outcome=AuditOutcome.SUCCESS,
        at=now,
    )
    db.commit()
    response.status_code = 204
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    return response
