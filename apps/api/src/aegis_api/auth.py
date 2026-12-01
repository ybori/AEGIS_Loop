"""ローカル単一利用者の認証（AL-005 / NFR02, T19）。

- ログイン秘密は `aegis init` で生成して一度だけ表示し、scrypt ハッシュのみ保存する。
- セッションは HttpOnly・SameSite=Strict の Cookie。CSRF トークンは別 Cookie で配り、
  変更操作ではヘッダー X-CSRF-Token との一致とセッションへの紐付けを確認する。
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db.models import AuthSession, LocalCredential

ACTOR = "local-user"
SESSION_COOKIE = "aegis_session"
CSRF_COOKIE = "aegis_csrf"
CSRF_HEADER = "x-csrf-token"
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _scrypt(secret: str, salt_hex: str) -> str:
    return hashlib.scrypt(secret.encode("utf-8"), salt=bytes.fromhex(salt_hex), **_SCRYPT).hex()


def set_login_secret(db: Session, now: datetime) -> str:
    """ログイン秘密を生成（既存は置換し、全セッションを失効）。平文は戻り値でのみ返す。"""

    secret = secrets.token_urlsafe(32)
    salt = secrets.token_hex(16)
    cred = db.get(LocalCredential, 1)
    if cred is None:
        db.add(LocalCredential(id=1, salt=salt, secret_hash=_scrypt(secret, salt), created_at=now))
    else:
        cred.salt = salt
        cred.secret_hash = _scrypt(secret, salt)
        cred.created_at = now
    for s in db.scalars(select(AuthSession).where(AuthSession.revoked_at.is_(None))):
        s.revoked_at = now
    return secret


def verify_login_secret(db: Session, secret: str) -> bool:
    cred = db.get(LocalCredential, 1)
    if cred is None or not secret or len(secret) > 256:
        return False
    return hmac.compare_digest(_scrypt(secret, cred.salt), cred.secret_hash)


@dataclass(frozen=True)
class IssuedSession:
    session_id: str
    token: str
    csrf_token: str
    expires_at: datetime


def create_session(db: Session, now: datetime, expires_at: datetime) -> IssuedSession:
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    row = AuthSession(
        actor=ACTOR,
        token_hash=_sha256(token),
        csrf_hash=_sha256(csrf),
        created_at=now,
        expires_at=expires_at,
    )
    db.add(row)
    db.flush()
    return IssuedSession(str(row.id), token, csrf, expires_at)


def find_session(db: Session, token: str | None, now: datetime) -> AuthSession | None:
    if not token or len(token) > 256:
        return None
    row = db.scalar(select(AuthSession).where(AuthSession.token_hash == _sha256(token)))
    if row is None or row.revoked_at is not None or row.expires_at <= now:
        return None
    return row


def csrf_matches(session: AuthSession, header: str | None, cookie: str | None) -> bool:
    if not header or not cookie or len(header) > 256:
        return False
    if not hmac.compare_digest(header, cookie):
        return False
    return hmac.compare_digest(_sha256(header), session.csrf_hash)
