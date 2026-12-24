"""FastAPI authentication, session validation, and role-based access control (RBAC) dependencies."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

import jwt
from fastapi import Depends, HTTPException, Request, WebSocket, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database.connection import get_db
from backend.app.database.models import User, UserSession
from backend.app.middleware.security import decode_token, hash_password

bearer_scheme = HTTPBearer(auto_error=False)

ALL_ROLES = ("SUPER_ADMIN", "SECURITY_ADMIN", "SECURITY_ANALYST", "VIEWER")


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _validate_active_session(db: Session, user_id: int, session_id: Optional[str]) -> Optional[UserSession]:
    if not session_id:
        return None
    sess = (
        db.query(UserSession)
        .filter(UserSession.session_id == session_id, UserSession.user_id == user_id)
        .first()
    )
    if sess is None or sess.is_revoked:
        return None
    if _as_utc(sess.expires_at) <= datetime.now(timezone.utc):
        return None
    return sess


def _get_or_create_admin_user(db: Session) -> User:
    """Return the active SUPER_ADMIN user for direct-admin mode (creating one if DB is empty)."""
    admin = db.query(User).filter(User.role == "SUPER_ADMIN", User.is_active.is_(True)).first()
    if admin is not None:
        return admin
    import secrets

    admin = User(
        username="admin",
        email="admin@sentinelx.local",
        full_name="SentinelX Administrator",
        password_hash=hash_password(secrets.token_hex(24)),
        role="SUPER_ADMIN",
        is_active=True,
        is_verified=True,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)
    return admin


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        if not get_settings().AUTH_REQUIRED:
            return _get_or_create_admin_user(db)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required.",
        )
    try:
        payload = decode_token(credentials.credentials)
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token.") from exc

    if payload.get("type") != "access":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token type.")

    user_id = payload.get("sub")
    session_id = payload.get("sid")
    user = db.query(User).filter(User.id == int(user_id)).first() if user_id else None
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive or not found.")

    sess = _validate_active_session(db, user.id, session_id)
    if sess is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or revoked.")

    sess.last_activity_at = datetime.now(timezone.utc)
    db.commit()
    request.state.session_id = session_id
    request.state.session_db_id = sess.id
    return user


def require_roles(allowed_roles: Iterable[str]) -> Callable[[User], User]:
    allowed = {r.upper() for r in allowed_roles}

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role.upper() not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role: {sorted(allowed)}",
            )
        return current_user

    return _checker


require_super_admin = require_roles(["SUPER_ADMIN"])
require_admin = require_super_admin
require_security_admin = require_roles(["SUPER_ADMIN", "SECURITY_ADMIN"])
require_analyst_or_admin = require_roles(["SUPER_ADMIN", "SECURITY_ADMIN", "SECURITY_ANALYST"])
require_any_authenticated = require_roles(["SUPER_ADMIN", "SECURITY_ADMIN", "SECURITY_ANALYST", "VIEWER"])


def authenticate_websocket(websocket: WebSocket, db: Session) -> Optional[User]:
    """Authenticate a WebSocket connection via ?token=... or Authorization header."""
    token = websocket.query_params.get("token")
    if not token:
        auth_header = websocket.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
    if not token:
        if not get_settings().AUTH_REQUIRED:
            return _get_or_create_admin_user(db)
        return None

    try:
        payload = decode_token(token)
    except jwt.InvalidTokenError:
        return None

    if payload.get("type") != "access":
        return None
    user_id = payload.get("sub")
    if not user_id:
        return None
    user = db.query(User).filter(User.id == int(user_id)).first()
    if user is None or not user.is_active:
        return None

    sess = _validate_active_session(db, user.id, payload.get("sid"))
    if sess is None:
        return None
    return user
