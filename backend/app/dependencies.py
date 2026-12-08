"""FastAPI authentication and role-based access control (RBAC) dependencies."""

from __future__ import annotations

from typing import Callable, Iterable

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database.connection import get_db
from backend.app.database.models import User
from backend.app.middleware.security import decode_token, hash_password

bearer_scheme = HTTPBearer(auto_error=False)


def _get_or_create_default_operator(db: Session) -> User:
    user = db.query(User).filter(User.username == "operator").first()
    if user is None:
        user = db.query(User).order_by(User.id.asc()).first()
    if user is not None:
        return user

    operator = User(
        username="operator",
        email="operator@sentinelx.local",
        full_name="SOC Operator",
        password_hash=hash_password("SentinelX-Local-Operator-Only!"),
        role="ADMIN",
        is_active=True,
    )
    try:
        db.add(operator)
        db.commit()
        db.refresh(operator)
        return operator
    except IntegrityError:
        db.rollback()
        existing = db.query(User).order_by(User.id.asc()).first()
        if existing is not None:
            return existing
        raise


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        if not get_settings().AUTH_REQUIRED:
            return _get_or_create_default_operator(db)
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
    user = db.query(User).filter(User.id == int(user_id)).first() if user_id else None
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive or not found.")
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


require_admin = require_roles(["ADMIN"])
require_analyst_or_admin = require_roles(["ADMIN", "SECURITY_ANALYST"])
require_any_authenticated = require_roles(["ADMIN", "SECURITY_ANALYST", "VIEWER"])
