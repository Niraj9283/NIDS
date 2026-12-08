"""Authentication, registration, JWT refresh, and admin user management routes."""

from __future__ import annotations

from datetime import datetime, timezone

import jwt
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import models, repositories, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import get_current_user, require_admin
from backend.app.middleware.security import (
    create_token,
    decode_token,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=schemas.TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: schemas.UserRegisterRequest, db: Session = Depends(get_db)):
    normalized_email = str(payload.email).strip().lower()
    normalized_username = payload.username.strip()
    existing = (
        db.query(models.User)
        .filter(
            (models.User.username == normalized_username)
            | (func.lower(models.User.email) == normalized_email)
        )
        .first()
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already registered.",
        )

    # First registered user in a fresh database is granted ADMIN so system isn't locked out;
    # all subsequent self-registrations receive VIEWER role.
    user_count = db.query(models.User).count()
    assigned_role = "ADMIN" if user_count == 0 else "VIEWER"

    user = models.User(
        username=normalized_username,
        email=normalized_email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=assigned_role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    repositories.log_system_event(
        db, "INFO", "AUTH", f"User registered: {user.username} (role={user.role})", actor_user_id=user.id
    )

    settings = get_settings()
    return schemas.TokenResponse(
        access_token=create_token(str(user.id), user.role, "access"),
        refresh_token=create_token(str(user.id), user.role, "refresh"),
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=schemas.UserResponse.model_validate(user),
    )


@router.post("/login", response_model=schemas.TokenResponse)
def login(payload: schemas.UserLoginRequest, db: Session = Depends(get_db)):
    user = None
    if payload.email:
        normalized_email = str(payload.email).strip().lower()
        user = db.query(models.User).filter(func.lower(models.User.email) == normalized_email).first()
    elif payload.username:
        ident = payload.username.strip()
        user = (
            db.query(models.User)
            .filter(
                (models.User.username == ident)
                | (func.lower(models.User.email) == ident.lower())
            )
            .first()
        )
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    settings = get_settings()
    return schemas.TokenResponse(
        access_token=create_token(str(user.id), user.role, "access"),
        refresh_token=create_token(str(user.id), user.role, "refresh"),
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=schemas.UserResponse.model_validate(user),
    )


@router.post("/logout")
def logout(current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    repositories.log_system_event(
        db, "INFO", "AUTH", f"User logged out: {current_user.username}", actor_user_id=current_user.id
    )
    return {"message": "Logged out successfully."}


@router.get("/me", response_model=schemas.UserResponse)
def me(current_user: models.User = Depends(get_current_user)):
    return schemas.UserResponse.model_validate(current_user)


@router.post("/refresh", response_model=schemas.TokenResponse)
def refresh_token(payload: schemas.RefreshTokenRequest, db: Session = Depends(get_db)):
    try:
        claims = decode_token(payload.refresh_token)
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token.") from exc

    if claims.get("type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token type.")

    user = db.query(models.User).filter(models.User.id == int(claims["sub"])).first()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive.")

    settings = get_settings()
    return schemas.TokenResponse(
        access_token=create_token(str(user.id), user.role, "access"),
        refresh_token=create_token(str(user.id), user.role, "refresh"),
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=schemas.UserResponse.model_validate(user),
    )


@router.get("/users", response_model=list[schemas.UserResponse])
def list_users(_admin: models.User = Depends(require_admin), db: Session = Depends(get_db)):
    users = db.query(models.User).order_by(models.User.id.asc()).all()
    return [schemas.UserResponse.model_validate(u) for u in users]


@router.patch("/users/{user_id}", response_model=schemas.UserResponse)
def update_user_role(
    user_id: int,
    payload: schemas.UserRoleUpdateRequest,
    admin: models.User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
    db.commit()
    db.refresh(user)
    repositories.log_system_event(
        db, "INFO", "RBAC", f"Admin {admin.username} updated user {user.username} role={user.role}", actor_user_id=admin.id
    )
    return schemas.UserResponse.model_validate(user)
