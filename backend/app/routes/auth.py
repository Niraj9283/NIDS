"""Complete authentication lifecycle, session management, token rotation, and RBAC user management routes."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import models, repositories, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import get_current_user, require_super_admin
from backend.app.middleware.security import (
    REFRESH_COOKIE_NAME,
    clear_auth_cookies,
    create_token,
    decode_token,
    generate_opaque_token,
    hash_password,
    hash_token,
    set_auth_cookies,
    verify_csrf_for_cookie_auth,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _issue_session_and_tokens(
    db: Session,
    user: models.User,
    request: Request,
    response: Response,
) -> schemas.TokenResponse:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    session_uuid = uuid.uuid4().hex
    refresh_expires = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    session_rec = models.UserSession(
        session_id=session_uuid,
        user_id=user.id,
        ip_address=request.client.host if request.client else None,
        user_agent=(request.headers.get("user-agent") or "")[:255] or None,
        is_revoked=False,
        expires_at=refresh_expires,
        last_activity_at=now,
    )
    db.add(session_rec)
    db.flush()

    jti = uuid.uuid4().hex
    access_token = create_token(str(user.id), user.role, "access", session_id=session_uuid)
    refresh_token = create_token(str(user.id), user.role, "refresh", session_id=session_uuid, jti=jti)

    db.add(
        models.RefreshToken(
            user_id=user.id,
            session_id=session_rec.id,
            jti=jti,
            token_hash=hash_token(refresh_token),
            is_revoked=False,
            expires_at=refresh_expires,
        )
    )
    db.commit()
    db.refresh(user)

    set_auth_cookies(response, refresh_token)
    return schemas.TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        session_id=session_uuid,
        user=schemas.UserResponse.model_validate(user),
    )


def _revoke_user_sessions(db: Session, user_id: int, except_session_id: Optional[str] = None) -> None:
    now = datetime.now(timezone.utc)
    q = db.query(models.UserSession).filter(
        models.UserSession.user_id == user_id,
        models.UserSession.is_revoked == False,  # noqa: E712
    )
    if except_session_id:
        q = q.filter(models.UserSession.session_id != except_session_id)
    sessions = q.all()
    sess_ids = [s.id for s in sessions]
    for s in sessions:
        s.is_revoked = True
        s.revoked_at = now
    if sess_ids:
        tokens = (
            db.query(models.RefreshToken)
            .filter(
                models.RefreshToken.session_id.in_(sess_ids),
                models.RefreshToken.is_revoked == False,  # noqa: E712
            )
            .all()
        )
        for t in tokens:
            t.is_revoked = True
            t.revoked_at = now


@router.post("/register", response_model=schemas.TokenResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: schemas.UserRegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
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

    settings = get_settings()
    user = models.User(
        username=normalized_username,
        email=normalized_email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role="VIEWER",
        is_active=True,
        is_verified=False,
    )
    db.add(user)
    db.flush()

    raw_verify_token = generate_opaque_token()
    db.add(
        models.EmailVerificationToken(
            user_id=user.id,
            token_hash=hash_token(raw_verify_token),
            expires_at=datetime.now(timezone.utc) + timedelta(hours=settings.EMAIL_VERIFICATION_EXPIRE_HOURS),
        )
    )
    db.commit()
    db.refresh(user)

    repositories.log_system_event(
        db, "INFO", "AUTH", f"User registered: {user.username} (role={user.role})", actor_user_id=user.id
    )
    repositories.log_audit_event(
        db,
        action="AUTH_REGISTER",
        target_resource=user.username,
        outcome="SUCCESS",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"role": user.role},
    )

    token_resp = _issue_session_and_tokens(db, user, request, response)
    if settings.APP_ENV.lower() != "production":
        response.headers["X-Verification-Token"] = raw_verify_token
    return token_resp


@router.post("/login", response_model=schemas.TokenResponse)
def login(
    payload: schemas.UserLoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    settings = get_settings()
    now = datetime.now(timezone.utc)
    ident = str(payload.email or payload.username or "").strip()
    ip_addr = request.client.host if request.client else None
    ua = (request.headers.get("user-agent") or "")[:255] or None

    user = None
    if payload.email:
        normalized_email = str(payload.email).strip().lower()
        user = db.query(models.User).filter(func.lower(models.User.email) == normalized_email).first()
    elif payload.username:
        user = (
            db.query(models.User)
            .filter(
                (models.User.username == ident)
                | (func.lower(models.User.email) == ident.lower())
            )
            .first()
        )

    if user is not None and user.locked_until is not None and _as_utc(user.locked_until) > now:
        db.add(
            models.LoginAttempt(
                identifier=ident,
                user_id=user.id,
                ip_address=ip_addr,
                user_agent=ua,
                success=False,
                failure_reason="ACCOUNT_LOCKED",
            )
        )
        db.commit()
        repositories.log_audit_event(
            db,
            action="AUTH_LOGIN",
            target_resource=user.username,
            outcome="LOCKED",
            actor_user_id=user.id,
            actor_username=user.username,
        )
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked due to multiple failed login attempts. Try again later or reset your password.",
        )

    if user is None or not verify_password(payload.password, user.password_hash):
        failure_reason = "INVALID_CREDENTIALS"
        if user is not None:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
                user.locked_until = now + timedelta(minutes=settings.ACCOUNT_LOCKOUT_MINUTES)
                failure_reason = "LOCKOUT_TRIGGERED"
        db.add(
            models.LoginAttempt(
                identifier=ident,
                user_id=user.id if user else None,
                ip_address=ip_addr,
                user_agent=ua,
                success=False,
                failure_reason=failure_reason,
            )
        )
        db.commit()
        repositories.log_audit_event(
            db,
            action="AUTH_LOGIN",
            target_resource=ident or "unknown",
            outcome="FAILURE",
            actor_user_id=user.id if user else None,
            actor_username=user.username if user else (ident or "anonymous"),
            details={"reason": failure_reason},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        db.add(
            models.LoginAttempt(
                identifier=ident,
                user_id=user.id,
                ip_address=ip_addr,
                user_agent=ua,
                success=False,
                failure_reason="ACCOUNT_DISABLED",
            )
        )
        db.commit()
        repositories.log_audit_event(
            db,
            action="AUTH_LOGIN",
            target_resource=user.username,
            outcome="DENIED",
            actor_user_id=user.id,
            actor_username=user.username,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    if settings.EMAIL_VERIFICATION_REQUIRED and not user.is_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email address is not verified.",
        )

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    db.add(
        models.LoginAttempt(
            identifier=ident,
            user_id=user.id,
            ip_address=ip_addr,
            user_agent=ua,
            success=True,
        )
    )
    db.commit()

    repositories.log_audit_event(
        db,
        action="AUTH_LOGIN",
        target_resource=user.username,
        outcome="SUCCESS",
        actor_user_id=user.id,
        actor_username=user.username,
    )
    return _issue_session_and_tokens(db, user, request, response)


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    session_id = getattr(request.state, "session_id", None)
    now = datetime.now(timezone.utc)
    if session_id:
        sess = (
            db.query(models.UserSession)
            .filter(models.UserSession.session_id == session_id, models.UserSession.user_id == current_user.id)
            .first()
        )
        if sess is not None:
            sess.is_revoked = True
            sess.revoked_at = now
            tokens = (
                db.query(models.RefreshToken)
                .filter(models.RefreshToken.session_id == sess.id, models.RefreshToken.is_revoked == False)  # noqa: E712
                .all()
            )
            for t in tokens:
                t.is_revoked = True
                t.revoked_at = now
            db.commit()

    clear_auth_cookies(response)
    repositories.log_system_event(
        db, "INFO", "AUTH", f"User logged out: {current_user.username}", actor_user_id=current_user.id
    )
    repositories.log_audit_event(
        db,
        action="AUTH_LOGOUT",
        target_resource=current_user.username,
        outcome="SUCCESS",
        actor_user_id=current_user.id,
        actor_username=current_user.username,
        details={"session_id": session_id},
    )
    return {"message": "Logged out successfully."}


@router.get("/me", response_model=schemas.UserResponse)
def me(current_user: models.User = Depends(get_current_user)):
    return schemas.UserResponse.model_validate(current_user)


@router.patch("/me", response_model=schemas.UserResponse)
def update_me(
    payload: schemas.ProfileUpdateRequest,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    current_user.full_name = payload.full_name.strip()
    db.commit()
    db.refresh(current_user)
    repositories.log_audit_event(
        db,
        action="AUTH_PROFILE_UPDATE",
        target_resource=current_user.username,
        outcome="SUCCESS",
        actor_user_id=current_user.id,
        actor_username=current_user.username,
    )
    return schemas.UserResponse.model_validate(current_user)


@router.post("/change-password")
def change_password(
    payload: schemas.ChangePasswordRequest,
    request: Request,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect.")

    current_user.password_hash = hash_password(payload.new_password)
    current_user.password_changed_at = datetime.now(timezone.utc)
    current_session_id = getattr(request.state, "session_id", None)
    _revoke_user_sessions(db, current_user.id, except_session_id=current_session_id)
    db.commit()

    repositories.log_audit_event(
        db,
        action="AUTH_PASSWORD_CHANGE",
        target_resource=current_user.username,
        outcome="SUCCESS",
        actor_user_id=current_user.id,
        actor_username=current_user.username,
    )
    return {"message": "Password changed successfully. Other active sessions have been revoked."}


@router.post("/forgot-password")
def forgot_password(
    payload: schemas.ForgotPasswordRequest,
    response: Response,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    settings = get_settings()
    normalized_email = str(payload.email).strip().lower()
    user = db.query(models.User).filter(func.lower(models.User.email) == normalized_email).first()

    if user is not None and user.is_active:
        now = datetime.now(timezone.utc)
        old_tokens = (
            db.query(models.PasswordResetToken)
            .filter(models.PasswordResetToken.user_id == user.id, models.PasswordResetToken.used_at.is_(None))
            .all()
        )
        for ot in old_tokens:
            ot.used_at = now

        raw_token = generate_opaque_token()
        db.add(
            models.PasswordResetToken(
                user_id=user.id,
                token_hash=hash_token(raw_token),
                expires_at=now + timedelta(minutes=settings.PASSWORD_RESET_EXPIRE_MINUTES),
            )
        )
        db.commit()
        repositories.log_audit_event(
            db,
            action="AUTH_PASSWORD_RESET_REQUEST",
            target_resource=user.username,
            outcome="SUCCESS",
            actor_user_id=user.id,
            actor_username=user.username,
        )
        if settings.APP_ENV.lower() != "production":
            response.headers["X-Reset-Token"] = raw_token

    return {"message": "If an account with that email exists, a password reset link has been issued."}


@router.post("/reset-password")
def reset_password(
    payload: schemas.ResetPasswordRequest,
    response: Response,
    db: Session = Depends(get_db),
) -> Dict[str, str]:
    now = datetime.now(timezone.utc)
    token_rec = (
        db.query(models.PasswordResetToken)
        .filter(models.PasswordResetToken.token_hash == hash_token(payload.token))
        .first()
    )
    if token_rec is None or token_rec.used_at is not None or _as_utc(token_rec.expires_at) <= now:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired password reset token.")

    user = db.query(models.User).filter(models.User.id == token_rec.user_id).first()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="User account unavailable.")

    user.password_hash = hash_password(payload.new_password)
    user.password_changed_at = now
    user.failed_login_attempts = 0
    user.locked_until = None
    token_rec.used_at = now
    _revoke_user_sessions(db, user.id)
    db.commit()

    clear_auth_cookies(response)
    repositories.log_audit_event(
        db,
        action="AUTH_PASSWORD_RESET",
        target_resource=user.username,
        outcome="SUCCESS",
        actor_user_id=user.id,
        actor_username=user.username,
    )
    return {"message": "Password has been reset. Please sign in with your new password."}


@router.post("/verify-email")
def verify_email(payload: schemas.VerifyEmailRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    token_rec = (
        db.query(models.EmailVerificationToken)
        .filter(models.EmailVerificationToken.token_hash == hash_token(payload.token))
        .first()
    )
    if token_rec is None or token_rec.used_at is not None or _as_utc(token_rec.expires_at) <= now:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired verification token.")

    user = db.query(models.User).filter(models.User.id == token_rec.user_id).first()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    user.is_verified = True
    token_rec.used_at = now
    db.commit()
    repositories.log_audit_event(
        db,
        action="AUTH_EMAIL_VERIFY",
        target_resource=user.username,
        outcome="SUCCESS",
        actor_user_id=user.id,
        actor_username=user.username,
    )
    return {"message": "Email verified successfully.", "is_verified": True}


@router.post("/resend-verification")
def resend_verification(
    response: Response,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, str]:
    if current_user.is_verified:
        return {"message": "Email is already verified."}
    settings = get_settings()
    now = datetime.now(timezone.utc)
    raw_token = generate_opaque_token()
    db.add(
        models.EmailVerificationToken(
            user_id=current_user.id,
            token_hash=hash_token(raw_token),
            expires_at=now + timedelta(hours=settings.EMAIL_VERIFICATION_EXPIRE_HOURS),
        )
    )
    db.commit()
    if settings.APP_ENV.lower() != "production":
        response.headers["X-Verification-Token"] = raw_token
    return {"message": "Verification token issued."}


@router.post("/refresh", response_model=schemas.TokenResponse)
def refresh_token(
    request: Request,
    response: Response,
    payload: Optional[schemas.RefreshTokenRequest] = None,
    db: Session = Depends(get_db),
):
    raw_refresh = payload.refresh_token if payload and payload.refresh_token else None
    if not raw_refresh:
        raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
        if raw_refresh:
            verify_csrf_for_cookie_auth(request)

    if not raw_refresh:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token required.")

    try:
        claims = decode_token(raw_refresh)
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token.") from exc

    if claims.get("type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token type.")

    now = datetime.now(timezone.utc)
    jti = claims.get("jti")
    session_uuid = claims.get("sid")
    stored = (
        db.query(models.RefreshToken)
        .filter(models.RefreshToken.jti == jti, models.RefreshToken.token_hash == hash_token(raw_refresh))
        .first()
    )
    if stored is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token not recognized.")

    if stored.is_revoked:
        # Refresh token reuse detected — revoke entire session for safety
        sess = db.query(models.UserSession).filter(models.UserSession.id == stored.session_id).first()
        if sess is not None:
            sess.is_revoked = True
            sess.revoked_at = now
        db.commit()
        repositories.log_audit_event(
            db,
            action="AUTH_TOKEN_REUSE_DETECTED",
            target_resource=str(stored.user_id),
            outcome="REVOKED",
            actor_user_id=stored.user_id,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token has been revoked.")

    if _as_utc(stored.expires_at) <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired.")

    sess = (
        db.query(models.UserSession)
        .filter(models.UserSession.id == stored.session_id, models.UserSession.session_id == session_uuid)
        .first()
    )
    if sess is None or sess.is_revoked or _as_utc(sess.expires_at) <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or revoked.")

    user = db.query(models.User).filter(models.User.id == int(claims["sub"])).first()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive.")

    # Rotate refresh token
    settings = get_settings()
    new_jti = uuid.uuid4().hex
    new_refresh_exp = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    new_access = create_token(str(user.id), user.role, "access", session_id=sess.session_id)
    new_refresh = create_token(str(user.id), user.role, "refresh", session_id=sess.session_id, jti=new_jti)

    stored.is_revoked = True
    stored.revoked_at = now
    stored.replaced_by_jti = new_jti

    sess.last_activity_at = now
    sess.expires_at = new_refresh_exp

    db.add(
        models.RefreshToken(
            user_id=user.id,
            session_id=sess.id,
            jti=new_jti,
            token_hash=hash_token(new_refresh),
            is_revoked=False,
            expires_at=new_refresh_exp,
        )
    )
    db.commit()
    db.refresh(user)

    set_auth_cookies(response, new_refresh)
    return schemas.TokenResponse(
        access_token=new_access,
        refresh_token=new_refresh,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        session_id=sess.session_id,
        user=schemas.UserResponse.model_validate(user),
    )


@router.get("/sessions")
def list_sessions(
    request: Request,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    current_sid = getattr(request.state, "session_id", None)
    rows = (
        db.query(models.UserSession)
        .filter(models.UserSession.user_id == current_user.id)
        .order_by(desc(models.UserSession.created_at))
        .limit(20)
        .all()
    )
    return {
        "items": [
            {
                "session_id": s.session_id,
                "ip_address": s.ip_address,
                "user_agent": s.user_agent,
                "is_revoked": s.is_revoked,
                "is_current": s.session_id == current_sid,
                "created_at": s.created_at.isoformat() if s.created_at else None,
                "last_activity_at": s.last_activity_at.isoformat() if s.last_activity_at else None,
                "expires_at": s.expires_at.isoformat() if s.expires_at else None,
            }
            for s in rows
        ]
    }


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: str,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, str]:
    sess = (
        db.query(models.UserSession)
        .filter(models.UserSession.session_id == session_id, models.UserSession.user_id == current_user.id)
        .first()
    )
    if sess is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")
    now = datetime.now(timezone.utc)
    sess.is_revoked = True
    sess.revoked_at = now
    tokens = (
        db.query(models.RefreshToken)
        .filter(models.RefreshToken.session_id == sess.id, models.RefreshToken.is_revoked == False)  # noqa: E712
        .all()
    )
    for t in tokens:
        t.is_revoked = True
        t.revoked_at = now
    db.commit()
    repositories.log_audit_event(
        db,
        action="SESSION_REVOKE",
        target_resource=session_id,
        outcome="SUCCESS",
        actor_user_id=current_user.id,
        actor_username=current_user.username,
    )
    return {"message": "Session revoked."}


@router.get("/users", response_model=list[schemas.UserResponse])
def list_users(_admin: models.User = Depends(require_super_admin), db: Session = Depends(get_db)):
    users = db.query(models.User).order_by(models.User.id.asc()).all()
    return [schemas.UserResponse.model_validate(u) for u in users]


@router.patch("/users/{user_id}", response_model=schemas.UserResponse)
def update_user_role(
    user_id: int,
    payload: schemas.UserRoleUpdateRequest,
    admin: models.User = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
    if payload.unlock:
        user.failed_login_attempts = 0
        user.locked_until = None
    db.commit()
    db.refresh(user)
    repositories.log_system_event(
        db, "INFO", "RBAC", f"Admin {admin.username} updated user {user.username} role={user.role}", actor_user_id=admin.id
    )
    repositories.log_audit_event(
        db,
        action="RBAC_UPDATE",
        target_resource=user.username,
        outcome="SUCCESS",
        actor_user_id=admin.id,
        actor_username=admin.username,
        details={"role": user.role, "is_active": user.is_active},
    )
    return schemas.UserResponse.model_validate(user)
