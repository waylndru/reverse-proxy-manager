import os

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from . import auth, models, qr, schemas, totp
from .database import get_db


router = APIRouter()


def _request_meta(request: Request) -> tuple[str, str]:
    ip_address = request.client.host if request.client else ""
    user_agent = request.headers.get("user-agent", "")
    return ip_address, user_agent


def _secure_cookie(request: Request) -> bool:
    configured = os.environ.get("RPM_COOKIE_SECURE", "auto").strip().lower()
    if configured in {"1", "true", "yes"}:
        return True
    if configured in {"0", "false", "no"}:
        return False
    return request.url.scheme == "https"


def set_auth_cookies(
    response: Response,
    request: Request,
    session_token: str,
    csrf_token: str,
) -> None:
    secure = _secure_cookie(request)
    max_age = int(auth.SESSION_LIFETIME.total_seconds())
    response.set_cookie(
        auth.SESSION_COOKIE,
        session_token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/",
    )
    response.set_cookie(
        auth.CSRF_COOKIE,
        csrf_token,
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite="strict",
        path="/",
    )


def clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    response.delete_cookie(auth.CSRF_COOKIE, path="/")


def current_user(request: Request, db: Session = Depends(get_db)) -> models.User:
    user_id = getattr(request.state, "user_id", None)
    user = db.get(models.User, user_id) if user_id else None
    if not user or not user.is_active:
        raise HTTPException(401, "Authentication required")
    return user


@router.get("/api/auth/state", response_model=schemas.AuthState)
def auth_state(db: Session = Depends(get_db)):
    return {"configured": db.query(models.User.id).first() is not None}


@router.post("/api/auth/login", response_model=schemas.LoginResponse)
def login(
    data: schemas.LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    ip_address, user_agent = _request_meta(request)
    try:
        user = auth.authenticate_password(
            db, data.username, data.password, ip_address, user_agent, data.code
        )
    except auth.SecondFactorRequired as exc:
        raise HTTPException(401, {
            "code": "second_factor",
            "message": (
                "Too many wrong codes. Try again later" if len(exc.args) > 1
                else "This code does not fit" if exc.args else "Enter the code from your app"
            ),
        }) from exc
    if not user:
        locked_until = auth.active_lock_until(db, ip_address)
        if locked_until:
            retry_after = max(
                1,
                int((locked_until - auth.utcnow()).total_seconds() + 0.999),
            )
            minutes = max(1, (retry_after + 59) // 60)
            suffix = "" if minutes == 1 else "s"
            raise HTTPException(
                status_code=429,
                detail={
                    "code": "login_throttled",
                    "message": (
                        "Too many failed sign-in attempts from your address. "
                        f"Try again in {minutes} minute{suffix}."
                    ),
                    "retry_after_seconds": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )
        raise HTTPException(401, "Invalid credentials or temporarily unavailable")
    _session, session_token, csrf_token = auth.create_session(
        db,
        user,
        ip_address,
        user_agent,
    )
    set_auth_cookies(response, request, session_token, csrf_token)
    return {"user": user}


@router.post("/api/auth/logout")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    session_id = request.state.session_id
    session = db.get(models.UserSession, session_id)
    if session and not session.revoked_at:
        session.revoked_at = auth.utcnow()
        auth.add_security_event(
            db,
            "logout",
            user=session.user,
            ip_address=session.ip_address,
            user_agent=session.user_agent,
        )
        db.commit()
    clear_auth_cookies(response)
    response.headers["Clear-Site-Data"] = '"cache", "cookies"'  # storage only holds the language and the colours
    return {"status": "ok"}


@router.get("/api/auth/me", response_model=schemas.UserOut)
def me(user: models.User = Depends(current_user)):
    return user


@router.put("/api/account/profile", response_model=schemas.UserOut)
def update_profile(
    data: schemas.ProfileUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: models.User = Depends(current_user),
):
    try:
        user.display_name = auth.validate_display_name(data.display_name)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    user.updated_at = auth.utcnow()
    auth.add_security_event(
        db,
        "profile_changed",
        user=user,
        ip_address=request.client.host if request.client else "",
        user_agent=request.headers.get("user-agent", ""),
    )
    db.commit()
    db.refresh(user)
    return user


@router.put("/api/account/password", response_model=schemas.LoginResponse)
def change_password(
    data: schemas.PasswordChange,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    user: models.User = Depends(current_user),
):
    if not auth.own_password_matches(db, user, data.current_password):
        auth.add_security_event(
            db,
            "password_change_failed",
            user=user,
            ip_address=request.client.host if request.client else "",
            user_agent=request.headers.get("user-agent", ""),
        )
        db.commit()
        raise HTTPException(400, "Current password is incorrect")
    try:
        new_hash = auth.hash_password(data.new_password)
    except auth.PasswordPolicyError as exc:
        raise HTTPException(422, str(exc)) from exc

    current_session_id = request.state.session_id
    user.password_hash = new_hash
    user.password_changed_at = auth.utcnow()
    current_session = db.get(models.UserSession, current_session_id)
    if current_session and not current_session.revoked_at:
        current_session.revoked_at = auth.utcnow()
    revoked = 0
    if data.revoke_other_sessions:
        revoked = auth.revoke_sessions(db, user.id, except_session_id=current_session_id)
    auth.add_security_event(
        db,
        "password_changed",
        user=user,
        ip_address=request.client.host if request.client else "",
        user_agent=request.headers.get("user-agent", ""),
        details={"other_sessions_revoked": revoked},
    )
    db.commit()

    ip_address, user_agent = _request_meta(request)
    _session, session_token, csrf_token = auth.create_session(
        db,
        user,
        ip_address,
        user_agent,
    )
    set_auth_cookies(response, request, session_token, csrf_token)
    db.refresh(user)
    return {"user": user}


def _check_own_password(db: Session, user: models.User, password: str, request: Request) -> None:
    if auth.own_password_matches(db, user, password):
        return
    ip_address, user_agent = _request_meta(request)
    auth.add_security_event(
        db, "second_factor_change_failed", user=user, ip_address=ip_address, user_agent=user_agent
    )
    db.commit()
    raise HTTPException(400, "Current password is incorrect")


@router.post("/api/account/second-factor/prepare")
def prepare_second_factor(user: models.User = Depends(current_user)):
    """Nothing is stored until a code proves that the app has the secret."""
    secret = totp.new_secret()
    size, path = qr.svg_path(totp.address(secret, user.username))
    return {"secret": secret, "size": size, "path": path}


@router.post("/api/account/second-factor")
def enable_second_factor(
    data: schemas.SecondFactorConfirm,
    request: Request,
    db: Session = Depends(get_db),
    user: models.User = Depends(current_user),
):
    if user.totp_secret:
        raise HTTPException(409, "Switch the second step off first")
    _check_own_password(db, user, data.password, request)
    step = totp.matching_step(data.secret, "".join(data.code.split()))
    if step is None:
        raise HTTPException(400, "This code does not fit. Check the clock of your phone.")
    codes, stored = totp.new_recovery_codes()
    user.totp_secret, user.totp_last_step, user.recovery_codes = data.secret, step, stored
    ip_address, user_agent = _request_meta(request)
    auth.revoke_sessions(db, user.id, except_session_id=request.state.session_id)
    auth.add_security_event(
        db, "second_factor_enabled", user=user, ip_address=ip_address, user_agent=user_agent
    )
    db.commit()
    return {"recovery_codes": codes}


@router.post("/api/account/second-factor/disable", response_model=schemas.UserOut)
def disable_second_factor(
    data: schemas.SecondFactorOff,
    request: Request,
    db: Session = Depends(get_db),
    user: models.User = Depends(current_user),
):
    _check_own_password(db, user, data.password, request)
    if user.totp_secret and (
        auth.codes_locked(db, user, _request_meta(request)[0]) or totp.verify(user, data.code) is None
    ):
        auth.count_wrong_code(db, user)
        raise HTTPException(400, "This code does not fit")
    user.totp_secret, user.recovery_codes = "", "[]"
    ip_address, user_agent = _request_meta(request)
    auth.add_security_event(
        db, "second_factor_disabled", user=user, ip_address=ip_address, user_agent=user_agent
    )
    db.commit()
    db.refresh(user)
    return user


@router.get("/api/account/sessions", response_model=list[schemas.UserSessionOut])
def list_sessions(
    request: Request,
    db: Session = Depends(get_db),
    user: models.User = Depends(current_user),
):
    rows = (
        db.query(models.UserSession)
        .filter(
            models.UserSession.user_id == user.id,
            models.UserSession.revoked_at.is_(None),
            *auth.still_valid(),
        )
        .order_by(models.UserSession.last_seen_at.desc())
        .all()
    )
    return [
        schemas.UserSessionOut(
            id=row.id,
            created_at=row.created_at,
            last_seen_at=row.last_seen_at,
            expires_at=row.expires_at,
            ip_address=row.ip_address,
            user_agent=row.user_agent,
            current=row.id == request.state.session_id,
        )
        for row in rows
    ]


@router.delete("/api/account/sessions/{session_id}")
def delete_session(
    session_id: int,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    user: models.User = Depends(current_user),
):
    session = db.get(models.UserSession, session_id)
    if not session or session.user_id != user.id or session.revoked_at:
        raise HTTPException(404, "Session not found")
    session.revoked_at = auth.utcnow()
    auth.add_security_event(
        db,
        "session_revoked",
        user=user,
        ip_address=request.client.host if request.client else "",
        user_agent=request.headers.get("user-agent", ""),
        details={"session_id": session_id},
    )
    db.commit()
    current = session_id == request.state.session_id
    if current:
        clear_auth_cookies(response)
    return {"status": "ok", "current": current}
