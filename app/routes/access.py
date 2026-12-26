"""Blocked clients, people allowed into services and the public pages."""

import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .. import auth, guard, mcp, metrics, models, portal, runtime, schemas
from ..database import get_db

router = APIRouter()


def _blocked_out(row: models.BlockedClient) -> dict:
    return {
        "address": row.address, "reason": row.reason, "detail": row.detail,
        "automatic": row.automatic, "times": row.times,
        "created_at": row.created_at.isoformat(), "until": row.until.isoformat() if row.until else None,
    }


@router.get("/api/guard")
def guard_state(db: Session = Depends(get_db)):
    settings = guard.load_settings(db)
    now = auth.utcnow()
    rows = db.query(models.BlockedClient).order_by(models.BlockedClient.created_at.desc()).all()
    return {
        "enabled": settings["guard_enabled"] == "true",
        "allow": settings["guard_allow"],
        "enforced": runtime.enforced,
        "turned_away": metrics.collector.turned_away,
        "blocked": [_blocked_out(row) for row in rows if row.until is None or row.until > now],
        "suspects": guard.guard.suspects(),
    }


@router.put("/api/guard")
def update_guard(body: schemas.GuardSettings, db: Session = Depends(get_db)):
    db.merge(models.AppSetting(key="guard_enabled", value=str(body.enabled).lower()))
    db.merge(models.AppSetting(key="guard_allow", value=body.allow))
    db.commit()
    return guard_state(db)


@router.post("/api/guard/blocks")
def block_client(body: schemas.BlockRequest, request: Request, db: Session = Depends(get_db)):
    try:
        address = guard.client_key(body.address)
        own = getattr(request.state, "person", "") or (request.client.host if request.client else "")
        own = guard.client_key(own) if own else ""
    except ValueError as exc:
        raise HTTPException(400, "This is not an IP address") from exc
    value = ipaddress.ip_address(address)
    if address == own or value.is_loopback or value.is_unspecified:
        raise HTTPException(400, "This is your own address: blocking it would lock you out")
    return _blocked_out(guard.block(
        db, address, reason="manual", detail=body.note, automatic=False, seconds=body.seconds or None,
    ))


@router.delete("/api/guard/blocks/{address}")
def unblock_client(address: str, db: Session = Depends(get_db)):
    if not guard.unblock(db, address):
        raise HTTPException(404, "This client is not blocked")
    return {"ok": True}


def _user_out(user: models.PortalUser) -> dict:
    now = auth.utcnow()
    return {
        "id": user.id, "username": user.username, "display_name": user.display_name,
        "is_active": user.is_active,
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "sessions": sum(session.expires_at > now for session in user.sessions),
    }


@router.get("/api/portal")
def portal_state(db: Session = Depends(get_db)):
    values = {row.key: row.value for row in db.query(models.GlobalConfig)}
    return {
        "host": values.get("portal_host", ""), "domain": values.get("portal_domain", ""),
        "status_host": values.get("status_host", ""),
        "users": [_user_out(user) for user in db.query(models.PortalUser).order_by(models.PortalUser.username)],
    }


@router.put("/api/portal")
def update_portal(body: schemas.PortalSettings, db: Session = Depends(get_db)):
    if not body.host and db.query(models.Backend).filter_by(sso=True).first():
        raise HTTPException(400, "Some services still ask visitors to sign in. Switch that off first.")
    taken = mcp.public_host(db)
    if taken and taken in {body.host, body.status_host}:
        raise HTTPException(400, f"'{taken}' is already the address for assistants")
    for key, value in {
        "portal_host": body.host, "portal_domain": body.domain, "status_host": body.status_host,
    }.items():
        row = db.query(models.GlobalConfig).filter_by(key=key).first()
        if row:
            row.value = value
        else:
            db.add(models.GlobalConfig(key=key, value=value))
    db.commit()
    return portal_state(db)


def _password(value: str) -> str:
    try:
        return auth.hash_password(value)
    except auth.PasswordPolicyError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/api/portal/users")
def create_portal_user(body: schemas.PortalUserCreate, db: Session = Depends(get_db)):
    if db.query(models.PortalUser).filter_by(username=body.username).first():
        raise HTTPException(409, f"'{body.username}' already exists")
    user = models.PortalUser(
        username=body.username, display_name=body.display_name or body.username,
        password_hash=_password(body.password), created_at=auth.utcnow(),
    )
    db.add(user)
    db.commit()
    return _user_out(user)


def _portal_user(db: Session, user_id: int) -> models.PortalUser:
    user = db.get(models.PortalUser, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    return user


@router.put("/api/portal/users/{user_id}")
def update_portal_user(user_id: int, body: schemas.PortalUserUpdate, db: Session = Depends(get_db)):
    user = _portal_user(db, user_id)
    user.display_name = body.display_name or user.username
    if body.password:
        user.password_hash = _password(body.password)
    user.is_active = body.is_active
    db.commit()
    if body.password or not body.is_active:
        portal.end_sessions(db, list(user.sessions))
    db.refresh(user)
    return _user_out(user)


@router.post("/api/portal/users/{user_id}/sign-out")
def sign_out_portal_user(user_id: int, db: Session = Depends(get_db)):
    return {"ended": portal.end_sessions(db, list(_portal_user(db, user_id).sessions))}


@router.delete("/api/portal/users/{user_id}")
def delete_portal_user(user_id: int, db: Session = Depends(get_db)):
    user = _portal_user(db, user_id)
    portal.end_sessions(db, list(user.sessions))
    db.refresh(user)
    db.delete(user)
    db.commit()
    return {"ok": True}
