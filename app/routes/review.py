from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import changes, schemas
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK
from .config import _finalize_storage

router = APIRouter()


@router.get("/api/changes")
def review_changes(db: Session = Depends(get_db)):
    return changes.review(db)


@router.post("/api/changes/apply")
def apply_changes(body: schemas.ApplyRequest, db: Session = Depends(get_db)):
    try:
        return changes.apply(
            db,
            confirm_seconds=body.confirm_seconds,
            check_sites=body.check_sites,
            take_over=body.take_over,
            finalize=_finalize_storage,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/api/changes/confirm")
def confirm_changes():
    if not changes.confirm():
        raise HTTPException(409, "Nothing is waiting for confirmation")
    return {"ok": True}


@router.post("/api/changes/rollback")
def roll_back_changes():
    ok, message = changes.roll_back_pending("cancelled by the administrator")
    if not ok:
        raise HTTPException(409, message)
    return {"ok": True, "message": message}


@router.post("/api/changes/discard")
def discard_changes(db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        try:
            changes.discard(db)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
    return {"ok": True}
