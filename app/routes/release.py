from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import models, release, schemas
from ..database import get_db

router = APIRouter()


@router.get("/api/release")
def show_release(db: Session = Depends(get_db)):
    return release.describe(db)


@router.put("/api/release")
def change_release(body: schemas.ReleaseSettings, db: Session = Depends(get_db)):
    db.merge(models.AppSetting(key=release.SWITCH, value=str(body.watch).lower()))
    db.commit()
    return release.describe(db)


@router.post("/api/release/check")
def check_release(db: Session = Depends(get_db)):
    try:
        release.check(db)
    except (OSError, ValueError) as exc:
        raise HTTPException(502, f"GitHub could not be asked: {getattr(exc, 'reason', None) or exc}") from exc
    return release.describe(db)
