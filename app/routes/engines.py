"""Choosing, installing and updating the web server."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import engines, models, schemas
from ..database import get_db
from ..engines import packages
from ..locks import FRONTEND_WRITE_LOCK

router = APIRouter()


@router.get("/api/engines")
def get_engines(db: Session = Depends(get_db)):
    return {"live": engines.live(), "selected": engines.selected(db), **packages.overview()}


@router.get("/api/engines/{name}/preview")
def preview_engine(name: schemas.EngineName, db: Session = Depends(get_db)):
    """What changes for this configuration on another server, before choosing it."""
    notes, conflicts, error = [], [], ""
    try:
        notes = engines.notes(db, name)
        if not any(note["kind"] == "blocking" for note in notes):
            config = engines.generate(db, name)
            conflicts = engines.conflicts(name, config)
            if engines.version(name):
                valid, message = engines.validate(name, config)
                error = "" if valid else message
    except ValueError as exc:
        error = str(exc)
    return {"notes": notes, "conflicts": conflicts, "error": error}


@router.post("/api/engine")
def choose_engine(body: schemas.EngineChoice, db: Session = Depends(get_db)):
    """Only a saved change: it takes effect when it is applied, like all the others."""
    if not engines.version(body.engine):
        raise HTTPException(409, f"{engines.LABELS[body.engine]} is not installed yet")
    with FRONTEND_WRITE_LOCK:
        row = db.query(models.GlobalConfig).filter_by(key="engine").first()
        if row is None:
            row = models.GlobalConfig(key="engine")
            db.add(row)
        row.value = body.engine
        db.commit()
    return {"ok": True, "engine": body.engine}


@router.post("/api/engines/refresh")
def refresh_versions():
    return {"started": packages.refresh()}


@router.post("/api/engines/{name}/install")
def install_engine(name: schemas.EngineName, body: schemas.EngineInstall):
    if not packages.install(name, body.channel):
        raise HTTPException(409, "Another installation is still running")
    return {"started": True}
