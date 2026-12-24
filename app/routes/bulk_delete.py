from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import models, schemas
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK
from ..safety import DeleteTokenError, confirmation_phrase, create_delete_token, verify_delete_token
from .common import _frontend_passthrough_blockers

router = APIRouter()


def _selected_rows(db: Session, model, ids: list[int]) -> list:
    rows = db.query(model).filter(model.id.in_(ids)).all()
    by_id = {row.id: row for row in rows}
    missing = [item_id for item_id in ids if item_id not in by_id]
    if missing:
        raise HTTPException(404, {"message": "Some selected items no longer exist", "missing_ids": missing})
    return [by_id[item_id] for item_id in ids]


def _backend_delete_blockers(db: Session, backends: list[models.Backend]) -> list[dict]:
    blockers = []
    for backend in backends:
        default_frontends = [
            row[0] for row in db.query(models.Frontend.name).filter(
                models.Frontend.default_backend_id == backend.id
            ).all()
        ]
        routing_frontends = [
            row[0] for row in db.query(models.Frontend.name)
            .join(models.RoutingRule, models.RoutingRule.frontend_id == models.Frontend.id)
            .filter(models.RoutingRule.backend_id == backend.id)
            .distinct()
            .all()
        ]
        if default_frontends or routing_frontends:
            blockers.append({
                "id": backend.id,
                "name": backend.name,
                "default_for": default_frontends,
                "used_by_rules_in": routing_frontends,
            })
    return blockers


@router.post("/api/bulk-delete/frontends/preview")
def preview_frontend_bulk_delete(selection: schemas.BulkSelection, db: Session = Depends(get_db)):
    frontends = _selected_rows(db, models.Frontend, selection.ids)
    items = [{"id": frontend.id, "name": frontend.name} for frontend in frontends]
    blockers = _frontend_passthrough_blockers(db, frontends)
    if blockers:
        return {
            "deletable": False,
            "items": items,
            "blockers": blockers,
            "token": None,
            "confirmation_phrase": None,
            "expires_in_seconds": 0,
        }
    token, phrase = create_delete_token("frontends", items)
    return {
        "deletable": True,
        "items": items,
        "blockers": [],
        "token": token,
        "confirmation_phrase": phrase,
        "expires_in_seconds": 300,
    }


@router.post("/api/bulk-delete/frontends/confirm")
def confirm_frontend_bulk_delete(data: schemas.BulkDeleteConfirm, db: Session = Depends(get_db)):
    try:
        payload = verify_delete_token(data.token, "frontends")
    except DeleteTokenError as exc:
        raise HTTPException(400, str(exc)) from exc
    expected_phrase = confirmation_phrase("frontends", len(payload["items"]))
    if data.confirmation != expected_phrase:
        raise HTTPException(400, f"Type '{expected_phrase}' exactly to confirm")
    ids = [item["id"] for item in payload["items"]]
    with FRONTEND_WRITE_LOCK:
        frontends = _selected_rows(db, models.Frontend, ids)
        current_items = [{"id": frontend.id, "name": frontend.name} for frontend in frontends]
        if current_items != payload["items"]:
            raise HTTPException(409, "Selected frontends changed; preview the deletion again")
        blockers = _frontend_passthrough_blockers(db, frontends)
        if blockers:
            raise HTTPException(
                409,
                {"message": "Frontends are now used by passthrough routes", "blockers": blockers},
            )
        for frontend in frontends:
            db.delete(frontend)
        db.commit()
    return {"ok": True, "deleted": current_items}


@router.post("/api/bulk-delete/backends/preview")
def preview_backend_bulk_delete(selection: schemas.BulkSelection, db: Session = Depends(get_db)):
    backends = _selected_rows(db, models.Backend, selection.ids)
    items = [{"id": backend.id, "name": backend.name} for backend in backends]
    blockers = _backend_delete_blockers(db, backends)
    if blockers:
        return {
            "deletable": False,
            "items": items,
            "blockers": blockers,
            "token": None,
            "confirmation_phrase": None,
            "expires_in_seconds": 0,
        }
    token, phrase = create_delete_token("backends", items)
    return {
        "deletable": True,
        "items": items,
        "blockers": [],
        "token": token,
        "confirmation_phrase": phrase,
        "expires_in_seconds": 300,
    }


@router.post("/api/bulk-delete/backends/confirm")
def confirm_backend_bulk_delete(data: schemas.BulkDeleteConfirm, db: Session = Depends(get_db)):
    try:
        payload = verify_delete_token(data.token, "backends")
    except DeleteTokenError as exc:
        raise HTTPException(400, str(exc)) from exc
    expected_phrase = confirmation_phrase("backends", len(payload["items"]))
    if data.confirmation != expected_phrase:
        raise HTTPException(400, f"Type '{expected_phrase}' exactly to confirm")
    ids = [item["id"] for item in payload["items"]]
    with FRONTEND_WRITE_LOCK:
        backends = _selected_rows(db, models.Backend, ids)
        current_items = [{"id": backend.id, "name": backend.name} for backend in backends]
        if current_items != payload["items"]:
            raise HTTPException(409, "Selected backends changed; preview the deletion again")
        blockers = _backend_delete_blockers(db, backends)
        if blockers:
            raise HTTPException(409, {"message": "Backends are now in use", "blockers": blockers})
        for backend in backends:
            db.delete(backend)
        db.commit()
    return {"ok": True, "deleted": current_items}
