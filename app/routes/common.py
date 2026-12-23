from fastapi import HTTPException
from sqlalchemy.orm import Session

from .. import models


def _next_clone_name(db: Session, model, source_name: str) -> str:
    for number in range(1, 10_000):
        suffix = "-copy" if number == 1 else f"-copy-{number}"
        candidate = f"{source_name[:100 - len(suffix)]}{suffix}"
        if not db.query(model).filter(model.name == candidate).first():
            return candidate
    raise HTTPException(409, "Could not generate a unique clone name")


def _frontend_passthrough_blockers(db: Session, frontends: list[models.Frontend]) -> list[dict]:
    blockers = []
    for frontend in frontends:
        routes = db.query(models.PassthroughRoute).filter(
            models.PassthroughRoute.frontend_id == frontend.id
        ).order_by(models.PassthroughRoute.name).all()
        if routes:
            blockers.append({
                "id": frontend.id,
                "name": frontend.name,
                "passthrough_routes": [
                    {"id": route.id, "name": route.name} for route in routes
                ],
            })
    return blockers
