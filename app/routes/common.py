import json

from fastapi import HTTPException
from sqlalchemy.orm import Session

from .. import models, protection, schemas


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


def protection_values(
    data: schemas.ProtectionFields, backend: models.Backend | None
) -> dict[str, object]:
    """Columns for the protection fields; stored passwords survive an edit."""
    known = {item["username"]: item["hash"] for item in backend.auth_credentials} if backend else {}
    users = []
    for user in data.auth_users:
        if user.password:
            digest = protection.hash_password(user.password)
        elif user.username in known:
            digest = known[user.username]
        else:
            raise HTTPException(400, f"Set a password for '{user.username}'")
        users.append({"username": user.username, "hash": digest})
    return {
        "forward_headers": data.forward_headers,
        "security_headers": data.security_headers,
        "compression": data.compression,
        "maintenance": data.maintenance,
        "maintenance_message": data.maintenance_message,
        "rate_limit": data.rate_limit,
        "allow_networks": data.allow_networks,
        "auth_users_json": json.dumps(users),
        "title": data.title,
        "sso": data.sso,
        "sso_users": data.sso_users,
        "sso_open_paths": data.sso_open_paths,
        "status_page": data.status_page,
    }
