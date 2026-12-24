import json

from fastapi import HTTPException
from sqlalchemy.orm import Session

from .. import models, protection, schemas
from ..safety import names_match


def reserved_name(name: str) -> bool:
    """Names the generated configuration uses itself."""
    return name in {"stats", "acme_challenge"} or name.startswith("rpm_")


def refuse_reserved_name(name: str) -> None:
    if reserved_name(name):
        raise HTTPException(400, f"The name '{name}' is used by the manager itself; choose another one")


def rule_host(rule) -> str:
    """The host name a rule asks for, or nothing."""
    return ((rule.match_value if rule.rule_type == "host" else rule.match_host) or "").lower()


def rule_hides(earlier: models.RoutingRule, later: models.RoutingRule) -> bool:
    """Whether every request meant for the later rule already goes to the earlier one."""
    first, second = earlier.match_value.lower(), later.match_value.lower()
    if "sni" in {earlier.rule_type, later.rule_type}:
        return earlier.rule_type == later.rule_type and names_match(first, second)
    host = rule_host(earlier)
    if host and not names_match(host, rule_host(later)):
        return False
    if earlier.rule_type == "host":
        return True
    if earlier.rule_type == "path":
        return later.rule_type == "path" and first == second
    return ("/" if later.rule_type == "host" else second).startswith(first)


def own_hosts(db: Session) -> list[str]:
    """Names whose pages the manager serves itself on every HTTPS entry point."""
    portal = protection.portal_settings({row.key: row.value for row in db.query(models.GlobalConfig)})
    return portal.hosts if portal else []


def refuse_lost_name(db: Session, host: str, frontend_id: int | None) -> None:
    """On an entry with HTTPS both of these come before any rule."""
    host = host.lower()
    if host in own_hosts(db):
        raise HTTPException(409, f"'{host}' is the address of a page of the manager itself; choose another name")
    for route in db.query(models.PassthroughRoute).filter_by(frontend_id=frontend_id, enabled=True):
        if host and any(names_match(domain, host) for domain in route.domains):
            raise HTTPException(
                409, f"'{host}' is passed through encrypted by '{route.name}'; remove it there first",
            )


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
