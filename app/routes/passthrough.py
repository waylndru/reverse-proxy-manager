from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import models, schemas
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK
from ..safety import names_match, tls_domains_overlap
from .common import own_hosts, rule_host

router = APIRouter()


def _passthrough_domain_conflict(
    db: Session,
    frontend_id: int,
    domains: list[str],
    exclude_id: int | None = None,
) -> tuple[models.PassthroughRoute, str, str] | None:
    query = db.query(models.PassthroughRoute).filter(
        models.PassthroughRoute.frontend_id == frontend_id,
        models.PassthroughRoute.enabled == True,
    )
    if exclude_id is not None:
        query = query.filter(models.PassthroughRoute.id != exclude_id)
    for route in query.all():
        for domain in domains:
            for existing_domain in route.domains:
                if tls_domains_overlap(domain, existing_domain):
                    return route, domain, existing_domain
    return None


def _refuse_to_cover(db: Session, frontend: models.Frontend, domains: list[str]) -> None:
    """Passthrough decides before any rule, so nobody would reach these addresses any more."""
    published = {rule_host(rule): rule.backend.name for rule in frontend.routing_rules}
    for host, name in (published | dict.fromkeys(own_hosts(db), "")).items():
        if host and any(names_match(domain, host) for domain in domains):
            raise HTTPException(
                409, f"'{host}' is published by '{name}' on this entry point; remove that address first" if name
                else f"'{host}' is the address of a page of the manager itself",
            )


def _validate_passthrough_route(
    db: Session,
    data: schemas.PassthroughRouteCreate,
    current: models.PassthroughRoute | None = None,
) -> models.Frontend:
    frontend = db.get(models.Frontend, data.frontend_id)
    if not frontend:
        raise HTTPException(404, "TLS frontend not found")
    if frontend.mode != "http" or not frontend.ssl_enabled:
        raise HTTPException(
            409,
            "Passthrough requires an HTTP frontend with SSL termination enabled",
        )
    if data.enabled and not frontend.enabled:
        raise HTTPException(409, f"Frontend '{frontend.name}' is disabled")
    if data.enabled:
        conflict = _passthrough_domain_conflict(
            db, data.frontend_id, data.domains, current.id if current else None
        )
        if conflict:
            route, domain, existing_domain = conflict
            raise HTTPException(
                409,
                {
                    "code": "passthrough_domain_conflict",
                    "message": (
                        f"Domain '{domain}' overlaps with '{existing_domain}' "
                        f"in passthrough route '{route.name}'"
                    ),
                    "route": {"id": route.id, "name": route.name},
                    "domain": domain,
                    "existing_domain": existing_domain,
                },
            )
        # What an existing route already covers stays as it is.
        known = current.domains if current and current.enabled and current.frontend_id == frontend.id else []
        _refuse_to_cover(db, frontend, [domain for domain in data.domains if domain not in known])
    return frontend


@router.get("/api/passthrough", response_model=list[schemas.PassthroughRouteOut])
def list_passthrough_routes(db: Session = Depends(get_db)):
    return db.query(models.PassthroughRoute).order_by(models.PassthroughRoute.name).all()


@router.post("/api/passthrough", response_model=schemas.PassthroughRouteOut)
def create_passthrough_route(
    data: schemas.PassthroughRouteCreate,
    db: Session = Depends(get_db),
):
    with FRONTEND_WRITE_LOCK:
        existing = db.query(models.PassthroughRoute).filter(
            models.PassthroughRoute.name == data.name
        ).first()
        if existing:
            raise HTTPException(400, f"Passthrough route '{data.name}' already exists")
        _validate_passthrough_route(db, data)
        route = models.PassthroughRoute(
            name=data.name,
            frontend_id=data.frontend_id,
            target_address=data.target_address,
            target_port=data.target_port,
            health_check=data.health_check,
            forward_acme=data.forward_acme,
            acme_address=data.acme_address,
            acme_port=data.acme_port,
            enabled=data.enabled,
        )
        route.domains = data.domains
        db.add(route)
        db.commit()
        db.refresh(route)
        return route


@router.put("/api/passthrough/{route_id}", response_model=schemas.PassthroughRouteOut)
def update_passthrough_route(
    route_id: int,
    data: schemas.PassthroughRouteCreate,
    db: Session = Depends(get_db),
):
    with FRONTEND_WRITE_LOCK:
        route = db.get(models.PassthroughRoute, route_id)
        if not route:
            raise HTTPException(404, "Passthrough route not found")
        duplicate = db.query(models.PassthroughRoute).filter(
            models.PassthroughRoute.name == data.name,
            models.PassthroughRoute.id != route_id,
        ).first()
        if duplicate:
            raise HTTPException(400, f"Passthrough route '{data.name}' already exists")
        _validate_passthrough_route(db, data, current=route)
        route.name = data.name
        route.frontend_id = data.frontend_id
        route.domains = data.domains
        route.target_address = data.target_address
        route.target_port = data.target_port
        route.health_check = data.health_check
        route.forward_acme = data.forward_acme
        route.acme_address = data.acme_address
        route.acme_port = data.acme_port
        route.enabled = data.enabled
        db.commit()
        db.refresh(route)
        return route


@router.patch("/api/passthrough/{route_id}/enabled", response_model=schemas.PassthroughRouteOut)
def set_passthrough_route_enabled(
    route_id: int,
    data: schemas.FrontendEnabledUpdate,
    db: Session = Depends(get_db),
):
    with FRONTEND_WRITE_LOCK:
        route = db.get(models.PassthroughRoute, route_id)
        if not route:
            raise HTTPException(404, "Passthrough route not found")
        if data.enabled:
            candidate = schemas.PassthroughRouteCreate(
                name=route.name,
                frontend_id=route.frontend_id,
                domains=route.domains,
                target_address=route.target_address,
                target_port=route.target_port,
                health_check=route.health_check,
                forward_acme=route.forward_acme,
                acme_address=route.acme_address,
                acme_port=route.acme_port,
                enabled=True,
            )
            _validate_passthrough_route(db, candidate, current=route)
        route.enabled = data.enabled
        db.commit()
        db.refresh(route)
        return route


@router.delete("/api/passthrough/{route_id}")
def delete_passthrough_route(route_id: int, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        route = db.get(models.PassthroughRoute, route_id)
        if not route:
            raise HTTPException(404, "Passthrough route not found")
        db.delete(route)
        db.commit()
        return {"ok": True}
