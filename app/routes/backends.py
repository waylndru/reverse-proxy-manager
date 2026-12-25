from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import models, schemas
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK
from .common import _next_clone_name, protection_values, refuse_reserved_name

router = APIRouter()


def _refuse_to_strand(db: Session, backend: models.Backend) -> None:
    """The configuration cannot lead to a service that is switched off."""
    entries = {
        row.name for row in db.query(models.Frontend).filter_by(enabled=True)
        if row.default_backend_id == backend.id or any(rule.backend_id == backend.id for rule in row.routing_rules)
    }
    if entries:
        raise HTTPException(
            409, f"Addresses of {', '.join(sorted(entries))} still lead to '{backend.name}'. "
                 "Close it for maintenance instead, or remove its addresses first",
        )


def _refuse_name_of_entry(db: Session, name: str) -> None:
    """HAProxy 3.3 no longer accepts an entry and a service with the same name."""
    refuse_reserved_name(name)
    if db.query(models.Frontend).filter_by(name=name).first():
        raise HTTPException(400, f"An entry point is already called '{name}'; give the service another name")


@router.get("/api/backends", response_model=list[schemas.BackendOut])
def list_backends(db: Session = Depends(get_db)):
    return db.query(models.Backend).all()


@router.post("/api/backends", response_model=schemas.BackendOut)
def create_backend(data: schemas.BackendCreate, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        existing = db.query(models.Backend).filter(models.Backend.name == data.name).first()
        if existing:
            raise HTTPException(400, f"Backend '{data.name}' already exists")
        _refuse_name_of_entry(db, data.name)

        be = models.Backend(
            name=data.name, mode=data.mode, balance=data.balance,
            health_check=data.health_check, health_check_interval=data.health_check_interval,
            health_check_uri=data.health_check_uri, ssl_to_backend=data.ssl_to_backend,
            ssl_verify=data.ssl_verify, ssl_server_name=data.ssl_server_name,
            sticky_sessions=data.sticky_sessions, udp_timeout=data.udp_timeout, enabled=data.enabled,
            extra_config=data.extra_config, extra_nginx=data.extra_nginx, extra_caddy=data.extra_caddy,
            **protection_values(data, None),
        )
        db.add(be)
        db.flush()

        for srv_data in data.servers:
            srv = models.Server(backend_id=be.id, **srv_data.model_dump(exclude_none=True))
            db.add(srv)

        db.commit()
        db.refresh(be)
        return be


@router.put("/api/backends/{backend_id}", response_model=schemas.BackendOut)
def update_backend(backend_id: int, data: schemas.BackendCreate, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        be = db.get(models.Backend, backend_id)
        if not be:
            raise HTTPException(404, "Backend not found")

        dup = db.query(models.Backend).filter(
            models.Backend.name == data.name, models.Backend.id != backend_id
        ).first()
        if dup:
            raise HTTPException(400, f"Backend '{data.name}' already exists")
        if data.name != be.name:
            _refuse_name_of_entry(db, data.name)
        if be.enabled and not data.enabled:
            _refuse_to_strand(db, be)

        for key in ["name", "mode", "balance", "health_check", "health_check_interval",
                    "health_check_uri", "ssl_to_backend", "ssl_verify", "ssl_server_name",
                    "sticky_sessions", "udp_timeout", "enabled", "extra_config",
                    "extra_nginx", "extra_caddy"]:
            setattr(be, key, getattr(data, key))
        for key, value in protection_values(data, be).items():
            setattr(be, key, value)

        followed = {(srv.name, srv.address, srv.port): srv.container for srv in be.servers}
        db.query(models.Server).filter(models.Server.backend_id == backend_id).delete()
        for srv_data in data.servers:
            srv = models.Server(backend_id=be.id, **srv_data.model_dump(exclude={"container"}))
            srv.container = followed.get((srv.name, srv.address, srv.port), "") if srv_data.container is None else srv_data.container
            db.add(srv)

        db.commit()
        db.refresh(be)
        return be


@router.delete("/api/backends/{backend_id}")
def delete_backend(backend_id: int, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        be = db.get(models.Backend, backend_id)
        if not be:
            raise HTTPException(404, "Backend not found")

        rules = db.query(models.RoutingRule).filter(models.RoutingRule.backend_id == backend_id).count()
        refs = db.query(models.Frontend).filter(models.Frontend.default_backend_id == backend_id).count()
        if rules > 0 or refs > 0:
            raise HTTPException(400, "Backend is referenced by frontends or routing rules")

        db.delete(be)
        db.commit()
        return {"ok": True}


@router.post("/api/backends/{backend_id}/clone", response_model=schemas.BackendOut)
def clone_backend(backend_id: int, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        source = db.get(models.Backend, backend_id)
        if not source:
            raise HTTPException(404, "Backend not found")
        clone = models.Backend(
            name=_next_clone_name(db, models.Backend, source.name),
            mode=source.mode,
            balance=source.balance,
            health_check=source.health_check,
            health_check_interval=source.health_check_interval,
            health_check_uri=source.health_check_uri,
            ssl_to_backend=source.ssl_to_backend,
            ssl_verify=source.ssl_verify,
            ssl_server_name=source.ssl_server_name,
            sticky_sessions=source.sticky_sessions, udp_timeout=source.udp_timeout,
            enabled=False,
            extra_config=source.extra_config,
            extra_nginx=source.extra_nginx, extra_caddy=source.extra_caddy,
            forward_headers=source.forward_headers,
            security_headers=source.security_headers,
            compression=source.compression,
            maintenance=source.maintenance,
            maintenance_message=source.maintenance_message,
            rate_limit=source.rate_limit,
            allow_networks=source.allow_networks,
            auth_users_json=source.auth_users_json,
            title=source.title,
            sso=source.sso,
            sso_users=source.sso_users,
            sso_open_paths=source.sso_open_paths,
            status_page=source.status_page,
        )
        db.add(clone)
        db.flush()
        for server in source.servers:
            db.add(models.Server(
                backend_id=clone.id,
                name=server.name,
                address=server.address,
                port=server.port,
                weight=server.weight,
                max_connections=server.max_connections,
                check=server.check,
                ssl=server.ssl,
                enabled=server.enabled,
                container=server.container,
            ))
        db.commit()
        db.refresh(clone)
        return clone
