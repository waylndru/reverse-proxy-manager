from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import certificate_sets, models, schemas
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK
from ..safety import bind_addresses_overlap, protocols
from ..topology import statistics_port
from .common import _frontend_passthrough_blockers
from .common import _next_clone_name, refuse_lost_name, refuse_reserved_name, rule_host

router = APIRouter()


def _frontend_bind_conflict(
    db: Session,
    bind_address: str,
    bind_port: int,
    exclude_id: int | None = None,
    wanted: set[str] = frozenset({"tcp"}),
) -> models.Frontend | None:
    query = db.query(models.Frontend).filter(
        models.Frontend.enabled == True,
        models.Frontend.bind_port == bind_port,
    )
    if exclude_id is not None:
        query = query.filter(models.Frontend.id != exclude_id)
    for frontend in query.all():
        if wanted & protocols(frontend) and bind_addresses_overlap(bind_address, frontend.bind_address):
            return frontend
    return None


def _raise_bind_conflict(
    db: Session,
    bind_address: str,
    bind_port: int,
    exclude_id: int | None = None,
    wanted: set[str] = frozenset({"tcp"}),
) -> None:
    conflict = _frontend_bind_conflict(db, bind_address, bind_port, exclude_id, wanted)
    if conflict:
        raise HTTPException(
            409,
            {
                "code": "bind_conflict",
                "message": (
                    f"Bind {bind_address}:{bind_port} conflicts with frontend "
                    f"'{conflict.name}' ({conflict.bind_address}:{conflict.bind_port})"
                ),
                "frontend": {
                    "id": conflict.id,
                    "name": conflict.name,
                    "bind_address": conflict.bind_address,
                    "bind_port": conflict.bind_port,
                },
            },
        )
    if "tcp" in wanted and bind_port == statistics_port(db):
        raise HTTPException(
            409, f"Port {bind_port} belongs to the statistics page of HAProxy; "
                 "choose another one or change the page in the settings",
        )


def _frontend_certificates(
    db: Session,
    data: schemas.FrontendCreate,
) -> list[models.Certificate]:
    if not data.ssl_enabled:
        return []
    if data.ssl_crt_list:
        if data.ssl_certificate_set_id is not None:
            certificate_set = db.get(
                models.CertificateSet,
                data.ssl_certificate_set_id,
            )
            if not certificate_set:
                raise HTTPException(400, "Certificate set not found")
            try:
                certificates = (
                    certificate_sets.ordered_named_set_certificates(
                        certificate_set
                    )
                )
                certificate_sets.validate_certificate_set(
                    certificates,
                    certificate_set.default_certificate_id,
                    [
                        rule.match_value
                        for rule in data.routing_rules
                        if rule.rule_type == "host"
                    ],
                )
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
            return certificates
        certificates = db.query(models.Certificate).filter(
            models.Certificate.id.in_(data.ssl_certificate_ids)
        ).all()
        if len(certificates) != len(data.ssl_certificate_ids):
            found = {certificate.id for certificate in certificates}
            missing = sorted(set(data.ssl_certificate_ids) - found)
            raise HTTPException(400, f"Certificate IDs not found: {missing}")
        hostnames = [
            rule.match_value
            for rule in data.routing_rules
            if rule.rule_type == "host"
        ]
        try:
            certificate_sets.validate_certificate_set(
                certificates,
                data.ssl_default_certificate_id,
                hostnames,
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return certificates
    certificate = db.get(models.Certificate, data.ssl_cert_id)
    if not certificate:
        raise HTTPException(400, "SSL certificate not found")
    if not certificate.combined_path or not Path(certificate.combined_path).is_file():
        raise HTTPException(
            400,
            f"Certificate '{certificate.domain}' has no readable combined PEM file",
        )
    return [certificate]


def _validate_frontend_references(db: Session, data: schemas.FrontendCreate) -> None:
    if data.default_backend_id is not None:
        backend = db.get(models.Backend, data.default_backend_id)
        if backend is None:
            raise HTTPException(400, f"Backend '{data.default_backend_id}' not found")
        if (backend.mode == "udp") != (data.mode == "udp"):
            raise HTTPException(400, "A UDP entry and its service must both be UDP")
    for rule in data.routing_rules:
        backend = db.get(models.Backend, rule.backend_id)
        if backend is None:
            raise HTTPException(400, f"Backend '{rule.backend_id}' not found")
        if (backend.mode == "udp") != (data.mode == "udp"):
            raise HTTPException(400, "A UDP entry and its service must both be UDP")


def _check_rules(db: Session, data: schemas.FrontendCreate, frontend: models.Frontend | None = None) -> None:
    known = {(rule.rule_type, rule.match_value, rule.match_host) for rule in frontend.routing_rules} if frontend else ()
    for rule in data.routing_rules:
        if (rule.rule_type, rule.match_value, rule.match_host) in known:
            continue
        try:
            rule.refuse_hopeless()
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if data.mode == "http" and data.ssl_enabled:
            refuse_lost_name(db, rule_host(rule), frontend.id if frontend else None)


def _refuse_to_lose_passthrough(db: Session, frontend: models.Frontend, data: schemas.FrontendCreate) -> None:
    """Names that are passed through encrypted only work where TLS arrives."""
    if data.mode == "http" and data.ssl_enabled:
        return
    names = [route.name for route in db.query(models.PassthroughRoute).filter_by(frontend_id=frontend.id, enabled=True)]
    if names:
        raise HTTPException(
            409, f"'{frontend.name}' passes encrypted sites through: {', '.join(names)}. "
                 "Delete them or switch them off first, or leave HTTPS on",
        )


def _refuse_name_of_service(db: Session, name: str) -> None:
    """HAProxy 3.3 no longer accepts an entry and a service with the same name."""
    refuse_reserved_name(name)
    if db.query(models.Backend).filter_by(name=name).first():
        raise HTTPException(400, f"A service is already called '{name}'; give the entry point another name")


def _replace_frontend_certificate_links(
    frontend: models.Frontend,
    data: schemas.FrontendCreate,
) -> None:
    frontend.certificate_links.clear()
    if not (data.ssl_enabled and data.ssl_crt_list):
        return
    if data.ssl_certificate_set_id is not None:
        return
    for position, certificate_id in enumerate(data.ssl_certificate_ids):
        frontend.certificate_links.append(
            models.FrontendCertificate(
                certificate_id=certificate_id,
                is_default=certificate_id == data.ssl_default_certificate_id,
                sort_order=position,
            )
        )


@router.get("/api/frontends", response_model=list[schemas.FrontendOut])
def list_frontends(db: Session = Depends(get_db)):
    return db.query(models.Frontend).all()


@router.post("/api/frontends", response_model=schemas.FrontendOut)
def create_frontend(data: schemas.FrontendCreate, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        existing = db.query(models.Frontend).filter(models.Frontend.name == data.name).first()
        if existing:
            raise HTTPException(400, f"Frontend '{data.name}' already exists")
        _refuse_name_of_service(db, data.name)
        if data.enabled:
            _raise_bind_conflict(db, data.bind_address, data.bind_port, wanted=protocols(data))
        _frontend_certificates(db, data)
        _validate_frontend_references(db, data)
        _check_rules(db, data)

        fe = models.Frontend(
            name=data.name, bind_address=data.bind_address, bind_port=data.bind_port,
            mode=data.mode, ssl_enabled=data.ssl_enabled,
            ssl_cert_id=None if data.ssl_crt_list else data.ssl_cert_id,
            certificate_set_id=(
                data.ssl_certificate_set_id if data.ssl_crt_list else None
            ),
            ssl_crt_list=data.ssl_crt_list, http_to_https=data.http_to_https,
            ssl_strict_sni=data.ssl_strict_sni, http3=data.http3, rdp=data.rdp,
            default_backend_id=data.default_backend_id, maxconn=data.maxconn,
            enabled=data.enabled, extra_config=data.extra_config,
            extra_nginx=data.extra_nginx, extra_caddy=data.extra_caddy,
        )
        db.add(fe)
        db.flush()
        _replace_frontend_certificate_links(fe, data)

        for rule_data in data.routing_rules:
            rule = models.RoutingRule(frontend_id=fe.id, **rule_data.model_dump())
            db.add(rule)

        db.commit()
        db.refresh(fe)
        return fe


@router.put("/api/frontends/{frontend_id}", response_model=schemas.FrontendOut)
def update_frontend(frontend_id: int, data: schemas.FrontendCreate, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        fe = db.get(models.Frontend, frontend_id)
        if not fe:
            raise HTTPException(404, "Frontend not found")

        dup = db.query(models.Frontend).filter(
            models.Frontend.name == data.name, models.Frontend.id != frontend_id
        ).first()
        if dup:
            raise HTTPException(400, f"Frontend '{data.name}' already exists")
        if data.name != fe.name:
            _refuse_name_of_service(db, data.name)
        if data.enabled:
            _raise_bind_conflict(
                db, data.bind_address, data.bind_port, exclude_id=frontend_id, wanted=protocols(data)
            )
        _refuse_to_lose_passthrough(db, fe, data)
        _frontend_certificates(db, data)
        _validate_frontend_references(db, data)
        _check_rules(db, data, fe)

        for key in ["name", "bind_address", "bind_port", "mode", "ssl_enabled",
                    "ssl_crt_list", "ssl_strict_sni", "http_to_https", "http3", "rdp",
                    "default_backend_id", "maxconn", "enabled", "extra_config",
                    "extra_nginx", "extra_caddy"]:
            setattr(fe, key, getattr(data, key))
        fe.ssl_cert_id = None if data.ssl_crt_list else data.ssl_cert_id
        fe.certificate_set_id = (
            data.ssl_certificate_set_id if data.ssl_crt_list else None
        )
        _replace_frontend_certificate_links(fe, data)

        # Rules keep their numbers: the inner ports of an RDP entry are made of them, and
        # an entry saved without a change must not count as changed.
        left = list(fe.routing_rules)
        for rule_data in data.routing_rules:
            rule = next((
                item for item in left if (item.rule_type, item.match_value, item.match_host)
                == (rule_data.rule_type, rule_data.match_value, rule_data.match_host)
            ), None)
            if rule is None:
                db.add(models.RoutingRule(frontend_id=fe.id, **rule_data.model_dump()))
            else:
                left.remove(rule)
                rule.backend_id, rule.priority = rule_data.backend_id, rule_data.priority
        for rule in left:
            db.delete(rule)

        db.commit()
        db.refresh(fe)
        return fe


@router.patch("/api/frontends/{frontend_id}/enabled", response_model=schemas.FrontendOut)
def set_frontend_enabled(
    frontend_id: int,
    data: schemas.FrontendEnabledUpdate,
    db: Session = Depends(get_db),
):
    """Save the desired frontend state without applying it."""
    with FRONTEND_WRITE_LOCK:
        frontend = db.get(models.Frontend, frontend_id)
        if not frontend:
            raise HTTPException(404, "Frontend not found")
        if data.enabled:
            if frontend.ssl_enabled and not (
                frontend.ssl_cert or frontend.certificate_set or frontend.certificate_links
            ):
                raise HTTPException(
                    409,
                    f"Frontend '{frontend.name}' has SSL enabled but no certificate; "
                    "edit it and select one first",
                )
            _raise_bind_conflict(
                db,
                frontend.bind_address,
                frontend.bind_port,
                exclude_id=frontend_id,
                wanted=protocols(frontend),
            )
        frontend.enabled = data.enabled
        db.commit()
        db.refresh(frontend)
        return frontend


@router.delete("/api/frontends/{frontend_id}")
def delete_frontend(frontend_id: int, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        fe = db.get(models.Frontend, frontend_id)
        if not fe:
            raise HTTPException(404, "Frontend not found")
        blockers = _frontend_passthrough_blockers(db, [fe])
        if blockers:
            raise HTTPException(
                409,
                {
                    "message": "Frontend is used by passthrough routes",
                    "blockers": blockers,
                },
            )
        db.delete(fe)
        db.commit()
        return {"ok": True}


@router.get("/api/frontends/bind-check")
def check_frontend_bind(
    bind_address: str,
    bind_port: int,
    exclude_id: int | None = None,
    udp: bool = False,
    db: Session = Depends(get_db),
):
    if not 1 <= bind_port <= 65535:
        raise HTTPException(400, "Port must be between 1 and 65535")
    conflict = _frontend_bind_conflict(
        db, bind_address, bind_port, exclude_id, {"udp"} if udp else {"tcp"}
    )
    if not conflict and not udp and bind_port == statistics_port(db):
        return {"available": False, "conflict": {"id": None, "name": "stats", "bind_address": "*", "bind_port": bind_port}}
    if not conflict:
        return {"available": True, "conflict": None}
    return {
        "available": False,
        "conflict": {
            "id": conflict.id,
            "name": conflict.name,
            "bind_address": conflict.bind_address,
            "bind_port": conflict.bind_port,
        },
    }


@router.post("/api/frontends/{frontend_id}/clone", response_model=schemas.FrontendOut)
def clone_frontend(frontend_id: int, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        source = db.get(models.Frontend, frontend_id)
        if not source:
            raise HTTPException(404, "Frontend not found")
        clone = models.Frontend(
            name=_next_clone_name(db, models.Frontend, source.name),
            bind_address=source.bind_address,
            bind_port=source.bind_port,
            mode=source.mode,
            ssl_enabled=source.ssl_enabled,
            ssl_cert_id=source.ssl_cert_id,
            ssl_crt_list=source.ssl_crt_list,
            certificate_set_id=source.certificate_set_id,
            ssl_strict_sni=source.ssl_strict_sni,
            http_to_https=source.http_to_https,
            http3=source.http3, rdp=source.rdp,
            default_backend_id=source.default_backend_id,
            maxconn=source.maxconn,
            enabled=False,
            extra_config=source.extra_config,
            extra_nginx=source.extra_nginx, extra_caddy=source.extra_caddy,
        )
        db.add(clone)
        db.flush()
        if source.certificate_set_id is None:
            for link in source.certificate_links:
                clone.certificate_links.append(models.FrontendCertificate(
                    certificate_id=link.certificate_id,
                    is_default=link.is_default,
                    sort_order=link.sort_order,
                ))
        for rule in source.routing_rules:
            db.add(models.RoutingRule(
                frontend_id=clone.id,
                backend_id=rule.backend_id,
                rule_type=rule.rule_type,
                match_value=rule.match_value,
                match_host=rule.match_host,
                priority=rule.priority,
            ))
        db.commit()
        db.refresh(clone)
        return clone
