import re
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from .. import containers, journal, models, runtime, schemas, sitecheck, trace
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK
from ..metrics import collector
from ..privileged import PrivilegedOperationError
from .common import protection_values, refuse_lost_name, refuse_reserved_name, rule_hides, rule_host
from .frontends import _raise_bind_conflict

router = APIRouter()


def parse_target(value: str) -> tuple[str, str, int]:
    """Split "http://10.0.0.5:8080" or "10.0.0.5:8080" into scheme, host, port."""
    raw = value.strip()
    try:
        parts = urlsplit(raw if "://" in raw else f"//{raw}")
        port = parts.port
    except ValueError as exc:
        raise HTTPException(400, "The address or port of the target is not valid") from exc
    if parts.scheme not in {"", "http", "https"} or not parts.hostname:
        raise HTTPException(400, "Enter the target as http://10.0.0.5:8080")
    if parts.path not in {"", "/"} or parts.query:
        raise HTTPException(400, "The target must not contain a path")
    scheme = parts.scheme
    return scheme, parts.hostname, port or (443 if scheme == "https" else 80)


def free_name(db: Session, base: str) -> str:
    """HAProxy 3.3 wants the names of services and entry points to differ as well."""
    taken = {name for kind in (models.Backend, models.Frontend) for name, in db.query(kind.name)}
    return next(name for name in (base, *(f"{base[:94]}-{number}" for number in range(2, 10_000)))
                if name not in taken and not schemas.is_reserved_name(name))


def place_rule(rules: list[models.RoutingRule], new: models.RoutingRule, first: bool = False) -> None:
    """The first matching rule wins, so the special ones have to stand before the general ones."""
    position = 0 if first else next((
        index for index, rule in enumerate(rules) if rule_hides(rule, new) and not rule_hides(new, rule)
    ), len(rules))
    for index, rule in enumerate([*rules[:position], new, *rules[position:]]):
        rule.priority = index * 10


def _refuse_address(db: Session, frontend: models.Frontend, rule: models.RoutingRule) -> None:
    """Addresses nobody could reach, or with which nothing could be applied any more."""
    if frontend.mode != "http" or not frontend.ssl_enabled:
        return
    host = rule_host(rule)
    refuse_lost_name(db, host, frontend.id)
    if rule.rule_type == "host" and frontend.ssl_crt_list and not trace.covering_certificate(frontend, host):
        raise HTTPException(
            400, f"None of the certificates of '{frontend.name}' covers '{host}'; add one that does to the entry point first",
        )


@router.post("/api/services/probe")
def probe_target(body: schemas.ProbeRequest):
    """Find out whether an application answers and whether it speaks TLS."""
    scheme, host, port = parse_target(body.target)
    attempts = [scheme == "https"] if scheme else [False, True]
    result: dict = {}
    for tls in attempts:
        result = sitecheck.probe(host, port, tls=tls, host=host, certificate=tls)
        result["scheme"] = "https" if tls else "http"
        # Many TLS servers answer plain HTTP with 400 instead of closing.
        if result["status"] and not (result["status"] == 400 and not tls and len(attempts) > 1):
            break
    return {"host": host, "port": port, **result}


@router.post("/api/services/publish")
def publish_service(body: schemas.ServicePublish, db: Session = Depends(get_db)):
    scheme, host, port = parse_target(body.target)
    if body.container and containers.resolve(body.container) != (host.strip("[]"), port):
        raise HTTPException(409, f"The container {body.container} is no longer at this address; choose it again")
    with FRONTEND_WRITE_LOCK:
        frontend = db.get(models.Frontend, body.frontend_id)
        if not frontend or frontend.mode != "http":
            raise HTTPException(400, "Choose an HTTP entry point")
        base = body.name or re.sub(r"[^A-Za-z0-9_.-]+", "-", body.hostname.split(".")[0]) or "service"
        if body.name:
            refuse_reserved_name(body.name)
        if body.name and db.query(models.Backend).filter_by(name=body.name).first():
            raise HTTPException(400, f"Service '{body.name}' already exists")
        if body.name and db.query(models.Frontend).filter_by(name=base).first():
            raise HTTPException(400, f"An entry point is already called '{base}'; give the service another name")
        base = free_name(db, base)
        with_path = body.path != "/"
        rules = sorted(frontend.routing_rules, key=lambda rule: (rule.priority, rule.id))
        for rule in rules:
            same_host = rule.rule_type == "host" and rule.match_value.lower() == body.hostname
            same_path = (
                rule.rule_type == "path_prefix" and rule.match_host.lower() == body.hostname
                and rule.match_value.lower() == body.path.lower()
            )
            if same_path if with_path else same_host:
                raise HTTPException(
                    409, f"'{body.hostname}{body.path if with_path else ''}' is already published by '{rule.backend.name}'"
                )
        new_rule = models.RoutingRule(
            frontend_id=frontend.id, rule_type="path_prefix" if with_path else "host",
            match_value=body.path if with_path else body.hostname,
            match_host=body.hostname if with_path else "",
        )
        _refuse_address(db, frontend, new_rule)
        fields = body.model_dump(include=set(schemas.ProtectionFields.model_fields))
        try:
            data = schemas.BackendCreate(
                name=base, mode="http", health_check=body.health_check,
                ssl_to_backend=scheme == "https", ssl_verify=body.ssl_verify,
                servers=[{"name": "main", "address": host, "port": port, "container": body.container}],
                **fields,
            )
        except ValidationError as exc:
            raise HTTPException(400, exc.errors()[0]["msg"]) from exc
        backend = models.Backend(
            **data.model_dump(exclude={"servers", *schemas.ProtectionFields.model_fields}),
            **protection_values(data, None),
        )
        backend.servers = [models.Server(**server.model_dump(exclude_none=True)) for server in data.servers]
        db.add(backend)
        db.flush()
        new_rule.backend_id = backend.id
        place_rule(rules, new_rule)
        db.add(new_rule)
        db.commit()
        covered = not frontend.ssl_enabled or bool(trace.covering_certificate(frontend, body.hostname))
        return {"id": backend.id, "name": backend.name, "certificate_covered": covered}


@router.post("/api/services/port")
def publish_port(body: schemas.PortPublish, db: Session = Depends(get_db)):
    """A service and its own entry point for a protocol without host names."""
    protocols = ["tcp", "udp"] if body.protocol == "both" else [body.protocol]
    with FRONTEND_WRITE_LOCK:
        created = []
        for protocol in protocols:
            name = f"{body.name}-{protocol}" if len(protocols) > 1 else body.name
            refuse_reserved_name(name)
            for kind, value in ((models.Backend, name), (models.Frontend, name),
                                (models.Frontend, f"front-{name}"), (models.Backend, f"front-{name}")):
                if db.query(kind).filter_by(name=value).first():
                    raise HTTPException(400, f"The name '{value}' is already taken")
            if len(name) > 94:
                raise HTTPException(400, "The name is too long: up to 90 characters are possible here")
            _raise_bind_conflict(db, "*", body.port, wanted={protocol})
            try:
                data = schemas.BackendCreate(
                    name=name, mode=protocol, health_check=False, udp_timeout=body.udp_timeout,
                    allow_networks=body.allow_networks,
                    servers=[{"name": "main", "address": body.address, "port": body.target_port}],
                )
            except ValidationError as exc:
                raise HTTPException(400, exc.errors()[0]["msg"]) from exc
            backend = models.Backend(
                **data.model_dump(exclude={"servers", *schemas.ProtectionFields.model_fields}),
                **protection_values(data, None),
            )
            backend.servers = [models.Server(**server.model_dump(exclude_none=True)) for server in data.servers]
            db.add(backend)
            db.flush()
            db.add(models.Frontend(
                name=f"front-{name}", bind_address="*", bind_port=body.port, mode=protocol,
                default_backend_id=backend.id,
            ))
            created.append(backend)
        db.commit()
        return {"id": created[0].id, "names": [backend.name for backend in created]}


@router.post("/api/services/rdp")
def publish_computer(body: schemas.ComputerPublish, db: Session = Depends(get_db)):
    """A computer for Remote Desktop, chosen by name behind a port shared by all of them."""
    with FRONTEND_WRITE_LOCK:
        entry = db.query(models.Frontend).filter_by(rdp=True, bind_port=body.port, enabled=True).first()
        if not entry and body.convert:
            entry = db.query(models.Frontend).filter_by(mode="tcp", bind_port=body.port, enabled=True).first()
        for rule in entry.routing_rules if entry else ():
            if rule.match_value.lower() == body.hostname:
                raise HTTPException(409, f"'{body.hostname}' already leads to '{rule.backend.name}'")
        try:
            data = schemas.BackendCreate(
                name=free_name(db, f"rdp-{body.hostname.split('.')[0]}"), mode="tcp", health_check=False,
                health_check_interval="30s", allow_networks=body.allow_networks,
                servers=[{"name": "main", "address": body.address, "port": body.target_port}],
            )
        except ValidationError as exc:
            raise HTTPException(400, exc.errors()[0]["msg"]) from exc
        if not entry:
            _raise_bind_conflict(db, "*", body.port)
            entry = models.Frontend(name=free_name(db, "front-rdp"), bind_address="*", bind_port=body.port, mode="tcp", rdp=True)
            db.add(entry)
        elif not entry.rdp:
            # Whoever gives no name still gets to the service it had before.
            entry.rdp, entry.ssl_enabled, entry.ssl_crt_list, entry.ssl_strict_sni = True, False, False, False
            entry.ssl_cert_id = entry.certificate_set_id = None
            entry.certificate_links.clear()
        backend = models.Backend(
            **data.model_dump(exclude={"servers", *schemas.ProtectionFields.model_fields}),
            **protection_values(data, None),
        )
        backend.servers = [models.Server(**server.model_dump(exclude_none=True)) for server in data.servers]
        db.add(backend)
        db.flush()
        last = max((rule.priority for rule in entry.routing_rules), default=-10)
        db.add(models.RoutingRule(
            frontend_id=entry.id, backend_id=backend.id, rule_type="sni", match_value=body.hostname, priority=last + 10,
        ))
        db.commit()
        return {"id": backend.id, "name": backend.name, "frontend_id": entry.id}


@router.post("/api/routes", response_model=schemas.RoutingRuleOut)
def add_route(body: schemas.RouteCreate, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        frontend, backend = db.get(models.Frontend, body.frontend_id), db.get(models.Backend, body.backend_id)
        if not frontend or not backend:
            raise HTTPException(404, "Entry point or service not found")
        if frontend.enabled and not backend.enabled:
            raise HTTPException(400, f"'{backend.name}' is switched off; switch it on first")
        try:
            body.refuse_hopeless()
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if frontend.mode == "udp" or (frontend.mode == "tcp") != (body.rule_type == "sni"):
            raise HTTPException(400, "This kind of rule does not fit the entry point")
        if backend.mode == "udp":
            raise HTTPException(400, f"'{backend.name}' is a UDP service and needs an entry point of its own")
        rules = sorted(frontend.routing_rules, key=lambda rule: (rule.priority, rule.id))
        for rule in rules:
            if (rule.rule_type, rule.match_value.lower(), rule.match_host) == (
                body.rule_type, body.match_value.lower(), body.match_host
            ):
                raise HTTPException(409, f"This address already leads to '{rule.backend.name}'")
        rule = models.RoutingRule(**body.model_dump(exclude={"first", "priority"}))
        _refuse_address(db, frontend, rule)
        place_rule(rules, rule, body.first)
        db.add(rule)
        db.commit()
        db.refresh(rule)
        return rule


@router.delete("/api/routes/{rule_id}")
def delete_route(rule_id: int, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        rule = db.get(models.RoutingRule, rule_id)
        if not rule:
            raise HTTPException(404, "Rule not found")
        db.delete(rule)
        db.commit()
    return {"ok": True}


@router.post("/api/runtime/server")
def set_server_state(body: schemas.ServerStateRequest):
    try:
        message = runtime.set_server(body.backend, body.server, body.state)
    except PrivilegedOperationError as exc:
        raise HTTPException(400, str(exc)) from exc
    journal.add_event("server_state", "info", f"{body.backend}/{body.server}", state=body.state)
    collector.wake()
    return {"ok": True, "message": message}
