import re
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from .. import journal, models, schemas, sitecheck, trace
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK
from ..metrics import collector
from ..privileged import PrivilegedOperationError, run_helper
from .common import _next_clone_name, protection_values

router = APIRouter()


def parse_target(value: str) -> tuple[str, str, int]:
    """Split "http://10.0.0.5:8080" or "10.0.0.5:8080" into scheme, host, port."""
    raw = value.strip()
    parts = urlsplit(raw if "://" in raw else f"//{raw}")
    try:
        port = parts.port
    except ValueError as exc:
        raise HTTPException(400, "The port of the target is not valid") from exc
    if parts.scheme not in {"", "http", "https"} or not parts.hostname:
        raise HTTPException(400, "Enter the target as http://10.0.0.5:8080")
    if parts.path not in {"", "/"} or parts.query:
        raise HTTPException(400, "The target must not contain a path")
    scheme = parts.scheme
    return scheme, parts.hostname, port or (443 if scheme == "https" else 80)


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
    with FRONTEND_WRITE_LOCK:
        frontend = db.get(models.Frontend, body.frontend_id)
        if not frontend or frontend.mode != "http":
            raise HTTPException(400, "Choose an HTTP entry point")
        base = body.name or re.sub(r"[^A-Za-z0-9_.-]+", "-", body.hostname.split(".")[0]) or "service"
        if body.name and db.query(models.Backend).filter_by(name=body.name).first():
            raise HTTPException(400, f"Service '{body.name}' already exists")
        if db.query(models.Backend).filter_by(name=base).first():
            base = _next_clone_name(db, models.Backend, base).replace("-copy", "-2", 1)
        with_path = body.path != "/"
        rules = sorted(frontend.routing_rules, key=lambda rule: (rule.priority, rule.id))
        for rule in rules:
            same_host = rule.rule_type == "host" and rule.match_value.lower() == body.hostname
            if same_host and not with_path:
                raise HTTPException(
                    409, f"'{body.hostname}' is already published by '{rule.backend.name}'"
                )
        fields = body.model_dump(include=set(schemas.ProtectionFields.model_fields))
        try:
            data = schemas.BackendCreate(
                name=base, mode="http", health_check=body.health_check,
                ssl_to_backend=scheme == "https", ssl_verify=body.ssl_verify,
                servers=[{"name": "main", "address": host, "port": port}],
                **fields,
            )
        except ValidationError as exc:
            raise HTTPException(400, exc.errors()[0]["msg"]) from exc
        backend = models.Backend(
            **data.model_dump(exclude={"servers", *schemas.ProtectionFields.model_fields}),
            **protection_values(data, None),
        )
        backend.servers = [models.Server(**server.model_dump()) for server in data.servers]
        db.add(backend)
        db.flush()
        new_rule = models.RoutingRule(
            frontend_id=frontend.id, backend_id=backend.id,
            rule_type="path_prefix" if with_path else "host",
            match_value=body.path if with_path else body.hostname,
            match_host=body.hostname if with_path else "",
        )
        # A path below a host only works in front of the rule for that whole host.
        rules = [new_rule, *rules] if with_path else [*rules, new_rule]
        for index, rule in enumerate(rules):
            rule.priority = index * 10
        db.add(new_rule)
        db.commit()
        covered = not frontend.ssl_enabled or bool(trace.covering_certificate(frontend, body.hostname))
        return {"id": backend.id, "name": backend.name, "certificate_covered": covered}


@router.post("/api/routes", response_model=schemas.RoutingRuleOut)
def add_route(body: schemas.RouteCreate, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        frontend = db.get(models.Frontend, body.frontend_id)
        if not frontend or not db.get(models.Backend, body.backend_id):
            raise HTTPException(404, "Entry point or service not found")
        if (frontend.mode == "tcp") != (body.rule_type == "sni"):
            raise HTTPException(400, "This kind of rule does not fit the entry point")
        rules = sorted(frontend.routing_rules, key=lambda rule: (rule.priority, rule.id))
        for rule in rules:
            if (rule.rule_type, rule.match_value.lower(), rule.match_host) == (
                body.rule_type, body.match_value.lower(), body.match_host
            ):
                raise HTTPException(409, f"This address already leads to '{rule.backend.name}'")
        rule = models.RoutingRule(**body.model_dump(exclude={"first", "priority"}))
        front = body.first or bool(body.match_host)
        for index, item in enumerate([rule, *rules] if front else [*rules, rule]):
            item.priority = index * 10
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
        message = run_helper("server-state", text_input=body.model_dump_json(), timeout=10)
    except PrivilegedOperationError as exc:
        raise HTTPException(400, str(exc)) from exc
    journal.add_event("server_state", "info", f"{body.backend}/{body.server}", state=body.state)
    collector.wake()
    return {"ok": True, "message": message}
