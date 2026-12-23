import re
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from .. import haproxy, models, schemas
from ..config_parser import parse_haproxy_config, read_current_config
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK
from .frontends import _frontend_bind_conflict

router = APIRouter()


@router.get("/api/import/current")
def get_current_config():
    config = read_current_config()
    if not config:
        raise HTTPException(404, "No existing HAProxy config found at /etc/haproxy/haproxy.cfg")
    return {"config": config}


@router.post("/api/import/parse")
def parse_config(body: schemas.ConfigParseRequest):
    config_text = body.config
    try:
        parsed = parse_haproxy_config(config_text)
        return parsed
    except Exception as e:
        raise HTTPException(400, f"Parse error: {e}")


def _validated_backend(parsed: dict) -> schemas.BackendCreate:
    return schemas.BackendCreate(**parsed)


def _validated_frontend(parsed: dict) -> tuple[schemas.FrontendImport, list[schemas.RoutingRuleCreate]]:
    fields = {key: parsed[key] for key in schemas.FrontendImport.model_fields if key in parsed}
    rules = [
        schemas.RoutingRuleCreate(
            backend_id=1,  # resolved by name once the backends exist
            rule_type=rule["rule_type"],
            match_value=rule["match_value"],
            priority=priority,
        )
        for priority, rule in enumerate(parsed["routing_rules"])
    ]
    return schemas.FrontendImport(**fields), rules


def _imported_settings(db: Session, parsed: dict) -> dict[str, str]:
    """Settings present in the imported file, validated together with the rest."""
    current = {row.key: row.value for row in db.query(models.GlobalConfig).all()}
    imported = {**parsed["global"], **parsed["defaults"]}
    defaults = {
        "global_maxconn": "50000",
        "timeout_connect": "5s",
        "timeout_client": "50s",
        "timeout_server": "50s",
        "timeout_tunnel": "1h",
        "stats_enabled": "true",
        "stats_port": "8404",
        "stats_user": "admin",
        "global_extra": "",
        "defaults_extra": "",
    }
    candidate = schemas.SettingsUpdate(**{
        key: imported.get(key, current.get(key, default))
        for key, default in defaults.items()
    })
    return {key: str(getattr(candidate, key)) for key in imported}


def _attach_certificate(db: Session, frontend: models.Frontend, path: str | None) -> bool:
    """Reuse a certificate the manager already owns; imported paths are not adopted."""
    if not path:
        return False
    if frontend.ssl_crt_list:
        match = re.fullmatch(r"set-(\d+)-[a-f0-9]{16}\.txt", Path(path).name)
        if (
            match
            and Path(path).parent == haproxy.CRT_LIST_DIR
            and db.get(models.CertificateSet, int(match[1]))
        ):
            frontend.certificate_set_id = int(match[1])
            return True
        return False
    certificate = db.query(models.Certificate).filter(
        models.Certificate.combined_path == path
    ).first()
    if certificate:
        frontend.ssl_cert_id = certificate.id
    return certificate is not None


@router.post("/api/import/apply")
def import_config(body: schemas.ConfigImportRequest, db: Session = Depends(get_db)):
    try:
        parsed = parse_haproxy_config(body.config)
    except Exception as e:
        raise HTTPException(400, f"Parse error: {e}") from e
    warnings = parsed["warnings"]

    try:
        backends = [_validated_backend(item) for item in parsed["backends"]]
        frontends = [(item, *_validated_frontend(item)) for item in parsed["frontends"]]
        settings = _imported_settings(db, parsed)
    except (ValidationError, ValueError, KeyError) as exc:
        raise HTTPException(400, f"Imported configuration failed validation: {exc}") from exc

    with FRONTEND_WRITE_LOCK:
        if body.clear_existing:
            db.query(models.PassthroughRoute).delete()
            db.query(models.RoutingRule).delete()
            db.query(models.Frontend).delete()
            db.query(models.Server).delete()
            db.query(models.Backend).delete()
            db.flush()

        for key, value in settings.items():
            existing = db.query(models.GlobalConfig).filter(models.GlobalConfig.key == key).first()
            if existing:
                existing.value = value
            else:
                db.add(models.GlobalConfig(key=key, value=value))

        backend_ids = {row.name: row.id for row in db.query(models.Backend).all()}
        imported_backends = 0
        for data in backends:
            if data.name in backend_ids:
                warnings.append(f"Backend '{data.name}' already exists and was left unchanged")
                continue
            backend = models.Backend(**data.model_dump(exclude={"servers"}))
            backend.servers = [models.Server(**server.model_dump()) for server in data.servers]
            db.add(backend)
            db.flush()
            backend_ids[data.name] = backend.id
            imported_backends += 1

        imported_frontends = 0
        for item, data, rules in frontends:
            if db.query(models.Frontend).filter(models.Frontend.name == data.name).first():
                warnings.append(f"Frontend '{data.name}' already exists and was left unchanged")
                continue
            frontend = models.Frontend(
                **data.model_dump(),
                default_backend_id=backend_ids.get(item["default_backend_name"]),
            )
            if data.ssl_enabled and not _attach_certificate(db, frontend, item["ssl_cert_path"]):
                frontend.enabled = False
                warnings.append(
                    f"Frontend '{data.name}' was imported as disabled: select its certificate "
                    f"(was {item['ssl_cert_path'] or 'not specified'}) and enable it"
                )
            if frontend.enabled and _frontend_bind_conflict(db, data.bind_address, data.bind_port):
                frontend.enabled = False
                warnings.append(
                    f"Frontend '{data.name}' was imported as disabled: its bind address is in use"
                )
            for rule, source in zip(rules, item["routing_rules"]):
                backend_id = backend_ids.get(source["backend_name"])
                if backend_id:
                    frontend.routing_rules.append(models.RoutingRule(
                        **{**rule.model_dump(), "backend_id": backend_id}
                    ))
            db.add(frontend)
            db.flush()
            imported_frontends += 1
        db.commit()

    return {
        "ok": True,
        "imported_backends": imported_backends,
        "imported_frontends": imported_frontends,
        "warnings": warnings,
        "message": f"Imported {imported_frontends} frontends, {imported_backends} backends",
    }
