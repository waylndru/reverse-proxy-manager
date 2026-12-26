import re
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import ValidationError
from sqlalchemy.orm import Session

from .. import changes, models, schemas, storage
from ..config_parser import parse_haproxy_config, read_current_config, rename_service
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK
from ..safety import protocols
from ..topology import statistics_port
from .frontends import _frontend_bind_conflict

router = APIRouter()


@router.get("/api/import/current")
def get_current_config(request: Request):
    config = read_current_config()
    if not config:
        raise HTTPException(404, "No existing HAProxy config found at /etc/haproxy/haproxy.cfg")
    # The owner may need the passwords for the import, another manager may not see them.
    return {"config": changes._mask(config) if getattr(request.state, "controller_id", 0) else config}


@router.post("/api/import/parse")
def parse_config(body: schemas.ConfigParseRequest):
    config_text = body.config
    try:
        parsed = parse_haproxy_config(config_text)
        _separate_names(parsed)
        return parsed
    except Exception as e:
        raise HTTPException(400, f"Parse error: {e}")


def _free_name(prefix: str, name: str, taken: set[str]) -> str:
    return next(
        candidate for number in range(1, 10_000)
        if (candidate := f"{prefix}-{name[:88]}{'' if number == 1 else f'-{number}'}") not in taken
    )


def _separate_names(parsed: dict, saved_services: set[str] = frozenset(), saved_entries: set[str] = frozenset()) -> None:
    """HAProxy 3.3 no longer accepts a frontend and a backend with the same name, and some names
    belong to the manager. What is saved already keeps its name."""
    taken = {item["name"] for item in [*parsed["frontends"], *parsed["backends"]]}
    for item in parsed["backends"]:
        old = item["name"]
        reserved = schemas.is_reserved_name(old)
        if old not in saved_services and (reserved or old in saved_entries):
            name = _free_name("service", old, taken | saved_entries)
            taken.add(name)
            reason = "the manager itself uses this name" if reserved else "an entry point has the same name"
            parsed["warnings"].append(f"Backend '{old}' was renamed to '{name}': {reason}")
            item["name"] = name
            rename_service(parsed, old, name)
    services = {item["name"] for item in parsed["backends"]} | saved_services
    for item in parsed["frontends"]:
        old = item["name"]
        reserved = schemas.is_reserved_name(old)
        if old not in saved_entries and (reserved or old in services):
            name = _free_name("front", old, taken | saved_services)
            taken.add(name)
            reason = "the manager itself uses this name" if reserved else "a backend has the same name"
            parsed["warnings"].append(f"Frontend '{old}' was renamed to '{name}': {reason}")
            item["name"] = name


def _validated_backend(parsed: dict) -> schemas.BackendCreate:
    return schemas.BackendCreate(**parsed)


def _validated_frontend(parsed: dict) -> tuple[schemas.FrontendImport, list[schemas.RoutingRuleCreate]]:
    fields = {key: parsed[key] for key in schemas.FrontendImport.model_fields if key in parsed}
    rules = [
        schemas.RoutingRuleCreate(
            backend_id=1,  # resolved by name once the backends exist
            rule_type=rule["rule_type"],
            match_value=rule["match_value"],
            match_host=rule.get("match_host", ""),
            priority=priority,
        )
        for priority, rule in enumerate(parsed["routing_rules"])
    ]
    return schemas.FrontendImport(**fields), rules


def _imported_settings(db: Session, parsed: dict) -> dict[str, str]:
    """Settings present in the imported file, validated together with the rest."""
    current = {row.key: row.value for row in db.query(models.GlobalConfig).all()}
    imported = {**parsed["global"], **parsed["defaults"]}
    candidate = schemas.SettingsUpdate(**{
        key: imported.get(key, current.get(key, default))
        for key, default in models.DEFAULT_SETTINGS.items()
        if key in schemas.SettingsUpdate.model_fields and (key != "stats_pass" or key in imported)
    })
    return {key: str(getattr(candidate, key)) for key in imported}


def _changed_settings(db: Session, settings: dict[str, str]) -> list[str]:
    """Settings of the file replace the saved ones, so the previous values are named."""
    current = {**models.DEFAULT_SETTINGS, **{row.key: row.value for row in db.query(models.GlobalConfig)}}
    return [
        f"Setting '{key}' was replaced; it was: {'; '.join((current[key] or '').splitlines()) or 'empty'}"
        for key, value in settings.items() if (current[key] or "").strip() != value.strip()
    ]


def _attach_certificate(db: Session, frontend: models.Frontend, path: str | None) -> bool:
    """Reuse a certificate the manager already owns; imported paths are not adopted."""
    if not path:
        return False
    if frontend.ssl_crt_list:
        match = re.fullmatch(r"set-(\d+)-[a-f0-9]{16}\.txt", Path(path).name)
        if (
            match
            and Path(path).parent == storage.CRT_LIST_DIR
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
    return save(db, parsed, body.clear_existing)


def _join(db: Session, frontend: models.Frontend, item: dict, rules: list, backend_ids: dict[str, int]) -> None:
    """New names for an entry point that is there already; what it has goes first."""
    known = {(rule.rule_type, rule.match_value, rule.match_host) for rule in frontend.routing_rules}
    start = max((rule.priority for rule in frontend.routing_rules), default=-1) + 1
    for number, (rule, source) in enumerate(zip(rules, item["routing_rules"])):
        if (rule.rule_type, rule.match_value, rule.match_host) not in known and source["backend_name"] in backend_ids:
            frontend.routing_rules.append(models.RoutingRule(
                **{**rule.model_dump(), "backend_id": backend_ids[source["backend_name"]], "priority": start + number},
            ))
    lines = [line for line in item["extra_config"].splitlines() if line not in (frontend.extra_config or "").splitlines()]
    frontend.extra_config = "\n".join([*(frontend.extra_config or "").splitlines(), *lines])


def _use_certificates(db: Session, frontend: models.Frontend, identifiers: list[int]) -> bool:
    """The first of them is for visitors that name no site."""
    if not identifiers:
        return False
    frontend.ssl_crt_list = len(identifiers) > 1
    if not frontend.ssl_crt_list:
        frontend.ssl_cert_id = identifiers[0]
        return True
    taken = {name for name, in db.query(models.CertificateSet.name)}
    group = models.CertificateSet(
        name=frontend.name if frontend.name not in taken else _free_name("moved", frontend.name, taken),
        default_certificate_id=identifiers[0],
    )
    group.certificate_links = [
        models.CertificateSetCertificate(certificate_id=identifier, sort_order=position)
        for position, identifier in enumerate(identifiers)
    ]
    db.add(group)
    db.flush()
    frontend.certificate_set_id = group.id
    return True


def save(db: Session, parsed: dict, clear_existing: bool = False, check=None) -> dict:
    """Store what was read from a configuration. ``check`` may still refuse all of it with a ValueError."""
    warnings = parsed["warnings"]
    if clear_existing:
        _separate_names(parsed)
    else:
        _separate_names(parsed, *({name for name, in db.query(kind.name)} for kind in (models.Backend, models.Frontend)))

    try:
        backends = [_validated_backend(item) for item in parsed["backends"]]
        frontends = [(item, *_validated_frontend(item)) for item in parsed["frontends"]]
        settings = _imported_settings(db, parsed)
    except (ValidationError, ValueError, KeyError) as exc:
        raise HTTPException(400, f"Imported configuration failed validation: {exc}") from exc
    warnings.extend(
        f"Setting '{key}' had no limit (0) and is {settings[key]} now"
        for key in parsed["defaults"] if settings[key] == schemas.NO_TIMEOUT != parsed["defaults"][key]
    )

    with FRONTEND_WRITE_LOCK:
        if clear_existing:
            db.query(models.PassthroughRoute).delete()
            db.query(models.RoutingRule).delete()
            db.query(models.Frontend).delete()
            db.query(models.Server).delete()
            db.query(models.Backend).delete()
            db.flush()
        else:
            warnings.extend(_changed_settings(db, settings))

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
            backend = models.Backend(**data.model_dump(exclude={"servers", "auth_users"}))
            backend.servers = [models.Server(**server.model_dump(exclude_none=True)) for server in data.servers]
            db.add(backend)
            db.flush()
            backend_ids[data.name] = backend.id
            imported_backends += 1

        imported_frontends = 0
        for item, data, rules in frontends:
            if item.get("into"):
                _join(db, db.get(models.Frontend, item["into"]), item, rules, backend_ids)
                imported_frontends += 1
                continue
            if db.query(models.Frontend).filter(models.Frontend.name == data.name).first():
                parsed["warnings"].append(f"Frontend '{data.name}' already exists and was left unchanged")
                continue
            frontend = models.Frontend(
                **data.model_dump(),
                default_backend_id=backend_ids.get(item["default_backend_name"]),
            )
            if data.ssl_enabled and not (
                _use_certificates(db, frontend, item["certificate_ids"]) if "certificate_ids" in item
                else _attach_certificate(db, frontend, item["ssl_cert_path"])
            ):
                frontend.enabled = False
                warnings.append(
                    f"Frontend '{data.name}' was imported as disabled: select its certificate "
                    f"(was {item['ssl_cert_path'] or 'not specified'}) and enable it"
                )
            if frontend.enabled and _frontend_bind_conflict(
                db, data.bind_address, data.bind_port, wanted=protocols(data)
            ):
                frontend.enabled = False
                warnings.append(
                    f"Frontend '{data.name}' was imported as disabled: its bind address is in use"
                )
            if frontend.enabled and data.bind_port == statistics_port(db):
                frontend.enabled = False
                warnings.append(
                    f"Frontend '{data.name}' was imported as disabled: port {data.bind_port} belongs to the "
                    "statistics page of HAProxy"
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
        if check:
            try:
                check()
            except Exception:
                db.rollback()
                raise
        db.commit()

    return {
        "ok": True,
        "imported_backends": imported_backends,
        "imported_frontends": imported_frontends,
        "warnings": warnings,
        "message": f"Imported {imported_frontends} frontends, {imported_backends} backends",
    }
