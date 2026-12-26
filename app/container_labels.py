"""Containers that say in their labels at which address they want to be published.

    rpm.host      photos.example.com, several separated by commas; nothing happens without it
    rpm.port      port of the program, needed only when the image has several
    rpm.path      /photos, for a site that shares its name with others
    rpm.scheme    https when the program expects it
    rpm.entry     entry point, otherwise the one with HTTPS on port 443
    rpm.title     name for people
    rpm.networks  the only networks that may come in
    rpm.people    only after signing in: names of people, or * for all of them

The labels are followed when the container appears and whenever they change. In between the
service belongs to the owner: what they change stays, and what they delete does not return.
"""

import json
import re
import time

from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from . import assistant, changes, containers, journal, models, portal, schemas, trace
from .locks import FRONTEND_WRITE_LOCK
from .routes import services as service_routes
from .routes.config import _finalize_storage

RECORDS = "containers_published"
KNOWN = {"host", "port", "path", "scheme", "entry", "title", "networks", "people"}
SECURE_PORTS = {443, 8443, 9443}
# What a container waits for right now; not worth keeping over a restart.
waiting: dict[str, str] = {}
_told: dict[str, str] = {}
_gone: dict[str, float] = {}
GONE_SECONDS = 45  # a container that is being replaced is away for a moment


class Wrong(ValueError):
    """Something in the labels that only the owner can put right."""


def _group(container: dict) -> str:
    """Several containers of one Compose service are servers of one service here."""
    if container["project"] and container["service"]:
        return f"{container['project']}/{container['service']}"
    return container["name"]


def wishes(found: list[dict]) -> dict[str, dict]:
    result: dict[str, dict] = {}
    for container in found:
        labels = container["labels"]
        if container["running"] and labels.get("host") and not container["one_off"]:
            wish = result.setdefault(_group(container), {"labels": labels, "containers": []})
            wish["containers"].append(container)
    return result


def read(wish: dict) -> dict:
    """The labels in the words of the manager."""
    labels, first = wish["labels"], wish["containers"][0]
    for other in wish["containers"][1:]:
        # Anybody who starts a container may call it part of a service. It must not get in or change the rules.
        if other["labels"] != labels or other["image"] != first["image"]:
            raise Wrong(f"{first['name']} and {other['name']} are one service but differ in their labels or image")
    unknown = sorted(set(labels) - KNOWN)
    if unknown:
        raise Wrong(f"unknown label rpm.{unknown[0]}")
    hosts = list(dict.fromkeys(name for name in re.split(r"[,\s]+", labels["host"].lower()) if name))
    known = {port for container in wish["containers"] for port in containers.places(container)}
    if labels.get("port"):
        if not labels["port"].isdigit() or not 1 <= int(labels["port"]) <= 65535:
            raise Wrong("rpm.port is not a port")
        port = int(labels["port"])
    elif len(known) == 1:
        port = known.pop()
    else:
        raise Wrong("say in rpm.port which port the program listens on")
    scheme = labels.get("scheme") or ("https" if port in SECURE_PORTS else "http")
    if scheme not in {"http", "https"}:
        raise Wrong("rpm.scheme is http or https")
    people = labels.get("people", "")
    return {
        "hosts": hosts, "port": port, "path": labels.get("path") or "/", "scheme": scheme,
        "entry": labels.get("entry", ""), "title": labels.get("title", ""), "networks": labels.get("networks", ""),
        "sso": bool(people), "people": "" if people == "*" else " ".join(re.split(r"[,\s]+", people)),
    }


def _records(db: Session) -> dict[str, dict]:
    try:
        return json.loads(containers.setting(db, RECORDS) or "{}")
    except ValueError:
        return {}


def _service(db: Session, record: dict) -> models.Backend | None:
    """Numbers are given again after a deletion, so the time counts as well."""
    backend = db.get(models.Backend, record["service"]) if record.get("service") else None
    return backend if backend and str(backend.created_at) == record.get("made") else None


def _servers(wish: dict, spec: dict) -> list[dict]:
    result = []
    for container in wish["containers"]:
        place = containers.place(container, spec["port"])
        if place is None:
            raise Wrong(f"{container['name']} has no address this server can reach")
        result.append({
            "name": container["name"], "address": place[0], "port": place[1],
            "container": f"{container['name']}:{spec['port']}",
        })
    return result


def _checked(db: Session, spec: dict, host: str, target: dict) -> tuple[schemas.ServicePublish, models.Frontend]:
    entry = assistant._find_entry(db, spec["entry"])
    address = f"[{target['address']}]" if ":" in target["address"] else target["address"]
    values = schemas.ServicePublish(
        hostname=host, path=spec["path"], target=f"{spec['scheme']}://{address}:{target['port']}",
        frontend_id=entry.id, allow_networks=spec["networks"], sso=spec["sso"], sso_users=spec["people"],
        title=spec["title"], container=target["container"],
    )
    if entry.ssl_enabled and not trace.covering_certificate(entry, values.hostname):
        raise Wrong(f"no certificate of {entry.name} covers {values.hostname}")
    return values, entry


def _check_people(db: Session, spec: dict) -> None:
    if not spec["sso"]:
        return
    if portal.load_portal(db) is None:
        raise Wrong("the sign-in page has no address yet, see People")
    known = {name for name, in db.query(models.PortalUser.username)}
    missing = sorted(set(spec["people"].split()) - known)
    if missing:
        raise Wrong(f"there is nobody called {missing[0]}, see People")


def _add_address(db: Session, backend: models.Backend, values: schemas.ServicePublish) -> None:
    below = values.path != "/"
    service_routes.add_route(schemas.RouteCreate(
        frontend_id=values.frontend_id, backend_id=backend.id, rule_type="path_prefix" if below else "host",
        match_value=values.path if below else values.hostname, match_host=values.hostname if below else "",
    ), db)


def _create(db: Session, spec: dict, servers: list[dict], group: str) -> models.Backend:
    checked = [_checked(db, spec, host, servers[0])[0] for host in spec["hosts"]]
    name = re.sub(r"[^A-Za-z0-9_.-]+", "-", group.rpartition("/")[2]).strip("-.") or "container"
    checked[0].name = service_routes.free_name(db, name[:90])
    backend = db.get(models.Backend, service_routes.publish_service(checked[0], db)["id"])
    for values in checked[1:]:
        _add_address(db, backend, values)
    for index, server in enumerate(servers):
        if index:
            db.add(models.Server(backend_id=backend.id, **server))
        else:
            backend.servers[0].name = server["name"]
    db.commit()
    return backend


def _change(db: Session, backend: models.Backend, before: dict, spec: dict, servers: list[dict]) -> None:
    """Only what the labels say differently than last time; the rest may be the work of the owner."""
    old = {(host, before["path"]) for host in before["hosts"]}
    new = {(host, spec["path"]) for host in spec["hosts"]}
    fresh = [_checked(db, spec, host, servers[0])[0] for host, _path in sorted(new)]
    for rule in db.query(models.RoutingRule).filter_by(backend_id=backend.id).all():
        below = rule.rule_type == "path_prefix"
        address = (rule.match_host, rule.match_value) if below else (rule.match_value, "/")
        if address in old and (address not in new or before["entry"] != spec["entry"]):
            db.delete(rule)
    db.flush()
    db.expire_all()
    there = {
        (rule.match_host, rule.match_value) if rule.rule_type == "path_prefix" else (rule.match_value, "/")
        for rule in db.query(models.RoutingRule).filter_by(backend_id=backend.id)
    }
    for values in fresh:
        if (values.hostname, values.path) not in there:
            _add_address(db, backend, values)
    if before["scheme"] != spec["scheme"]:
        backend.ssl_to_backend = spec["scheme"] == "https"
    if before["networks"] != spec["networks"]:
        backend.allow_networks = fresh[0].allow_networks
    if (before["sso"], before["people"]) != (spec["sso"], spec["people"]):
        backend.sso, backend.sso_users = spec["sso"], fresh[0].sso_users
    if before["title"] != spec["title"]:
        backend.title = fresh[0].title
    if before["port"] != spec["port"]:
        ports = {server["name"]: server for server in servers}
        for server in backend.servers:
            name = (server.container or "").rpartition(":")[0]
            if name in ports:
                server.address, server.port, server.container = (ports[name][key] for key in ("address", "port", "container"))
    db.commit()


def _missing(backend: models.Backend, wish: dict, spec: dict, found: list[dict]) -> tuple[list[dict], list[models.Server]]:
    """Servers to add and to remove after the number of containers changed."""
    there = {container["name"] for container in found}
    linked = {(server.container or "").rpartition(":")[0]: server for server in backend.servers if server.container}
    if not linked:
        return [], []  # the owner entered other servers
    add, now = [server for server in _servers(wish, spec) if server["name"] not in linked], time.monotonic()
    for name in [name for name in _gone if name in there]:
        del _gone[name]
    away = [name for name in linked if name not in there]
    return add, [linked[name] for name in away if now - _gone.setdefault(name, now) >= GONE_SECONDS]


def _resize(db: Session, backend: models.Backend, add: list[dict], gone: list[models.Server]) -> None:
    taken = {server.name for server in backend.servers if server not in gone}
    for server in gone:
        db.delete(server)
    for server in add:
        if server["name"] not in taken:
            db.add(models.Server(backend_id=backend.id, **server))
    db.commit()


REASONS = {"trial", "changes", "foreign"}  # to wait for the owner


def soon() -> bool:
    """Whether something is about to be possible: the owner may be ready, or a copy is gone for good."""
    now = time.monotonic()
    return bool(REASONS.intersection(waiting.values())) or any(now - since < GONE_SECONDS + 10 for since in _gone.values())


def _not_now(db: Session) -> str:
    """Why nothing can be applied without taking somebody's unfinished work along."""
    if changes.pending() is not None:
        return "trial"
    review = changes.review(db)
    if review["error"] or review["dirty"]:
        return "changes"
    return "" if review["known"] else "foreign"


def _tell(group: str, problem: str) -> None:
    if _told.get(group) != problem:
        _told[group] = problem
        journal.add_event("container_refused", "warning", group, message=problem)


def _known_ones(backend: models.Backend | None, record: dict) -> set[str]:
    return set(record.get("names", ())) | {
        (server.container or "").rpartition(":")[0] for server in (backend.servers if backend else ()) if server.container
    }


def _refuse_strangers(backend: models.Backend | None, record: dict, wish: dict, spec: dict) -> None:
    """Anybody who starts a container can call it part of a service, also while the real one is away.

    ``read`` compares those that run together; alone, a new one has to be like those that were published."""
    if any(container["name"] in _known_ones(backend, record) for container in wish["containers"]):
        return
    first = wish["containers"][0]
    if spec != record["spec"] or record.get("image") not in (None, first["image"]):
        raise Wrong(f"{first['name']} is new and differs from the containers of this service; publish it again if it is yours")


def _attempt(db: Session, group: str, wish: dict, found: list[dict], record: dict | None) -> dict | None:
    """The new record, or None when there was nothing to do or it is not the time."""
    spec = read(wish)
    backend = _service(db, record) if record else None
    before = record.get("spec") if record else None
    if record and record.get("failed") == spec:
        return None  # it did not work with these labels
    if record and backend and before and not record.get("anyone"):
        _refuse_strangers(backend, record, wish, spec)
    if record and before == spec:
        if backend is None:
            return None  # the owner has deleted the service
        add, gone = _missing(backend, wish, spec, found)
        if not add and not gone:
            return None
    reason = _not_now(db)
    if reason:
        waiting[group] = reason
        return None
    servers = _servers(wish, spec)
    for server in servers:
        assistant._keep_out(db, server["address"], server["port"])
    _check_people(db, spec)
    try:
        if backend is None:
            backend, done = _create(db, spec, servers, group), "container_published"
        elif before and before != spec:
            _change(db, backend, before, spec, servers)
            add, gone = _missing(backend, wish, spec, found)
            _resize(db, backend, add, gone)
            done = "container_changed"
        else:
            _resize(db, backend, add, gone)
            done = "container_changed"
    except Exception:
        db.rollback()
        changes.discard(db)
        raise
    number, made, name = backend.id, str(backend.created_at), backend.name
    try:
        result = changes.apply(db, finalize=_finalize_storage)
        problem = "" if result["ok"] else f"other sites stopped answering: {', '.join(result['broken'])}"
    except ValueError as exc:
        db.rollback()
        problem = str(exc)
    if problem:  # not tried again with the same labels, unless the owner wants it
        changes.discard(db)
        _tell(group, problem)
        return {**(record or {}), "failed": spec, "problem": problem}
    _told.pop(group, None)
    journal.add_event(done, "good", name, container=group, address=", ".join(spec["hosts"]))
    return {
        "spec": spec, "service": number, "made": made, "problem": "",
        "names": [container["name"] for container in wish["containers"]], "image": wish["containers"][0]["image"],
    }


def publish(db: Session, found: list[dict]) -> None:
    """One container after another, each checked by itself like any other change."""
    if containers.setting(db, containers.AUTOMATIC) != "true":
        waiting.clear()
        return
    with FRONTEND_WRITE_LOCK:
        wanted = wishes(found)
        for group in [group for group in waiting if group not in wanted]:
            waiting.pop(group)
        for group, wish in sorted(wanted.items()):
            waiting.pop(group, None)
            try:
                made = _attempt(db, group, wish, found, _records(db).get(group))
            except (Wrong, ValueError, HTTPException, ValidationError) as exc:
                # Asked again now and then: perhaps the certificate comes tomorrow.
                problem = _words(exc)
                waiting[group] = problem
                _tell(group, problem)
                continue
            record = _records(db).get(group)
            if not made and record and record.get("image") and not record.get("problem") and wish["containers"][0]["name"] in record["names"]:
                now = {"image": wish["containers"][0]["image"], "names": [item["name"] for item in wish["containers"]]}
                made = record | now if any(record[key] != value for key, value in now.items()) else None
            if made:
                containers.remember(db, RECORDS, json.dumps(_records(db) | {group: made}))
        _forget(db, found)


def _words(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        error = exc.errors()[0]
        return f"{error['loc'][0] if error['loc'] else 'labels'}: {error['msg']}"
    if isinstance(exc, HTTPException):
        return str(exc.detail)
    return str(exc)


def _forget(db: Session, found: list[dict]) -> None:
    """Records of containers that are gone together with their service."""
    records = _records(db)
    there = {_group(container) for container in found}
    left = {group: record for group, record in records.items() if group in there or _service(db, record)}
    if left != records:
        containers.remember(db, RECORDS, json.dumps(left))


def again(db: Session, group: str) -> None:
    """Publish once more what was deleted here, or what did not work."""
    records = _records(db)
    record = records.pop(group, {})
    if _service(db, record):
        records[group] = {key: record[key] for key in ("spec", "service", "made")} | {"anyone": True}
    containers.remember(db, RECORDS, json.dumps(records))
    _told.pop(group, None)
    containers.watch.wake.set()


def state(db: Session, container: dict) -> dict | None:
    """What became of the labels of one container."""
    if not container["labels"].get("host"):
        return None
    group, records = _group(container), _records(db)
    record = records.get(group, {})
    result = {"group": group, "hosts": container["labels"]["host"], "reason": ""}
    if containers.setting(db, containers.AUTOMATIC) != "true":
        return {**result, "state": "off"}
    if group in waiting:
        reason = waiting[group]
        return {**result, "state": "waiting" if reason in {"trial", "changes", "foreign"} else "problem", "reason": reason}
    if record.get("problem"):
        return {**result, "state": "problem", "reason": record["problem"]}
    if record:
        return {**result, "state": "published" if _service(db, record) else "deleted"}
    return {**result, "state": "new" if container["running"] else "stopped"}
