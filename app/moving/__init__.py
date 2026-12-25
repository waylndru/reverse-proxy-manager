"""Moving in: web servers that already work on this machine, and everything they serve.

One that is installed here is taken over as soon as the manager is new and has nothing of its
own. One in a container is offered: it is read, shown, and after a click its sites are here.
In both cases nothing changes for visitors until the changes are applied. Then the old server
is stopped, not removed, and it is started again if the changes are undone.
"""

import json
import re
import tempfile
import threading
import time
from pathlib import Path

from sqlalchemy.orm import Session

from .. import changes, containers, engines, models, restore, ssl_manager
from ..certificate_sets import certificate_names, dns_name_matches, dns_patterns_overlap
from ..config_parser import parse_haproxy_config
from ..database import SessionLocal
from ..engines import haproxy
from ..locks import FRONTEND_WRITE_LOCK
from ..privileged import PrivilegedOperationError, run_helper_json
from ..safety import protocols
from ..topology import frontend_certificates
from . import caddy, nginx, renewal
from .build import Around, Row, build
from .model import Found, Lost, Trouble

LOOKED = "moving_looked"
MOVED = changes.ARRIVED
FRESH = 20  # seconds for which the last look is good enough
AGAIN = 900
READERS = {"nginx": nginx.read, "caddy": caddy.read}

_lock = threading.Lock()
_seen: tuple[float, list[dict]] = (0.0, [])


def _fetch(max_age: float) -> list[dict]:
    global _seen
    with _lock:
        if time.monotonic() - _seen[0] > max_age or not _seen[0]:
            servers = run_helper_json("foreign-servers", timeout=90)["servers"]
            _seen = (time.monotonic(), [
                item for item in servers
                if not (item["id"] == engines.UNITS["haproxy"] and haproxy.MONITOR_SOCKET in "".join(item["files"].values()))
            ])
        return _seen[1]


def forget() -> None:
    global _seen
    with _lock:
        _seen = (0.0, [])


def container_of(identity: str) -> str:
    return identity.removeprefix("container:") if identity.startswith("container:") else ""


# --- HAProxy --------------------------------------------------------------------


def _haproxy(server: dict, around: Around) -> tuple[dict, list[Row]]:
    text = "\n".join(server["files"].values())
    if around.inside:
        # These ask Docker for the addresses; the manager follows containers by itself.
        text = re.sub(r"(?m)^(\s*(?:server|default-server)\s.*)$", lambda match: re.sub(
            r"\s(?:resolvers|init-addr|resolve-prefer)\s+\S+", "", match[1]), text)
        text = re.sub(r"(?m)^resolvers\s.*\n(?:(?:[ \t#].*)?\n)*", "", f"{text}\n")
    parsed = parse_haproxy_config(text)
    parsed["global"], parsed["defaults"] = {}, {} if around.inside else parsed["defaults"]
    rows: dict[tuple[str, int], Row] = {}
    places: dict[str, list[str]] = {}
    broken: dict[str, Trouble] = {}
    for backend in parsed["backends"]:
        for item in backend["servers"]:
            try:
                item["address"], item["port"], item["container"] = around.resolve(item["address"], item["port"])
                places.setdefault(backend["name"], []).append(item["container"] or f"{item['address']}:{item['port']}")
            except Lost as exc:
                broken[backend["name"]] = exc.trouble
    frontends = []
    for entry in parsed["frontends"]:
        listen = nginx.Listen(entry["bind_address"], entry["bind_port"])
        for number, (address, port, _udp) in enumerate(around.ports(listen)):
            copy = {**entry, "bind_address": address, "bind_port": port, "name": entry["name"] + (f"-{port}" if number else "")}
            copy["certificates"] = {"": (entry["ssl_cert_path"],)} if entry["ssl_enabled"] and entry["ssl_cert_path"] else {}
            copy["routing_rules"] = [rule for rule in entry["routing_rules"] if rule["backend_name"] not in broken]
            protocol = "tcp" if entry["mode"] == "tcp" else "https" if entry["ssl_enabled"] else "http"
            named = [
                (rule["match_value"] if rule["rule_type"] in {"host", "sni"} else rule.get("match_host", ""), rule["backend_name"])
                for rule in entry["routing_rules"]
            ]
            if entry["http_to_https"]:
                rows[("", port)] = Row("", port, protocol, ["https"])
                named = []
            for host, name in [*named, ("", None if entry["http_to_https"] else entry["default_backend_name"])]:
                if not name:
                    continue
                row = rows.setdefault((host, port), Row(host, port, protocol))
                row.to += [item for item in places.get(name, [name]) if item not in row.to]
                if name in broken:
                    row.troubles.append(broken[name])
            if entry["default_backend_name"] in broken:
                copy["default_backend_name"] = None
            frontends.append(copy)
    parsed["frontends"] = frontends
    used = {rule["backend_name"] for entry in frontends for rule in entry["routing_rules"]} | {
        entry["default_backend_name"] for entry in frontends}
    if around.inside:
        parsed["backends"] = [item for item in parsed["backends"] if item["name"] in used]
    parsed["backends"] = [item for item in parsed["backends"] if item["name"] not in broken]
    return parsed, list(rows.values())


# --- looking --------------------------------------------------------------------


def _read(server: dict, names: dict | None = None) -> tuple[dict, list[Row]]:
    """``names`` are those of the certificates, by which "app.*" becomes a real address."""
    around = Around(containers.listed(), container_of(server["id"]))
    if server["kind"] == "haproxy":
        return _haproxy(server, around)
    found: Found = READERS[server["kind"]](server)
    for site in found.sites if names is not None else ():
        site.hosts = list(dict.fromkeys(name for host in site.hosts for name in _spelled(host, found, names)))
    return build(found, around)


def _spelled(host: str, found: Found, names: dict[tuple, list[str]]) -> list[str]:
    if not host.endswith(".*"):
        return [host]
    start = host[:-1]
    known = [name for site in found.sites if host in site.hosts for name in names.get(site.certificate, [])] or [
        name for group in names.values() for name in group]
    result = [name for name in known if name.startswith(start)] or [f"{start}{name[2:]}" for name in known if name.startswith("*.")]
    return list(dict.fromkeys(result)) or [host]


def _summary(server: dict) -> dict | None:
    result = {
        "id": server["id"], "kind": server["kind"], "label": engines.LABELS[server["kind"]], "container": container_of(server["id"]),
        "files": len(server["files"]), "sites": [], "services": 0, "warnings": [], "error": "",
    }
    if not server["files"]:
        return {**result, "error": "unreadable"}
    try:
        parsed, rows = _read(server)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError) as exc:
        print(f"moving: {server['id']}: {type(exc).__name__}: {exc}", flush=True)
        return {**result, "error": "unreadable", "warnings": [str(exc)[:300]] if type(exc) is ValueError else []}
    if not rows:
        return None
    rows.sort(key=lambda row: (row.state == "ok", row.host, row.port))
    return {
        **result, "sites": [row.out() for row in rows], "services": len(parsed["backends"]), "warnings": parsed["warnings"],
        "certificates": len({value for entry in parsed["frontends"] for value in entry["certificates"].values()}),
    }


def look(max_age: float = FRESH) -> list[dict]:
    return [summary for server in _fetch(max_age) if (summary := _summary(server))]


def _names(pem: str) -> list[str]:
    ssl_manager.TMP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile("w", dir=ssl_manager.TMP_DIR, suffix=".pem") as file:
        file.write(pem)
        file.flush()
        return ssl_manager.certificate_hosts(file.name)


def _pair(contents: list[str]) -> tuple[str, str]:
    """HAProxy keeps both in one file, in any order."""
    parts = re.findall(r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", "\n".join(contents), re.DOTALL)
    blocks = [match[0] for match in re.finditer(r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", "\n".join(contents), re.DOTALL)]
    chain = [block for kind, block in zip(parts, blocks) if kind.endswith("CERTIFICATE")]
    keys = [block for kind, block in zip(parts, blocks) if kind.endswith("PRIVATE KEY")]
    return "\n".join(chain), keys[0] if keys else ""


def _certificates(server: dict, wanted: set[tuple[str, ...]]) -> dict[tuple[str, ...], list[tuple[str, str]]]:
    """Certificates with their keys, by the way the configuration names them."""
    by_name = server["kind"] == "caddy"
    request = {
        "id": server["id"], "files": [list(item) for item in wanted if len(item) == 2 or not by_name],
        "hosts": [item[0] for item in wanted if len(item) == 1 and by_name],
    }
    if not request["files"] and not request["hosts"]:
        return {}
    answer = run_helper_json("foreign-certificates", json_input=request, timeout=120)["certificates"]
    result = {}
    for item in wanted:
        path = "|".join(item)
        found = [answer[path]] if path in answer else [value for key, value in answer.items() if key.startswith(f"{path.rstrip('/')}/")]
        pairs = [pair for contents in found if all(pair := _pair(contents))]
        if pairs:
            result[item] = pairs
    return result


class _Vault:
    """Puts certificates into the manager, each of them once."""

    def __init__(self, db: Session) -> None:
        self.db, self.saved = db, {}
        self.new: list[models.Certificate] = []

    def add(self, pem: str, key: str, host: str) -> models.Certificate:
        if pem in self.saved:
            return self.saved[pem]
        for row in self.db.query(models.Certificate):
            try:
                if Path(row.cert_path).read_text().strip() == pem.strip():
                    self.saved[pem] = row
                    return row
            except OSError:
                continue
        names = _names(pem)
        domain = next((name for name in names if dns_name_matches(name, host)), names[0] if names else host or "moved.invalid")
        files = ssl_manager.save_uploaded_cert(domain, pem, key)
        row = models.Certificate(
            domain=domain, cert_type="upload", san_domains=",".join(name for name in names if name != domain),
            cert_path=files["cert_path"], key_path=files["key_path"], combined_path=files["combined_path"], expires_at=files["expires_at"],
        )
        self.db.add(row)
        self.db.flush()
        self.saved[pem] = row
        self.new.append(row)
        return row

    def drop(self) -> None:
        for row in self.new:
            ssl_manager.delete_cert_files(row.cert_path, row.key_path, row.combined_path)


def _host(rule: dict) -> str:
    return rule["match_host"] if rule["rule_type"].startswith("path") else rule["match_value"]


def _choose(entry: dict, pems: dict, names: dict) -> tuple[list[tuple[str, str, str]], set[str]]:
    """Certificates that do not get in each other's way, the usual one first, and the names left without one."""
    wanted = entry["certificates"]
    hosts = list(dict.fromkeys(host for rule in entry["routing_rules"] if (host := _host({"match_host": "", **rule}))))
    pairs: list[tuple[str, str, str]] = []
    for host, item in wanted.items():
        for pem, key in pems.get(item, []):
            if pem not in [pair[0] for pair in pairs]:
                pairs.append((pem, key, host))
    usual = pems.get(wanted.get(entry.get("default_certificate") or "", ()) or next(iter(wanted.values()), ()), [("", "")])[0][0]
    if len(pairs) == 1:
        return pairs, set() if "" in wanted else {host for host in hosts if wanted.get(host) not in pems}

    def covers(pair, host: str) -> bool:
        return any(dns_name_matches(name, host) or name == host for name in names[pair[0]])

    chosen: list[tuple[str, str, str]] = []
    # The ones that serve most names first; a second one for a name already served has to stay out.
    for pair in sorted(pairs, key=lambda pair: -sum(covers(pair, host) for host in hosts)):
        needed = any(covers(pair, host) and not any(covers(other, host) for other in chosen) for host in hosts)
        clash = any(dns_patterns_overlap(a, b) for other in chosen for a in names[pair[0]] for b in names[other[0]])
        if (needed or pair[0] == usual and not hosts) and not clash and names[pair[0]]:
            chosen.append(pair)
    chosen = chosen or pairs[:1]
    chosen.sort(key=lambda pair: pair[0] != usual)
    return chosen, {host for host in hosts if not any(covers(pair, host) for pair in chosen)} if len(chosen) > 1 else set()


def _existing(db: Session, entry: dict) -> models.Frontend | None:
    kinds = {"udp"} if entry["mode"] == "udp" else {"tcp"}
    return next((
        item for item in db.query(models.Frontend).filter_by(bind_port=entry["bind_port"], enabled=True)
        if kinds & set(protocols(item))
    ), None)


def _settle(db: Session, server: dict, parsed: dict, rows: list[Row], vault: _Vault, pems: dict, names: dict) -> None:
    """Certificates for every entry point, and those that are here already."""

    def lose(entry: dict, code: str, hosts: set[str] | None = None) -> None:
        for row in rows:
            if row.port == entry["bind_port"] and (hosts is None or row.host in hosts) and row.state != "lost":
                row.troubles.append(Trouble("lost", code, str(entry["bind_port"]) if code == "port" else ""))

    for entry in list(parsed["frontends"]):
        if entry["ssl_enabled"]:
            pairs, bare = _choose(entry, pems, names)
            if not pairs:
                lose(entry, "certificate")
                parsed["frontends"].remove(entry)
                continue
            if bare:
                lose(entry, "certificate", bare)
                entry["routing_rules"] = [rule for rule in entry["routing_rules"] if _host({"match_host": "", **rule}) not in bare]
            entry["certificate_ids"] = [vault.add(pem, key, host).id for pem, key, host in pairs]
        there = _existing(db, entry)
        if there is None:
            continue
        if there.mode != entry["mode"] or bool(there.ssl_enabled) != entry["ssl_enabled"] or entry["mode"] != "http":
            lose(entry, "port")
            parsed["frontends"].remove(entry)
            continue
        if entry["ssl_enabled"]:
            covered = [name for item in frontend_certificates(there)[0] for name in certificate_names(item)]
            bare = {
                host for rule in entry["routing_rules"] if (host := _host({"match_host": "", **rule}))
                and not any(dns_name_matches(name, host) for name in covered if name)
            }
            if bare:
                lose(entry, "entry_certificate", bare)
                entry["routing_rules"] = [rule for rule in entry["routing_rules"] if _host({"match_host": "", **rule}) not in bare]
        entry["into"] = there.id
    used = {rule["backend_name"] for entry in parsed["frontends"] for rule in entry["routing_rules"]}
    used |= {entry["default_backend_name"] for entry in parsed["frontends"] if not entry.get("into")}
    parsed["backends"] = [item for item in parsed["backends"] if item["name"] in used]


def _empty(db: Session) -> bool:
    return not db.query(models.Frontend).count() and not db.query(models.Backend).count()


def _never_applied() -> bool:
    return not (restore.APPLIED_DIR / "state.json").exists() and haproxy.MONITOR_SOCKET not in engines.read_live()


def _fits(db: Session, name: str) -> str:
    """Why the configuration would not work on this server; empty when it does."""
    try:
        blocking = [note for note in engines.notes(db, name) if note["kind"] == "blocking"]
        if blocking:
            return f"{blocking[0]['name']}: {blocking[0]['text']}"
        valid, message = engines.validate(name, engines.generate(db, name))
        return "" if valid else message
    except ValueError as exc:
        return str(exc)


def move(db: Session, identity: str, agreed: bool = False) -> dict:
    """Everything this server does becomes services here. Nothing is applied yet."""
    from ..routes.imports import save

    server = next((item for item in _fetch(0) if item["id"] == identity), None)
    if server is None or not server["files"]:
        raise ValueError("This web server is not there any more")
    parsed, before = _read(server)
    if not agreed and any(row.state in {"lost", "closed"} for row in before):
        raise ValueError("Some of the sites will not work afterwards; this has to be confirmed")
    pems = _certificates(server, {item for entry in parsed["frontends"] for item in entry["certificates"].values()})
    names = {pem: _names(pem) for pairs in pems.values() for pem, _key in pairs}
    parsed, rows = _read(server, {item: names[pairs[0][0]] for item, pairs in pems.items()})
    for row in rows:
        if row.host.endswith(".*"):
            row.troubles.append(Trouble("lost", "name_pattern", row.host))
    # A new manager always has something to apply: its own empty configuration.
    alone = _empty(db) or not changes.review(db)["dirty"]
    with FRONTEND_WRITE_LOCK:
        vault = _Vault(db)
        try:
            _settle(db, server, parsed, rows, vault, pems, names)
            if not parsed["frontends"]:
                raise ValueError("Nothing of this can be taken over")
            for item in parsed["backends"]:
                item.setdefault("servers", [])
            chosen = _engine(db, server) if _empty(db) and _never_applied() else ""

            def check() -> None:
                current = engines.selected(db)
                if chosen and chosen != current:
                    _select(db, chosen)
                    if not _fits(db, chosen):
                        return
                    _select(db, current)
                if problem := _fits(db, current):
                    raise ValueError(problem)

            _rename(parsed, {name for name, in db.query(models.Backend.name)}, {name for name, in db.query(models.Frontend.name)})
            result = save(db, parsed, check=check)
        except Exception:
            db.rollback()
            vault.drop()
            raise
    old = {(row.host, row.port): row.state for row in before}

    def expected(row: Row) -> bool:
        """The owner has agreed to this already, maybe while the name was still "app.*"."""
        state = old.get((row.host, row.port)) or old.get((f"{row.host.split('.')[0]}.*", row.port))
        return state in {"lost", row.state}

    surprises = [row.out() for row in rows if row.state in {"lost", "closed"} and not expected(row)]
    forget()
    sites = len({row.host or row.port for row in rows if row.state != "lost"})
    left = [row.out() for row in rows if row.state in {"lost", "closed"}]
    renewal.remember(db, vault.new)
    if not container_of(identity):
        containers.remember(db, MOVED, json.dumps({"kind": server["kind"], "sites": sites, "left": left}))
    return {
        "ok": True, "services": result["imported_backends"], "entries": result["imported_frontends"],
        "certificates": len(vault.new), "engine": engines.selected(db), "sites": sites,
        "surprises": surprises, "alone": alone, "warnings": result["warnings"],
    }


def _rename(parsed: dict, taken: set[str], entries: set[str]) -> None:
    """A service of another configuration never becomes one of the same name that is here."""
    from ..config_parser import rename_service

    for item in parsed["frontends"]:
        if item["name"] in entries and not item.get("into"):
            item["name"] = f"{item['name'][:80]}-{item['bind_port']}-moved"
    names = taken | {item["name"] for item in parsed["backends"]}
    for item in parsed["backends"]:
        old = item["name"]
        if old in taken:
            name = next(candidate for number in range(2, 10_000) if (candidate := f"{old[:90]}-{number}") not in names)
            names.add(name)
            item["name"] = name
            rename_service(parsed, old, name)


def _engine(db: Session, server: dict) -> str:
    """A server that is installed here goes on being the one in use."""
    if container_of(server["id"]):
        return ""
    return server["kind"] if engines.version(server["kind"]) else ""


def _select(db: Session, name: str) -> None:
    row = db.query(models.GlobalConfig).filter_by(key="engine").first()
    if row is None:
        db.add(models.GlobalConfig(key="engine", value=name))
    else:
        row.value = name
    db.flush()


# --- the first start ------------------------------------------------------------


def first_look(db: Session) -> dict | None:
    """A new manager takes over the web server that is installed here. Containers are only offered."""
    if containers.setting(db, LOOKED):
        return None
    result = None
    if _empty(db) and _never_applied():
        here = [item for item in look(0) if not item["container"] and item["services"]]
        for item in sorted(here, key=lambda item: -len(item["sites"]))[:1]:
            result = move(db, item["id"], agreed=True)
            print(f"moving: {item['id']}: {result['services']} services taken over, waiting to be applied", flush=True)
    containers.remember(db, LOOKED, "true")
    return result


def _watch() -> None:
    while True:
        try:
            with SessionLocal() as db:
                first_look(db)
                renewal.renew(db)
                if _empty(db):  # later the page of the settings looks by itself
                    look(0)
        except PrivilegedOperationError as exc:
            print(f"moving: {str(exc)[:300]}", flush=True)
        except Exception as exc:  # never in the way of the rest
            print(f"moving: {type(exc).__name__}: {str(exc)[:300]}", flush=True)
            with SessionLocal() as db:
                containers.remember(db, LOOKED, "true")
        time.sleep(AGAIN)


def start() -> None:
    threading.Thread(target=_watch, name="moving", daemon=True).start()
