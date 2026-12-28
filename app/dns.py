"""Names in the DNS of Cloudflare or Hostinger for what is published here.

A record is created when a new name is put to work, not when it is prepared, and removed when
the name is gone for good. Only records that carry the mark of the manager are ever removed, and
a record that exists is never changed.
"""

import http.client
import ipaddress
import json
import socket
import time
from collections import Counter

from sqlalchemy.orm import Session

from . import journal, models
from .engines import applied
from .privileged import PrivilegedOperationError, run_helper_json

AUTO, ADDRESS = "dns_auto", "dns_address"
KINDS = ("A", "AAAA", "CNAME", "ALIAS")
POINTERS = ("CNAME", "ALIAS")  # they name another name
LABELS = {"cloudflare": "Cloudflare", "hostinger": "Hostinger"}
MOST_AT_ONCE = 50
ENTER_IT = "Enter it under Certificates, DNS accounts."
UNSURE = f"It is not certain which address this server has on the internet. {ENTER_IT}"
OUTSIDE_SECONDS = 300
_outside: tuple[float, str] = (0.0, "")


class DnsProblem(ValueError):
    pass


class AddressProblem(DnsProblem):
    """Nothing can be created before the owner says where this server is."""


def _setting(db: Session, key: str) -> str:
    row = db.get(models.AppSetting, key)
    return row.value if row else ""


def automatic(db: Session) -> bool:
    return _setting(db, AUTO) == "true"


def account_for(db: Session, name: str) -> tuple[models.DNSProvider, str] | None:
    """The account and the zone a name belongs to; the longest zone wins."""
    name = name.removeprefix("*.")
    fitting = [
        (provider, zone) for provider in db.query(models.DNSProvider).order_by(models.DNSProvider.id)
        for zone in provider.zones if name == zone or name.endswith(f".{zone}")
    ]
    return max(fitting, key=lambda item: len(item[1]), default=None)


def _ask(provider: models.DNSProvider, zone: str, action: str, **values) -> dict:
    try:
        return run_helper_json(
            f"{provider.provider}-records",
            json_input={"credential_ref": provider.credential_ref, "zone": zone, "action": action, **values},
            timeout=150 if provider.provider == "hostinger" else 60,  # it asks for a pause after 90 requests
        )
    except (PrivilegedOperationError, OSError, ValueError) as exc:
        raise DnsProblem(str(exc)) from exc
    except Exception as exc:  # subprocess.TimeoutExpired
        raise DnsProblem(f"{LABELS[provider.provider]} did not answer in time") from exc


def records(provider: models.DNSProvider, zone: str, address: str = "") -> list[dict]:
    """``address`` is this server: records with the mark all installations once shared count as ours only there."""
    return _ask(provider, zone, "list", address=address)["records"]


def _domains(route: dict) -> list[str]:
    """A saved state keeps the column as it is, which is JSON."""
    value = route.get("domains") or []
    try:
        return json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return []


def published(tables: dict, also_off: bool = False) -> set[str]:
    """Every host name that a saved state answers to, or would with everything switched on."""
    entries = {row["id"]: row for row in tables.get("frontends", []) if also_off or row.get("enabled")}
    found = set()
    for rule in tables.get("routing_rules", []):
        if rule["frontend_id"] in entries:
            found.add(rule["match_value"] if rule["rule_type"] in {"host", "sni"} else rule.get("match_host"))
    for route in tables.get("passthrough_routes", []):
        if (also_off or route.get("enabled")) and route["frontend_id"] in entries:
            found.update(_domains(route))
    if any(row.get("mode") == "http" and row.get("ssl_enabled") for row in entries.values()):
        found.update(
            row["value"] for row in tables.get("global_config", []) if row["key"] in {"portal_host", "status_host", "mcp_host"}
        )
    return {name.lower().rstrip(".") for name in found if name and "." in name}


def _public(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return ""
    return str(address) if address.is_global else ""


def _seen_from_outside() -> str:
    """The IPv4 address this server has on the internet, also behind a router."""
    global _outside
    until, known = _outside
    if time.monotonic() < until:
        return known
    known = _ask_outside()
    _outside = (time.monotonic() + (OUTSIDE_SECONDS if known else 30), known)
    return known


def _ask_outside() -> str:
    connection = http.client.HTTPSConnection("1.1.1.1", timeout=6)
    try:
        connection.request("GET", "/cdn-cgi/trace", headers={"User-Agent": "reverse-proxy-manager"})
        text = connection.getresponse().read(4000).decode("ascii", "replace")
    except (OSError, http.client.HTTPException):
        return ""
    finally:
        connection.close()
    return _public(next((line[3:] for line in text.splitlines() if line.startswith("ip=")), ""))


def is_own(address: str) -> bool:
    """Whether a network card of this machine has the address."""
    try:
        with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as test:
            test.bind((address, 0))
        return True
    except OSError:
        return False


def _locate(db: Session, known: list[dict]) -> tuple[str, bool]:
    """Where new names lead, and whether that is certain: as set, else like the names that work already.

    Those names may all still lead to another machine, so they are compared with what is seen from outside.
    """
    chosen = _setting(db, ADDRESS)
    if chosen:
        return chosen, True
    here = published(applied.tables())
    used = Counter(
        row["content"] for row in known
        if row["type"] == "A" and row["name"] in here and _public(row["content"]) and not row.get("disabled")
    )
    outside = _seen_from_outside()
    usual = used.most_common(1)[0][0] if used else outside
    if not usual:
        raise AddressProblem(f"The public address of this server is unknown. {ENTER_IT}")
    if usual == outside or is_own(usual):
        return usual, True
    if outside in used:
        return outside, True
    if outside:
        raise AddressProblem(f"The published names lead to {usual}, but this server has the address {outside} on the internet. {ENTER_IT}")
    return usual, False


def own_address(db: Session, known: list[dict] = ()) -> str:
    return _locate(db, known)[0]


def _open(db: Session, account: tuple[models.DNSProvider, str]) -> tuple[list[dict], str]:
    """The records of a zone and the address they were judged by."""
    address = _setting(db, ADDRESS) or _seen_from_outside()
    known = records(*account, address)
    try:
        found = own_address(db, known)
    except AddressProblem:
        return known, address
    return (known, address) if found == address else (records(*account, found), found)


def own_records(db: Session, account: tuple[models.DNSProvider, str]) -> list[dict]:
    return _open(db, account)[0]


def _of(known: list[dict], name: str) -> list[dict]:
    """What answers for a name: its own records, else those of the nearest wildcard."""
    known = [row for row in known if not row.get("disabled")]
    own = [row for row in known if row["name"] == name and row["type"] in KINDS]
    if own:
        return own
    rest = name.removeprefix("*.")
    while "." in rest:
        rest = rest.partition(".")[2]
        found = [row for row in known if row["name"] == f"*.{rest}" and row["type"] in KINDS]
        if found or any(row["name"] == rest for row in known):
            return found
    return []


def _leads_to(row: dict, address: str, known: list[dict], depth: int = 0) -> bool:
    if row["type"] not in POINTERS:
        return row["content"] == address
    target = row["content"].lower().rstrip(".")
    inside = _of(known, target)
    if inside and depth < 8:
        return any(_leads_to(item, address, known, depth + 1) for item in inside)
    try:
        return address in {item[4][0] for item in socket.getaddrinfo(target, None)}
    except OSError:
        return False


def _judge(known: list[dict], name: str, address: str, sure: bool = True) -> tuple[str, list[str]]:
    rows = _of(known, name)
    targets = [f"{row['type']} {row['content']}" for row in rows]
    if rows and not sure:
        return "unknown", targets
    if any(_leads_to(row, address, known) for row in rows):
        return "points_here", targets
    # A wildcard that leads elsewhere does not keep a name from having a record of its own.
    off = [f"{row['type']} {row['content']} (switched off)" for row in known if row["name"] == name and row.get("disabled")]
    exact, targets = bool(off) or any(row["name"] == name for row in rows), targets + off
    return ("points_elsewhere", targets) if exact else ("missing", targets)


def look(db: Session, name: str) -> dict:
    """The state of one name, and what applying would do about it. Never fails."""
    name = name.strip().lower().rstrip(".")
    account = account_for(db, name)
    if account is None:
        return {"name": name, "state": "not_managed", "will_be_created": False}
    try:
        known = own_records(db, account)
        address, sure = _locate(db, known)
    except DnsProblem as exc:
        return {
            "name": name, "state": "unknown", "reason": str(exc),
            "will_be_created": automatic(db) and not isinstance(exc, AddressProblem),
        }
    state, targets = _judge(known, name, address, sure)
    return {
        "name": name, "state": state, "points_to": targets, "this_server": address,
        "will_be_created": state == "missing" and automatic(db), **({"reason": UNSURE} if state == "unknown" else {}),
    }


def create(db: Session, name: str, kind: str = "A", content: str = "", proxied: bool = False) -> dict:
    account = account_for(db, name)
    if account is None:
        raise DnsProblem(f"No DNS account manages '{name}'")
    if proxied and account[0].provider != "cloudflare":
        raise DnsProblem("Only Cloudflare can stand between visitors and this server; leave `proxied` off")
    known, here = _open(db, account)
    content = content or own_address(db, known)
    if kind == "A" and ":" in content:
        kind = "AAAA"
    taken = [row for row in known if row["name"] == name and row["type"] in KINDS]
    if any(row["type"] == kind and row["content"].lower() == content.lower() and not row.get("disabled") for row in taken):
        raise DnsProblem(f"'{name}' already leads to {content}")
    if any(row["type"] in POINTERS or kind == "CNAME" or row["type"] == kind for row in taken):
        raise DnsProblem(
            f"'{name}' already has a record: {', '.join(row['type'] + ' ' + row['content'] for row in taken)}. "
            "Records that exist are not changed."
        )
    made = _create(account, name, kind, content, here, proxied)
    return {key: made[key] for key in ("type", "name", "content", "proxied")}


def _create(account, name: str, kind: str, content: str, here: str, proxied: bool = False) -> dict:
    made = _ask(*account, "create", type=kind, name=name, content=content, proxied=proxied, address=here)["record"]
    journal.add_event("dns_created", "good", name, content=content)
    return made


def remove(db: Session, name: str, kind: str = "") -> list[str]:
    account = account_for(db, name)
    if account is None:
        raise DnsProblem(f"No DNS account manages '{name}'")
    known, here = _open(db, account)
    rows = [row for row in known if row["name"] == name and row["type"] in KINDS and kind in {"", row["type"]}]
    ours = [row for row in rows if row["made_here"]]
    if not ours:
        raise DnsProblem(
            f"The record of '{name}' was not made by this manager; the owner can delete it at {LABELS[account[0].provider]}" if rows
            else f"'{name}' has no record"
        )
    for row in ours:
        _remove(account, row, here)
    return [f"{row['type']} {row['content']}" for row in ours]


def _remove(account, row: dict, here: str) -> None:
    _ask(*account, "delete", record_id=row["id"], address=here)
    journal.add_event("dns_deleted", "info", row["name"], content=row["content"])


def follow(db: Session, before: dict, after: dict) -> list[dict]:
    """Create what is missing after another configuration was put to work. Never fails.

    Nothing is removed here: the change may be on trial, and resolvers remember a missing name for long.
    """
    return _quietly(db, lambda: _for_each(db, published(after) - published(before), _bring))


def forget(db: Session, before: dict, after: dict) -> list[dict]:
    """Remove our records of the names that are gone, once a change is final or undone. Never fails."""
    # What is only switched off keeps its record.
    return _quietly(db, lambda: _for_each(db, published(before, True) - published(after, True), _drop))


def _quietly(db: Session, work) -> list[dict]:
    try:
        return work() if automatic(db) else []
    except Exception as exc:
        print(f"dns: {type(exc).__name__}: {exc}", flush=True)
        return []


def names(db: Session) -> list[dict]:
    """Every published name in the zones of the accounts, with its state."""
    zones, result = {}, []
    for name in sorted(published(applied.tables())):
        account = account_for(db, name)
        if account is None:
            continue
        key = (account[0].id, account[1])
        if key not in zones:
            try:
                known = own_records(db, account)
                zones[key] = (known, *_locate(db, known), "")
            except DnsProblem as exc:
                zones[key] = ([], "", False, str(exc))
        known, address, sure, problem = zones[key]
        state, targets = ("unknown", []) if problem else _judge(known, name, address, sure)
        if state == "unknown":
            problem = problem or UNSURE
        result.append({"name": name, "state": state, "points_to": targets, "reason": problem})
    return result


def _for_each(db: Session, wanted: set[str], act) -> list[dict]:
    zones: dict[tuple, tuple] = {}
    found = [(name, account) for name in sorted(wanted) if (account := account_for(db, name))]
    for name, account in found[:MOST_AT_ONCE]:
        zones.setdefault((account[0].id, account[1]), (account, []))[1].append(name)
    done = []
    for account, names in zones.values():
        try:
            known = own_records(db, account)
            place = _locate(db, known)
        except Exception as exc:  # the sites work, and that matters more
            done += [_failed(name, exc) for name in names]
            continue
        for name in names:
            try:
                done += act(account, known, name, *place)
            except Exception as exc:
                done.append(_failed(name, exc))
    left = [name for name, _account in found[MOST_AT_ONCE:]]
    if left:
        reason = f"More than {MOST_AT_ONCE} names at once; {len(left)} were left out"
        journal.add_event("dns_failed", "warning", left[0], message=reason)
        done += [{"name": name, "result": "failed", "reason": reason} for name in left]
    return done


def _bring(account, known: list[dict], name: str, address: str, sure: bool) -> list[dict]:
    state, targets = _judge(known, name, address, sure)
    if state == "unknown":
        return [{"name": name, "result": "failed", "reason": UNSURE}]
    if state != "missing":
        return [{"name": name, "result": state, "points_to": ", ".join(targets)}]
    known.append(_create(account, name, "AAAA" if ":" in address else "A", address, address))
    return [{"name": name, "result": "created", "points_to": address}]


def _drop(account, known: list[dict], name: str, address: str, _sure: bool) -> list[dict]:
    ours = [row for row in known if row["name"] == name and row["made_here"] and row["content"] == address]
    for row in ours:
        _remove(account, row, address)
    return [{"name": name, "result": "deleted"}] if ours else []


def _failed(name: str, exc: Exception) -> dict:
    if not isinstance(exc, DnsProblem):
        print(f"dns: {type(exc).__name__}: {exc}", flush=True)
    reason = str(exc)[:300]
    journal.add_event("dns_failed", "warning", name, message=reason)
    return {"name": name, "result": "failed", "reason": reason}
