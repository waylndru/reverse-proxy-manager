"""Names in the DNS of Cloudflare for what is published here.

A record is created when a new name is put to work, not when it is prepared, and removed when
the name is gone again. Only records that carry the mark of the manager are ever removed, and
a record that exists is never changed.
"""

import http.client
import ipaddress
import socket
from collections import Counter

from sqlalchemy.orm import Session

from . import journal, models
from .engines import applied
from .privileged import PrivilegedOperationError, run_helper_json

AUTO, ADDRESS = "dns_auto", "dns_address"
MARK = "Reverse Proxy Manager"  # the helper removes nothing without it
KINDS = ("A", "AAAA", "CNAME")
MOST_AT_ONCE = 50


class DnsProblem(ValueError):
    pass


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
            "cloudflare-records",
            json_input={"credential_ref": provider.credential_ref, "zone": zone, "action": action, **values},
            timeout=60,
        )
    except (PrivilegedOperationError, OSError, ValueError) as exc:
        raise DnsProblem(str(exc)) from exc
    except Exception as exc:  # subprocess.TimeoutExpired
        raise DnsProblem("Cloudflare did not answer in time") from exc


def records(provider: models.DNSProvider, zone: str) -> list[dict]:
    return _ask(provider, zone, "list")["records"]


def published(tables: dict, also_off: bool = False) -> set[str]:
    """Every host name that a saved state answers to, or would with everything switched on."""
    entries = {row["id"]: row for row in tables.get("frontends", []) if also_off or row.get("enabled")}
    found = set()
    for rule in tables.get("routing_rules", []):
        if rule["frontend_id"] in entries:
            found.add(rule["match_value"] if rule["rule_type"] in {"host", "sni"} else rule.get("match_host"))
    for route in tables.get("passthrough_routes", []):
        if (also_off or route.get("enabled")) and route["frontend_id"] in entries:
            found.update(route.get("domains") or [])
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
    connection = http.client.HTTPSConnection("1.1.1.1", timeout=6)
    try:
        connection.request("GET", "/cdn-cgi/trace", headers={"User-Agent": "reverse-proxy-manager"})
        text = connection.getresponse().read(4000).decode("ascii", "replace")
    except (OSError, http.client.HTTPException):
        return ""
    finally:
        connection.close()
    return _public(next((line[3:] for line in text.splitlines() if line.startswith("ip=")), ""))


def own_address(db: Session, known: list[dict] = ()) -> str:
    """Where new names lead: as set, else like the names that work already, else as seen from outside."""
    chosen = _setting(db, ADDRESS)
    if chosen:
        return chosen
    here = published(applied.tables())
    used = Counter(
        row["content"] for row in known if row["type"] == "A" and row["name"] in here and _public(row["content"])
    )
    found = used.most_common(1)[0][0] if used else _seen_from_outside()
    if not found:
        raise DnsProblem("The public address of this server is unknown. Enter it under Certificates, DNS accounts.")
    return found


def _of(known: list[dict], name: str) -> list[dict]:
    """What answers for a name: its own records, else those of the nearest wildcard."""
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
    if row["type"] != "CNAME":
        return row["content"] == address
    target = row["content"].lower().rstrip(".")
    inside = _of(known, target)
    if inside and depth < 8:
        return any(_leads_to(item, address, known, depth + 1) for item in inside)
    try:
        return address in {item[4][0] for item in socket.getaddrinfo(target, None)}
    except OSError:
        return False


def _judge(known: list[dict], name: str, address: str) -> tuple[str, list[str]]:
    rows = _of(known, name)
    targets = [f"{row['type']} {row['content']}" for row in rows]
    if any(_leads_to(row, address, known) for row in rows):
        return "points_here", targets
    # A wildcard that leads elsewhere does not keep a name from having a record of its own.
    exact = any(row["name"] == name for row in rows)
    return ("points_elsewhere", targets) if exact else ("missing", targets)


def look(db: Session, name: str) -> dict:
    """The state of one name, and what applying would do about it. Never fails."""
    name = name.strip().lower().rstrip(".")
    account = account_for(db, name)
    if account is None:
        return {"name": name, "state": "not_managed", "will_be_created": False}
    try:
        known = records(*account)
        address = own_address(db, known)
    except DnsProblem as exc:
        return {"name": name, "state": "unknown", "reason": str(exc), "will_be_created": automatic(db)}
    state, targets = _judge(known, name, address)
    return {
        "name": name, "state": state, "points_to": targets, "this_server": address,
        "will_be_created": state == "missing" and automatic(db),
    }


def create(db: Session, name: str, kind: str = "A", content: str = "", proxied: bool = False) -> dict:
    account = account_for(db, name)
    if account is None:
        raise DnsProblem(f"No DNS account manages '{name}'")
    known = records(*account)
    content = content or own_address(db, known)
    if kind == "A" and ":" in content:
        kind = "AAAA"
    taken = [row for row in known if row["name"] == name and row["type"] in KINDS]
    if any(row["type"] == kind and row["content"].lower() == content.lower() for row in taken):
        raise DnsProblem(f"'{name}' already leads to {content}")
    if any("CNAME" in (row["type"], kind) or row["type"] == kind for row in taken):
        raise DnsProblem(
            f"'{name}' already has a record: {', '.join(row['type'] + ' ' + row['content'] for row in taken)}. "
            "Records that exist are not changed."
        )
    made = _create(account, name, kind, content, proxied)
    return {key: made[key] for key in ("type", "name", "content", "proxied")}


def _create(account, name: str, kind: str, content: str, proxied: bool = False) -> dict:
    made = _ask(*account, "create", type=kind, name=name, content=content, proxied=proxied)["record"]
    journal.add_event("dns_created", "good", name, content=content)
    return made


def remove(db: Session, name: str, kind: str = "") -> list[str]:
    account = account_for(db, name)
    if account is None:
        raise DnsProblem(f"No DNS account manages '{name}'")
    rows = [row for row in records(*account) if row["name"] == name and row["type"] in KINDS and kind in {"", row["type"]}]
    ours = [row for row in rows if row["made_here"]]
    if not ours:
        raise DnsProblem(
            f"The record of '{name}' was not made by this manager; the owner can delete it at Cloudflare" if rows
            else f"'{name}' has no record"
        )
    for row in ours:
        _remove(account, row)
    return [f"{row['type']} {row['content']}" for row in ours]


def _remove(account, row: dict) -> None:
    _ask(*account, "delete", record_id=row["id"])
    journal.add_event("dns_deleted", "info", row["name"], content=row["content"])


def follow(db: Session, before: dict, after: dict) -> list[dict]:
    """Bring the DNS in line after another configuration was put to work. Never fails."""
    try:
        if not automatic(db):
            return []
        # What is only switched off keeps its record: resolvers remember a missing name for long.
        wanted = published(after) - published(before)
        return bring_in_line(db, wanted, published(before, True) - published(after, True))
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
                known = records(*account)
                zones[key] = (known, own_address(db, known), "")
            except DnsProblem as exc:
                zones[key] = ([], "", str(exc))
        known, address, problem = zones[key]
        state, targets = ("unknown", []) if problem else _judge(known, name, address)
        result.append({"name": name, "state": state, "points_to": targets, "reason": problem})
    return result


def bring_in_line(db: Session, wanted: set[str], gone: set[str] = frozenset()) -> list[dict]:
    zones: dict[tuple, tuple] = {}
    for name in sorted(wanted | gone)[:MOST_AT_ONCE]:
        account = account_for(db, name)
        if account:
            zones.setdefault((account[0].id, account[1]), (account, []))[1].append(name)
    done = []
    for account, names in zones.values():
        try:
            known = records(*account)
            address = own_address(db, known)
        except Exception as exc:  # the sites work, and that matters more
            done += [_failed(name, exc) for name in names]
            continue
        for name in names:
            try:
                if name in gone:
                    for row in known:
                        if row["name"] == name and row["made_here"] and row["content"] == address:
                            _remove(account, row)
                            done.append({"name": name, "result": "deleted"})
                    continue
                state, targets = _judge(known, name, address)
                if state == "missing":
                    known.append(_create(account, name, "AAAA" if ":" in address else "A", address))
                    done.append({"name": name, "result": "created", "points_to": address})
                else:
                    done.append({"name": name, "result": state, "points_to": ", ".join(targets)})
            except Exception as exc:
                done.append(_failed(name, exc))
    return done


def _failed(name: str, exc: Exception) -> dict:
    if not isinstance(exc, DnsProblem):
        print(f"dns: {type(exc).__name__}: {exc}", flush=True)
    reason = str(exc)[:300]
    journal.add_event("dns_failed", "warning", name, message=reason)
    return {"name": name, "result": "failed", "reason": reason}
