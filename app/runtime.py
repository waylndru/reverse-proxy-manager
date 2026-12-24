"""Keeps the running server equal to what the database says about clients and servers.

nginx and Caddy get the same facts written into the configuration they read, see
``engines.activate``. HAProxy forgets its tables on every reload. The monitoring socket only reveals
how many entries a table holds, which is enough to notice that and refill it.
"""

import json
import re
import subprocess
import threading
from datetime import timedelta

from sqlalchemy.orm import Session

from . import auth, engines, metrics, models, protection, storage
from .engines import haproxy
from .database import SessionLocal
from .engines import applied
from .engines.health import prober
from .privileged import PrivilegedOperationError, run_helper

SESSIONS_KEPT, EVENTS_KEPT = timedelta(days=30), timedelta(days=180)
_lock = threading.Lock()
# None until known: the running configuration may predate the tables.
enforced: bool | None = None


def table_key(address: str) -> str:
    return address if ":" in address else f"::ffff:{address}"


def blocked_addresses(db: Session) -> list[str]:
    now = auth.utcnow()
    return [
        row.address for row in db.query(models.BlockedClient)
        if row.until is None or row.until > now
    ]


def _expected(db: Session) -> dict[str, set[str]]:
    now = auth.utcnow()
    return {
        protection.BLOCKED_TABLE: {table_key(address) for address in blocked_addresses(db)},
        protection.REVOKED_TABLE: {
            row.id for row in db.query(models.RevokedPortalSession)
            if row.expires_at > now
        },
    }


def table_sizes() -> dict[str, int]:
    text = metrics._socket_command("show table")
    return {name: int(used) for name, used in re.findall(r"# table: (\S+?),.*?used:(\d+)", text)}


# What the administrator chose until the next apply, by "service/server".
_chosen: dict[str, str] = {}
CHOSEN_PATH = storage.DATA_DIR / "servers.json"


def _load_chosen() -> None:
    try:
        _chosen.update(json.loads(CHOSEN_PATH.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        pass


_load_chosen()


def _choose(name: str, state: str) -> None:
    if state == "ready":
        _chosen.pop(name, None)
    else:
        _chosen[name] = state
    CHOSEN_PATH.write_text(json.dumps(_chosen), encoding="utf-8")


def forget_chosen() -> None:
    _chosen.clear()
    CHOSEN_PATH.unlink(missing_ok=True)


def server_state(backend: str, server: str) -> str:
    return _chosen.get(f"{backend}/{server}", "ready")


def _out_of_use() -> set[str]:
    """Servers to leave out. The last one of a service stays: it may recover unnoticed."""
    chosen, failed = {name for name, state in _chosen.items() if state != "ready"}, prober.failed()
    servers: dict[str, set[str]] = {}
    tables = applied.tables()
    names = {row["id"]: row["name"] for row in tables.get("backends", [])}
    for row in tables.get("servers", []):
        if row["enabled"] and row["backend_id"] in names:
            servers.setdefault(names[row["backend_id"]], set()).add(f"{names[row['backend_id']]}/{row['name']}")
    return chosen.union(*(items & failed for items in servers.values() if items - failed - chosen))


def _network(address: str) -> str:
    # An IPv6 client is known by the network it owns.
    return f"{address}/64" if ":" in address else address


def active_config(name: str, config: str, fresh: bool = False) -> str:
    """``fresh`` starts with all servers in use, like a reload of HAProxy. Until it is
    installed the choices still belong to the running configuration, so they stay."""
    with SessionLocal() as db:
        blocked = sorted(_network(address) for address in blocked_addresses(db))
    return engines.activate(name, config, blocked, set() if fresh else _out_of_use())


def _push(name: str) -> bool:
    """Give the server the current lists if they differ from what it runs.

    "udp" is the nginx beside HAProxy, which only exists when there are UDP entries.
    """
    for _attempt in range(3):
        config, server = engines.read_live(), engines.live()
        done = _push_config(name, config)
        # An apply may have finished while the helper was busy; its configuration must not be lost.
        if engines.live() != server or engines.read_live() == config:
            break
    return done


def _push_config(name: str, config: str) -> bool:
    if name == "udp" and not (config := haproxy.companion_config(config)):
        return True
    if not config:
        return False
    active = active_config(name, config)
    try:
        running = engines.ACTIVE[name].read_text(encoding="utf-8")
        # The helper loads the TCP module of nginx where it is a separate file.
        if re.sub(r"\Aload_module [^\n]*\n", "", running) == active:
            return True
    except OSError:
        pass
    if name == "udp":
        run_helper("udp-runtime", json_input={"active": active}, timeout=100)
        return True
    run_helper("engine-runtime", json_input={"engine": name, "active": active}, timeout=100)
    return True


def _is_datagram(backend: str) -> bool:
    return any(row["name"] == backend and row["mode"] == "udp" for row in applied.tables().get("backends", []))


def _push_datagrams() -> bool:
    try:
        return _push("udp")
    except (PrivilegedOperationError, subprocess.TimeoutExpired, ValueError) as exc:
        print(f"UDP next to HAProxy: {exc}", flush=True)
        return False


def set_server(backend: str, server: str, state: str) -> str:
    """Drain, stop or resume one server until the next apply."""
    name = engines.live()
    if name == "haproxy" and _is_datagram(backend):
        name = "udp"
    if name == "haproxy":
        return run_helper(
            "server-state", json_input={"backend": backend, "server": server, "state": state}, timeout=10
        )
    with _lock:
        key = f"{backend}/{server}"
        before = _chosen.get(key, "ready")
        try:
            _choose(key, state)
            _push(name)
        except Exception:
            _choose(key, before)  # it was reported as failed, so it must not happen later
            raise
    return f"{backend}/{server}: {state}"


def update(table: str, *, add: list[str] = (), remove: list[str] = ()) -> bool:
    """Change single entries at once; False if HAProxy has no such table yet."""
    name = engines.live()
    if name != "haproxy":
        if table != protection.BLOCKED_TABLE:
            return True  # passes are checked against the database for every request
        try:
            with _lock:
                return _push(name)
        except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
            print(f"blocked clients: {exc}", flush=True)
            return False
    if table == protection.BLOCKED_TABLE:
        with _lock:
            _push_datagrams()
    try:
        run_helper("runtime-table", json_input={
            "table": table, "set": list(add), "clear": list(remove), "reset": False,
        }, timeout=15)
        return True
    except PrivilegedOperationError as exc:
        print(f"runtime table {table}: {exc}", flush=True)
        return False


def forget_old(db: Session) -> None:
    """Every failed sign-in from the internet leaves a row, and all of them are in every copy."""
    now = auth.utcnow()
    ended = now - SESSIONS_KEPT
    db.query(models.UserSession).filter(
        (models.UserSession.expires_at < ended) | (models.UserSession.revoked_at < ended)
    ).delete(synchronize_session=False)
    db.query(models.SecurityEvent).filter(
        models.SecurityEvent.created_at < now - EVENTS_KEPT
    ).delete(synchronize_session=False)
    db.commit()


def sync(force: bool = False) -> bool:
    """Refill every table whose size differs; returns whether blocking works."""
    global enforced
    if force:
        prober.wake()  # there may be new servers to look at
    with _lock, SessionLocal() as db:
        now = auth.utcnow()
        db.query(models.RevokedPortalSession).filter(
            models.RevokedPortalSession.expires_at < now
        ).delete()
        db.query(models.PortalSession).filter(models.PortalSession.expires_at < now).delete()
        db.query(models.BlockedClient).filter(
            models.BlockedClient.until < now - timedelta(days=30)
        ).delete()
        db.commit()
        name = engines.live()
        if name != "haproxy":
            try:
                enforced = _push(name)
            except (PrivilegedOperationError, subprocess.TimeoutExpired, ValueError) as exc:
                print(f"runtime state: {exc}", flush=True)
                enforced = False
            return enforced
        _push_datagrams()
        try:
            sizes = table_sizes()
        except (OSError, ValueError):
            enforced = False
            return False
        for table, entries in _expected(db).items():
            if table in sizes and (force or sizes[table] != len(entries)):
                try:
                    run_helper("runtime-table", json_input={
                        "table": table, "set": sorted(entries), "clear": [], "reset": True,
                    }, timeout=30)
                except PrivilegedOperationError as exc:
                    print(f"runtime table {table}: {exc}", flush=True)
        enforced = protection.BLOCKED_TABLE in sizes
        return enforced
