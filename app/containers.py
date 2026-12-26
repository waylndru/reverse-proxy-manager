"""Containers of Docker on this machine: where they are, and services that go after them.

A small program of its own (scripts/reverse-proxy-containers) talks to Docker and leaves a
list in a file. The manager only reads that file, so breaking into it does not open Docker.

A container that is created again may get another address. A server that belongs to one
remembers it as ``name:port``, and gets the new address without the owner doing anything.
"""

import concurrent.futures
import json
import re
import threading
import time
from pathlib import Path

from sqlalchemy.orm import Session

from . import changes, discovery, models
from .database import SessionLocal
from .engines import applied

STATE = Path("/run/reverse-proxy-containers/state.json")
INTERVAL = 0.5  # only looks whether the list is a new one
CHECK = 2
SOON = 5
AGAIN = 60  # after something that did not work
LOOK_AGAIN = 30  # an application that did not answer may still have been starting
LINK_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,140}:\d{1,5}")
NOWHERE = ("127.0.0.1", 1)  # nothing listens there, and only root could
AUTOMATIC, HIDDEN = "containers_automatic", "containers_hidden"
# These never show a web page, so there is no need to knock.
NOT_WEB = {22, 25, 53, 110, 143, 389, 465, 587, 636, 993, 995, 1433, 1521, 1883, 3306, 3389, 5432, 5672, 6379, 9042, 11211, 27017}

_lock = threading.Lock()
_cache: tuple = (None, None)


def listed() -> list[dict] | None:
    """All containers, or None when there is no Docker, or it does not run."""
    global _cache
    try:
        info = STATE.stat()
        stamp = (info.st_mtime_ns, info.st_ino)
        with _lock:
            if _cache[0] != stamp:
                found = json.loads(STATE.read_text(encoding="utf-8"))
                _cache = (stamp, found["containers"] if found.get("version") == 1 else None)
            return _cache[1]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def places(container: dict) -> dict[int, tuple[str, int]]:
    """For every TCP port of the program the address at which this machine reaches it."""
    result = {}
    own = next(iter(container["networks"].values()), "")
    for item in container["ports"]:
        if item["kind"] != "tcp":
            continue
        if item["host_port"]:
            # Published by Docker itself: this address stays when the container is created again.
            host = {"0.0.0.0": "127.0.0.1", "": "127.0.0.1", "::": "::1"}.get(item["host_address"], item["host_address"])
            before = result.get(item["port"])
            if before is None or before[0] == own or (":" in before[0] and ":" not in host):
                result[item["port"]] = (host, item["host_port"])
        elif own:
            result.setdefault(item["port"], (own, item["port"]))
    return result


def place(container: dict, port: int) -> tuple[str, int] | None:
    """The same for one port, also for one that the image does not mention."""
    known = places(container).get(port)
    if known:
        return known
    if container["host_network"]:
        return "127.0.0.1", port
    own = next(iter(container["networks"].values()), "")
    return (own, port) if own else None


refused: set[tuple[str, int]] = set()  # addresses that turned out to be the manager itself


def resolve(link: str, found: list[dict] | None = None, current: tuple[str, int] | None = None) -> tuple[str, int] | None:
    """Where ``name:port`` is now. None when it does not run, and then nothing should change.

    Docker gives a free address to the next container. If that happened to the ``current`` one, visitors
    would get somebody else's application under this name, so the answer is NOWHERE until it is back.
    """
    name, _, port = (link or "").rpartition(":")
    if not name or not port.isdigit():
        return None
    for container in (listed() if found is None else found) or []:
        if container["name"] == name and container["running"]:
            now = place(container, int(port))
            return NOWHERE if now in refused and now != current else now
    for container in (listed() if found is None else found) or []:
        if current and container["running"] and (
            current[0] in container["networks"].values() or current in places(container).values()
        ):
            return NOWHERE
    return None


def setting(db: Session, key: str) -> str:
    row = db.get(models.AppSetting, key)
    return row.value if row else ""


def remember(db: Session, key: str, value: str) -> None:
    db.merge(models.AppSetting(key=key, value=value))
    db.commit()


# --- what the applications inside say about themselves --------------------------

_seen: dict[tuple[str, str, int], tuple[float, dict | None]] = {}  # an address alone may change hands
_asking = threading.Lock()


def _to_ask(found: list[dict]) -> list[tuple[str, str, int]]:
    now = time.monotonic()
    wanted = {
        (container["name"], *address) for container in found if container["running"] and not container["one_off"]
        for port, address in places(container).items() if port not in NOT_WEB
    }
    for address in [address for address in list(_seen) if address not in wanted]:
        _seen.pop(address, None)
    return sorted(
        address for address in wanted
        if address not in _seen or (_seen[address][1] is None and now - _seen[address][0] > LOOK_AGAIN)
    )


def _ask(addresses: list[tuple[str, str, int]]) -> None:
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            for address, answer in zip(addresses, pool.map(lambda item: discovery.identify(*item[1:]), addresses)):
                _seen[address] = (time.monotonic(), answer)
    finally:
        _asking.release()


def look(db: Session) -> dict:
    """Everything the interface and an assistant want to know. Asks the applications in the background."""
    found = listed()
    if found is None:
        return {"available": False, "looking": False, "automatic": setting(db, AUTOMATIC) == "true", "containers": []}
    waiting = _to_ask(found)
    if waiting and _asking.acquire(blocking=False):
        threading.Thread(target=_ask, args=(waiting,), name="containers", daemon=True).start()
    services = {}
    for server in db.query(models.Server):
        services[server.container or (server.address, server.port)] = server.backend
    hidden = set(json.loads(setting(db, HIDDEN) or "[]"))
    result = []
    for container in found:
        if container["one_off"]:
            continue
        ports = []
        for port, address in sorted(places(container).items()):
            backend = services.get(f"{container['name']}:{port}") or services.get(address)
            seen = (container["name"], *address)
            answer = _seen.get(seen, (0, None))[1]
            ports.append({
                "port": port, "address": address[0], "host_port": address[1],
                "asked": seen in _seen or port in NOT_WEB,
                "web": {key: answer[key] for key in ("scheme", "status", "title")} if answer else None,
                "service": {"id": backend.id, "name": backend.name} if backend else None,
            })
        result.append({
            **{key: container[key] for key in ("name", "image", "running", "project", "service", "labels")},
            "ports": ports, "hidden": container["name"] in hidden,
        })
    return {
        "available": True, "looking": bool(waiting), "automatic": setting(db, AUTOMATIC) == "true", "containers": result,
    }


# --- following ------------------------------------------------------------------


def moved(found: list[dict]) -> bool:
    """Whether what runs leads to an address that a container no longer has. Cheap enough to ask all the time."""
    for row in applied.tables().get("servers", []):
        current = row["address"], row["port"]
        now = resolve(row.get("container") or "", found, current)
        if now and now != current:
            return True
    return False


class _Watch:
    def __init__(self) -> None:
        self.seen: list[dict] | None = None
        self.later = self.failed = self.check = 0.0
        self.wake = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._loop, name="containers", daemon=True).start()

    def _loop(self) -> None:
        while True:
            if self.wake.wait(INTERVAL):
                self.wake.clear()
                self.later = self.failed = self.check = 0.0
            try:
                self.look()
            except Exception as exc:  # keep watching after any surprise
                print(f"containers: {type(exc).__name__}: {exc}", flush=True)

    def look(self) -> None:
        from . import container_labels  # it publishes, and with that needs nearly everything else

        found = listed()
        if found is None:
            self.seen = None
            return
        if found is not self.seen:
            self.seen, self.later, self.failed, self.check = found, 0.0, 0.0, 0.0
        now = time.monotonic()
        if now < self.check:
            return
        self.check = now + CHECK
        # After a trial an old address may be back without any news from Docker.
        if now >= self.failed and (now >= self.later or moved(found)):
            self.failed = now + AGAIN
            with SessionLocal() as db:
                changes.follow_containers(db, lambda link, current: resolve(link, found, current))
            self.failed = 0.0
        if now >= self.later:
            self.later = now + AGAIN
            with SessionLocal() as db:
                container_labels.publish(db, found)
            if container_labels.soon():
                self.later = time.monotonic() + SOON


watch = _Watch()
