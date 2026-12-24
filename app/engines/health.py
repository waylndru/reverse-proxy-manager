"""Checks servers for nginx and Caddy the way HAProxy does it by itself, and UDP servers for all."""

import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .. import sitecheck
from . import applied, live

FALL = 3
RISE = 2
TIMEOUT = 5.0


def _seconds(value: str) -> float:
    match = re.fullmatch(r"(\d+)(ms|s|m|h|d)?", str(value or ""))
    if not match:
        return 5.0
    return max(1.0, int(match[1]) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86_400}[match[2] or "ms"])


def wanted() -> dict[str, dict]:
    """Everything the running configuration asks to check, by "service/server"."""
    tables, checks_itself = applied.tables(), live() == "haproxy"
    backends = {
        row["id"]: row for row in tables.get("backends", [])
        if row["enabled"] and (row["mode"] == "udp" or not checks_itself)
    }
    result = {}
    for server in tables.get("servers", []):
        backend = backends.get(server["backend_id"])
        if backend and server["enabled"] and server["check"]:
            result[f"{backend['name']}/{server['name']}"] = {
                "address": server["address"].strip("[]"), "port": server["port"],
                "every": _seconds(backend["health_check_interval"]),
                "tls": bool(server["ssl"] or backend["ssl_to_backend"]),
                "udp": backend["mode"] == "udp",
                "path": backend["health_check_uri"] if backend["mode"] == "http" and backend["health_check"] else "",
            }
    for route in tables.get("passthrough_routes", []):
        if route["enabled"] and route["health_check"] and not checks_itself:
            result[f"rpm_pt_tls_{route['id']}/passthrough_target"] = {
                "address": route["target_address"].strip("[]"), "port": route["target_port"], "every": 2.0,
                "tls": False, "path": "",
            }
    return result


def _datagram(address: str, port: int, timeout: float) -> tuple[bool, str, str]:
    """There is no connection to try. A closed port is reported by the system of the
    server; silence is normal, because most services ignore an empty packet."""
    try:
        family, _kind, _protocol, _name, target = socket.getaddrinfo(address, port, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.settimeout(timeout)
            probe.connect(target)
            probe.send(b"")
            probe.recv(1)
    except TimeoutError:
        pass
    except OSError as exc:
        return False, "L4CON", exc.strerror or str(exc)
    return True, "L4OK", ""


def look(item: dict) -> tuple[bool, str, str]:
    """Whether the server is fine, a code like the ones of HAProxy, and words."""
    timeout = min(TIMEOUT, item["every"])
    if item.get("udp"):
        # Long enough for the network to notice that the whole machine is gone.
        return _datagram(item["address"], item["port"], min(4.0, timeout))
    if not item["path"]:
        try:
            socket.create_connection((item["address"], item["port"]), timeout).close()
            return True, "L4OK", ""
        except TimeoutError:
            return False, "L4TOUT", "timeout"
        except OSError as exc:
            return False, "L4CON", exc.strerror or str(exc)
    result = sitecheck.probe(
        item["address"], item["port"], tls=item["tls"], host=item["address"], path=item["path"], timeout=timeout,
    )
    if result["status"]:
        fine = 200 <= result["status"] < 400
        return fine, "L7OK" if fine else "L7STS", str(result["status"])
    return False, "L7TOUT" if result["error"] == "timeout" else "L4CON", result["error"] or ""


class Prober:
    def __init__(self) -> None:
        self.states: dict[str, dict] = {}
        self._wake = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._loop, name="health", daemon=True).start()

    def wake(self) -> None:
        self._wake.set()

    def failed(self) -> set[str]:
        return {name for name, state in self.states.items() if state["up"] is False}

    def _loop(self) -> None:
        from .. import runtime

        with ThreadPoolExecutor(max_workers=8, thread_name_prefix="health") as pool:
            while True:
                try:
                    if not wanted():
                        changed, self.states = bool(self.states), {}
                        if changed:
                            runtime.sync()
                        self._wake.wait(30 if live() == "haproxy" else 5)
                    elif self.round(pool):
                        runtime.sync()
                except Exception as exc:  # keep checking after any surprise
                    print(f"health: {type(exc).__name__}: {exc}", flush=True)
                self._wake.wait(0.5)
                self._wake.clear()

    def round(self, pool) -> bool:
        """Check what is due; returns whether any server changed its state."""
        items, now = wanted(), time.monotonic()
        states = {
            name: self.states.get(name) or {"up": None, "streak": 0, "next": 0.0, "since": time.time(), "code": "", "text": ""}
            for name in items
        }
        due = [name for name in items if states[name]["next"] <= now]
        changed = states.keys() != self.states.keys()
        names = {items[name]["address"] for name in due}
        list(pool.map(_look_up, [name for name in names if not re.fullmatch(r"[0-9.]+|.*:.*", name)]))
        for name, (fine, code, text) in zip(due, pool.map(look, [items[name] for name in due])):
            state = states[name]
            state.update(code=code, text=text, next=now + items[name]["every"])
            if state["up"] is None:
                state["up"], changed = fine, True
                continue
            if fine == state["up"]:
                state["streak"] = 0
                continue
            state["streak"] += 1
            if state["streak"] >= (RISE if fine else FALL):
                state.update(up=fine, streak=0, since=time.time())
                changed = True
        self.states = states
        return changed


def addresses(host: str) -> set[str]:
    """A server given by name shows up with its address in connections and logs."""
    return _resolved.get(host) or {host}


def _look_up(host: str) -> None:
    try:
        _resolved[host] = {item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except OSError:
        pass  # what was known stays


_resolved: dict[str, set[str]] = {}
prober = Prober()
