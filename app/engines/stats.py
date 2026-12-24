"""Statistics for nginx and Caddy in the shape of the HAProxy statistics table.

UDP entries are counted here for HAProxy too, because it does not carry them.

Requests and bytes are counted from the access log, open connections come from the
kernel and the state of servers from our own checks.
"""

import ipaddress
import threading
import time
from collections import Counter

from . import applied
from .health import addresses, prober

NAMES = {"FRONTEND": "frontend", "BACKEND": "backend"}
ESTABLISHED, LISTENING, UNCONNECTED = "01", "0A", "07"


def _address(raw: str) -> tuple[str, int]:
    host, port = raw.split(":")
    if len(host) == 8:
        value = ipaddress.ip_address(bytes.fromhex(host)[::-1])
    else:
        words = b"".join(bytes.fromhex(host[index:index + 8])[::-1] for index in range(0, 32, 8))
        value = ipaddress.ip_address(words)
        value = value.ipv4_mapped or value
    return str(value), int(port, 16)


def connections(protocol: str = "tcp") -> tuple[set[int], Counter, Counter]:
    """Listening ports, open connections by our port and by the address of the other side."""
    listening, ours, theirs = set(), Counter(), Counter()
    unbound = UNCONNECTED if protocol == "udp" else LISTENING
    for name in (f"/proc/net/{protocol}", f"/proc/net/{protocol}6"):
        try:
            with open(name, encoding="ascii") as file:
                next(file)
                for line in file:
                    fields = line.split()
                    if fields[3] == unbound:
                        listening.add(int(fields[1].split(":")[1], 16))
                    elif fields[3] == ESTABLISHED:
                        ours[int(fields[1].split(":")[1], 16)] += 1
                        theirs[_address(fields[2])] += 1
        except OSError:
            continue
    return listening, ours, theirs


class Traffic:
    def __init__(self) -> None:
        self._counters: dict[tuple[str, str], Counter] = {}
        self._latency: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        self.refused = 0

    def observe(self, entry: dict) -> None:
        with self._lock:
            if entry["term"] == "PR--":
                self.refused += 1
                return
            keys = [(entry["fe"], "FRONTEND")]
            if entry["be"] != entry["fe"]:
                keys.append((entry["be"], "BACKEND"))
                if entry["srv"] != "<NOSRV>":
                    keys.append((entry["be"], entry["srv"]))
            for key in keys:
                counter = self._counters.setdefault(key, Counter())
                counter["conn"] += 1
                counter["bout"] += entry["bytes"]
                counter["bin"] += entry.get("in", 0)
                if entry["type"] == "http":
                    counter["req"] += 1
                    counter[f"s{max(0, entry['status']) // 100}"] += 1
                    # Time to the answer; the whole duration would make a websocket or a download look slow.
                    taken = entry["ms"] if entry["be"] == entry["fe"] else entry.get("wait", 0)
                    if entry["status"] != 101 and taken >= 0:
                        before = self._latency.get(key, taken)
                        self._latency[key] = before + (taken - before) / 20

    def rows(self, only_udp: bool = False) -> list[dict]:
        tables = applied.tables()
        frontends = [
            row for row in tables.get("frontends", []) if row["enabled"] and (row["mode"] == "udp" or not only_udp)
        ]
        if only_udp and not frontends:
            return []
        listening, ours, theirs = connections()
        ports, _none, clients = connections("udp")
        if not only_udp and frontends and not any(
            row["bind_port"] in (ports if row["mode"] == "udp" else listening) for row in frontends
        ):
            raise OSError("nothing listens on the ports of the entries")
        states, now, rows = prober.states, time.time(), []

        def add(proxy: str, server: str, mode: str, status: str, **values) -> None:
            key = (proxy, server)
            with self._lock:
                counter = Counter(self._counters.get(key, ()))
                latency = self._latency.get(key, 0)
            rows.append({
                "proxy": proxy, "server": server, "kind": NAMES.get(server, "server"), "status": status,
                "refused": 0, "mode": mode, "sessions": 0, "queue": 0, "latency": round(latency), "since": 0,
                "check": "", "check_code": "", "weight": 1, "active": 0, "address": "",
                **{name: counter[name] for name in ("req", "conn", "bin", "bout", "s2", "s3", "s4", "s5")}, **values,
            })

        def service(name: str, mode: str, servers: list[tuple[str, str, int]]) -> None:
            from .. import runtime

            up, known, total = 0, 0, 0
            for server, host, port in servers:
                state = states.get(f"{name}/{server}")
                chosen = runtime.server_state(name, server)
                if chosen != "ready":
                    status = "MAINT" if chosen == "maint" else "DRAIN"
                elif state is None or state["up"] is None:
                    status = "no check"
                else:
                    status = "UP" if state["up"] else "DOWN"
                usable = status in {"UP", "no check"}
                up += usable
                known += state is not None and state["up"] is not None
                sessions = sum((clients if mode == "udp" else theirs)[address, port] for address in addresses(host))
                total += sessions
                add(name, server, mode, status, address=f"{host}:{port}", sessions=sessions, active=int(usable),
                    since=round(now - state["since"]) if state else 0,
                    check=" ".join((state["code"], state["text"])).strip() if state else "",
                    check_code=state["code"] if state else "")
            add(name, "BACKEND", mode, "UP" if up or not servers else "DOWN", active=up, sessions=total)

        first = next((row for row in frontends if row["mode"] != "udp"), None)
        for row in frontends:
            if row["mode"] == "udp":
                add(row["name"], "FRONTEND", "udp", "OPEN" if row["bind_port"] in ports else "DOWN", sessions=sum(
                    clients[server["address"].strip("[]"), server["port"]] for server in tables.get("servers", [])
                    if server["backend_id"] == row["default_backend_id"]
                ))
                continue
            add(row["name"], "FRONTEND", row["mode"], "OPEN", sessions=ours[row["bind_port"]],
                refused=self.refused if row is first else 0)
        for backend in tables.get("backends", []):
            if backend["enabled"] and (backend["mode"] == "udp" or not only_udp):
                service(backend["name"], backend["mode"], [
                    (row["name"], row["address"].strip("[]"), row["port"])
                    for row in tables.get("servers", []) if row["backend_id"] == backend["id"] and row["enabled"]
                ])
        for route in tables.get("passthrough_routes", []):
            if route["enabled"] and not only_udp:
                service(f"rpm_pt_tls_{route['id']}", "tcp",
                        [("passthrough_target", route["target_address"].strip("[]"), route["target_port"])])
        return rows


traffic = Traffic()
