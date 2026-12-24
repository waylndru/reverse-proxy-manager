"""Live statistics.

nginx and Caddy have nothing comparable; see ``engines.stats`` for them. For HAProxy:

Samples come from a read-only stats socket ("level user") that the generated
configuration opens for the service account. Until that configuration has been
applied once, the password-protected statistics page is used instead.
"""

import base64
import csv
import io
import os
import socket
import sqlite3
import threading
import time
import urllib.request
from collections import deque

from . import engines, journal, models
from .engines import haproxy
from .database import SessionLocal
from .engines import applied
from .engines.stats import connections, traffic

FAST_INTERVAL = 2.0
IDLE_INTERVAL = 10.0
SOCKET_TIMEOUT = 3.0
# A restart or a change of the server is not an outage.
OUTAGE_SECONDS = 8.0
# A server that was never seen working may just be starting.
FIRST_SECONDS = 30
# Listeners behind another one, whose traffic would be counted twice.
INNER = ("rpm_terminated_", "rpm_rdp_")
COUNTERS = ("req", "bin", "bout", "s2", "s3", "s4", "s5", "conn")


def _socket_command(command: str) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(SOCKET_TIMEOUT)
        client.connect(haproxy.MONITOR_SOCKET)
        client.sendall(f"{command}\n".encode())
        chunks = []
        while chunk := client.recv(65536):
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "replace")


def _stats_page() -> str:
    with SessionLocal() as db:
        config = {row.key: row.value for row in db.query(models.GlobalConfig).all()}
    if config.get("stats_enabled") != "true":
        raise OSError("statistics page is disabled")
    credentials = f"{config.get('stats_user')}:{config.get('stats_pass')}".encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{int(config.get('stats_port', 8404))}/stats;csv",
        headers={"Authorization": f"Basic {base64.b64encode(credentials).decode()}"},
    )
    with urllib.request.urlopen(request, timeout=SOCKET_TIMEOUT) as response:
        return response.read(5_000_000).decode("utf-8", "replace")


def _number(value: str | None) -> int:
    try:
        return int(value or 0)
    except ValueError:
        return 0


def parse_csv(text: str) -> list[dict]:
    text = text.lstrip()
    if not text.startswith("# "):
        raise ValueError("unexpected statistics output")
    rows = []
    for row in csv.DictReader(io.StringIO(text[2:])):
        name, server = row.get("pxname"), row.get("svname")
        if not name or not server:
            continue
        kind = {"FRONTEND": "frontend", "BACKEND": "backend"}.get(server, "server")
        requests = _number(row.get("req_tot"))
        connections = _number(row.get("stot"))
        rows.append({
            "proxy": name, "server": server, "kind": kind,
            "status": row.get("status") or "",
            "refused": _number(row.get("dcon")) + _number(row.get("dses")),
            "mode": row.get("mode") or "",
            "sessions": _number(row.get("scur")),
            "queue": _number(row.get("qcur")),
            # Not the whole duration: a websocket or a large download would count as a slow answer.
            "latency": _number(row.get("rtime" if row.get("mode") == "http" else "ttime")),
            "since": _number(row.get("lastchg")),
            "check": row.get("last_chk") or row.get("check_status") or "",
            "check_code": (row.get("check_status") or "").lstrip("* "),
            "weight": _number(row.get("weight")),
            "active": _number(row.get("act")) + _number(row.get("bck")),
            "address": row.get("addr") or "",
            "req": requests, "conn": connections,
            "bin": _number(row.get("bin")), "bout": _number(row.get("bout")),
            "s2": _number(row.get("hrsp_2xx")), "s3": _number(row.get("hrsp_3xx")),
            "s4": _number(row.get("hrsp_4xx")), "s5": _number(row.get("hrsp_5xx")),
        })
    return rows


def is_up(row: dict) -> bool | None:
    """None when nothing checks this object, so its state is unknown."""
    status = row["status"]
    if row.get("check_code") == "INI":
        return None  # HAProxy reports UP until the first check after a reload has finished
    if status.startswith(("UP", "OPEN", "DRAIN")):
        return True
    if status.startswith("DOWN"):
        return False
    return None


class Collector:
    def __init__(self) -> None:
        self.version = 0
        self.snapshot: dict = {"ok": False, "ts": 0, "source": None, "proxies": {}, "total": {}}
        self.live: deque = deque(maxlen=300)
        self.viewers = 0
        self._previous: dict[tuple[str, str], dict] = {}
        self._previous_at = 0.0
        self._states: dict[str, bool] = {}
        self._log_counters = False
        self._answered = False
        self._silent_since: float | None = None
        self._told_down: bool | None = None
        self._minute = 0
        self._bucket: dict[str, dict] = {}
        self._wake = threading.Event()

    turned_away = 0

    def start(self) -> None:
        threading.Thread(target=self._loop, name="metrics", daemon=True).start()

    def wake(self) -> None:
        self._wake.set()

    def _loop(self) -> None:
        while True:
            started = time.monotonic()
            try:
                self.sample()
            except Exception as exc:  # the collector must survive any bad sample
                print(f"metrics: {type(exc).__name__}: {exc}", flush=True)
            interval = FAST_INTERVAL if self.viewers > 0 else IDLE_INTERVAL
            self._wake.wait(max(0.2, interval - (time.monotonic() - started)))
            self._wake.clear()

    def _fetch(self) -> tuple[str, list[dict]]:
        if engines.live() != "haproxy":
            return "log", traffic.rows()
        try:
            return "socket", parse_csv(_socket_command("show stat")) + traffic.rows(only_udp=True)
        except (OSError, ValueError):
            return "page", parse_csv(_stats_page()) + traffic.rows(only_udp=True)

    def sample(self) -> None:
        now, moment = time.time(), time.monotonic()
        if self._told_down is None:
            self._told_down = journal.last_kind(("proxy_down", "proxy_up")) == "proxy_down"
        try:
            source, rows = self._fetch()
        except (OSError, ValueError) as exc:
            if self._silent_since is None:
                self._silent_since = moment
            elif not self._told_down and moment - self._silent_since >= OUTAGE_SECONDS and (
                self._answered or applied.tables()
            ):
                self._told_down = True
                journal.add_event("proxy_down", "critical", engines.live(), error=str(exc))
            self._previous = {}
            self.snapshot = {
                "ok": False, "ts": now, "source": None, "error": str(exc),
                "proxies": {}, "total": {},
            }
            self.version += 1
            return
        if self._told_down:
            journal.add_event("proxy_up", "good", engines.live())
        self._answered, self._silent_since, self._told_down = True, None, False

        if self._log_counters != (source == "log"):
            self._previous = {}  # another server, whose counters have nothing to do with these
        self._log_counters = source == "log"
        elapsed = moment - self._previous_at if self._previous else 0
        current = {}
        proxies: dict[str, dict] = {}
        deltas: dict[tuple[str, str], dict] = {}
        for row in rows:
            key = (row["proxy"], row["server"])
            current[key] = row
            before = self._previous.get(key)
            # A reload starts the counters from zero again.
            restarted = before is not None and row["conn"] < before["conn"]
            delta = {
                name: 0 if before is None else max(0, row[name] - (0 if restarted else before[name]))
                for name in COUNTERS
            }
            deltas[key] = delta
            view = {
                field: row[field]
                for field in ("status", "sessions", "queue", "latency", "since", "check", "check_code",
                              "weight", "active", "mode")
            }
            view["up"] = is_up(row)
            rate = {name: round(delta[name] / elapsed, 2) if elapsed else 0 for name in COUNTERS}
            view["rps"] = rate["req"]
            view["cps"] = rate["conn"]
            view["in"] = round(rate["bin"])
            view["out"] = round(rate["bout"])
            view["e4"] = rate["s4"]
            view["e5"] = rate["s5"]
            proxy = proxies.setdefault(row["proxy"], {"servers": {}})
            if row["kind"] == "server":
                view["address"] = row["address"]
                proxy["servers"][row["server"]] = view
            else:
                proxy[row["kind"]] = view

        public = [
            item for name, item in proxies.items()
            if "frontend" in item and name != "stats"
        ]
        outer = [
            item for name, item in proxies.items()
            if "frontend" in item and name != "stats" and not name.startswith(INNER)
        ]
        total = {
            "rps": round(sum(item["frontend"]["rps"] for item in public), 2),
            "e4": round(sum(item["frontend"]["e4"] for item in public), 2),
            "e5": round(sum(item["frontend"]["e5"] for item in public), 2),
            "in": sum(item["frontend"]["in"] for item in outer),
            "out": sum(item["frontend"]["out"] for item in outer),
            "sessions": sum(item["frontend"]["sessions"] for item in outer),
        }
        self.turned_away = sum(row.get("refused", 0) for row in rows if row["kind"] == "frontend")
        self._track_states(rows)
        self._accumulate(now, rows, deltas)
        self._previous, self._previous_at = current, moment
        self.snapshot = {
            "ok": True, "ts": now, "source": source, "proxies": proxies, "total": total,
        }
        self.live.append({"ts": now, **total})
        self.version += 1

    def _track_states(self, rows: list[dict]) -> None:
        for row in rows:
            if row["kind"] != "server":
                continue
            up = is_up(row)
            if up is None:
                continue
            name = f"{row['proxy']}/{row['server']}"
            before = self._states.get(name)
            if before is None:
                if not up and row["since"] < FIRST_SECONDS:
                    continue
                before = journal.last_kind(("server_down", "server_up"), name) != "server_down"
            if up and before is False and row["check_code"] and not row["check_code"].endswith("OK"):
                # Right after a reload a dead server counts as UP until enough checks have failed.
                continue
            self._states[name] = up
            if before == up:
                continue
            journal.add_event(
                "server_up" if up else "server_down",
                "good" if up else "critical",
                name, check=row["check"], address=row["address"],
            )

    def _accumulate(self, now: float, rows: list[dict], deltas: dict) -> None:
        minute = int(now) // 60 * 60
        if minute != self._minute:
            bucket, previous = self._bucket, self._minute
            self._bucket, self._minute = {}, minute
            try:
                self._store(now, bucket, previous)
            except (sqlite3.Error, OSError) as exc:  # a full disk must not stop the live figures
                print(f"metrics: {type(exc).__name__}: {exc}", flush=True)
        for row in rows:
            if row["kind"] == "server" or row["proxy"] == "stats":
                continue
            delta = deltas[(row["proxy"], row["server"])]
            name = row["proxy"]
            if row["kind"] == "frontend":
                self._add(f"in:{name}", row, delta, None)
                self._add(
                    "*", row,
                    # The inner half of a split listener repeats the outer traffic.
                    {**delta, "bin": 0, "bout": 0, "conn": 0}
                    if name.startswith(INNER) else delta,
                    None,
                )
            else:
                self._add(name, row, delta, is_up(row))
                # Only backends know the response time: weigh it by their requests.
                if row["mode"] == "http" and "*" in self._bucket:
                    self._bucket["*"]["ms"] += row["latency"] * delta["req"]

    @staticmethod
    def _store(now: float, bucket: dict[str, dict], minute: int) -> None:
        for proxy, item in bucket.items():
            samples, checked = item.pop("samples"), item.pop("checked")
            count = item["req"] if proxy == "*" else samples
            item["ms"] = item["ms"] / count if count else 0
            item["up"] = item["up"] / checked if checked else None
        try:
            if bucket:
                journal.store_minute(minute, bucket)
        finally:
            if minute == 0:
                # Catch up with what a previous run recorded but did not fold.
                journal.compact(now, journal.MINUTE_RETENTION)
            elif int(now) // 60 % 15 == 0:
                journal.compact(now)

    def _add(self, proxy: str, row: dict, delta: dict, up: bool | None) -> None:
        item = self._bucket.setdefault(proxy, {
            "req": 0, "e4": 0, "e5": 0, "bin": 0, "bout": 0, "ms": 0.0,
            "conn": 0, "up": 0, "samples": 0, "checked": 0,
        })
        # The total counts requests only; the connections carrying them would come on top.
        item["req"] += delta["req"] if row["mode"] == "http" or proxy == "*" else delta["conn"]
        item["e4"] += delta["s4"]
        item["e5"] += delta["s5"]
        item["bin"] += delta["bin"]
        item["bout"] += delta["bout"]
        item["conn"] = max(item["conn"], row["sessions"])
        if proxy != "*":
            item["ms"] += row["latency"]
        item["samples"] += 1
        if up is not None:
            item["checked"] += 1
            item["up"] += up


def _other_info() -> dict:
    state = engines.status()
    uptime = None
    if state["pid"]:
        try:
            with open("/proc/uptime", encoding="ascii") as file:
                now = float(file.read().split()[0])
            with open(f"/proc/{state['pid']}/stat", encoding="ascii") as file:
                started = int(file.read().rpartition(")")[2].split()[19])
            uptime = max(0, round(now - started / os.sysconf("SC_CLK_TCK")))
        except (OSError, ValueError, IndexError):
            pass
    _listening, ours, _theirs = connections()
    ports = {row["bind_port"] for row in applied.tables().get("frontends", []) if row["enabled"] and row["mode"] != "udp"}
    return {
        "engine": state["engine"], "version": state["version"], "uptime": uptime,
        "connections": sum(ours[port] for port in ports), "max_connections": None, "memory_mb": None,
        "idle_percent": None, "ssl_rate": None,
    }


def info() -> dict:
    if engines.live() != "haproxy":
        return _other_info()
    try:
        lines = _socket_command("show info").splitlines()
    except OSError:
        return {}
    values = dict(line.split(": ", 1) for line in lines if ": " in line)
    return {
        "engine": "haproxy",
        "version": values.get("Version", ""),
        "uptime": _number(values.get("Uptime_sec")),
        "connections": _number(values.get("CurrConns")),
        "max_connections": _number(values.get("Maxconn")),
        "memory_mb": _number(values.get("PoolUsed_MB")),
        "idle_percent": _number(values.get("Idle_pct")),
        "ssl_rate": _number(values.get("SslFrontendKeyRate")),
    }


collector = Collector()
