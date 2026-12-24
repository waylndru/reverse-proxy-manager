"""In-memory view of the access log.

The web server sends a copy of its log over loopback UDP. Nothing is written to disk
and query strings are dropped, because they routinely carry tokens.
"""

import re
import socket
import threading
import time
from collections import Counter, deque

from . import sitecheck
from .engines import logs

LISTEN = ("127.0.0.1", 8403)
CAPACITY = 5000
LONGEST_LINE = 8192  # HAProxy is told to stop at 4096

PREFIX = r"(?P<ip>[0-9a-fA-F.:]+):\d+ \[[^\]]+\] (?P<fe>\S+?)(?P<tls>~)? (?P<be>[^/\s]+)/(?P<srv>\S+) "
HTTP_RE = re.compile(
    PREFIX + r"(?P<tq>-?\d+)/(?P<tw>-?\d+)/(?P<tc>-?\d+)/(?P<tr>-?\d+)/\+?(?P<ta>-?\d+) "
    r"(?P<status>-?\d+) \+?(?P<bytes>\d+) \S+ \S+ (?P<term>\S{4}) \S+ \S+ "
    r"(?:\{(?P<captures>[^}]*)\} )?(?:\{[^}]*\} )?\"(?P<request>.*)\"?\s*$"
)
TCP_RE = re.compile(
    PREFIX + r"(?P<tw>-?\d+)/(?P<tc>-?\d+)/\+?(?P<ta>-?\d+) \+?(?P<bytes>\d+) (?P<term>\S{2}) "
)
ESCAPE_RE = re.compile(r"#([0-9A-F]{2})")


def _decode(value: str) -> str:
    return ESCAPE_RE.sub(lambda match: chr(int(match[1], 16)), value)


def parse_line(line: str) -> dict | None:
    if line.startswith("{") or " rpm: {" in line[:60]:
        return logs.parse(line)
    if len(line) > LONGEST_LINE:
        return None  # searching it would take seconds
    match = HTTP_RE.search(line)
    if match:
        captures = (match["captures"] or "").split("|")
        request = match["request"].rstrip('"').split(" ")
        method, path = (request[0], request[1]) if len(request) > 1 else ("", "<BADREQ>")
        host = _decode(captures[0]).lower() if captures else ""
        if "://" in path:  # HTTP/2 requests are logged with an absolute URI
            path = "/" + path.split("://", 1)[1].partition("/")[2]
        return {
            "type": "http", "ip": match["ip"].removeprefix("::ffff:"), "fe": match["fe"],
            "tls": bool(match["tls"]), "be": match["be"], "srv": match["srv"],
            "status": int(match["status"]), "bytes": int(match["bytes"]),
            "ms": max(0, int(match["ta"])), "wait": int(match["tr"]), "term": match["term"],
            "host": host, "ua": _decode(captures[1]) if len(captures) > 1 else "",
            "http": logs.http_version(request[2] if len(request) > 2 else ""),
            "method": method, "path": _decode(path.partition("?")[0])[:300],
        }
    match = TCP_RE.search(line)
    if match:
        if match["be"].startswith("rpm_tls_terminate_"):
            return None  # the decrypted half is logged as requests
        if match["be"].startswith("rpm_rdp_") or match["fe"].startswith("rpm_rdp_"):
            return None  # the RDP dispatcher describes these itself
        return {
            "type": "tcp", "ip": match["ip"].removeprefix("::ffff:"), "fe": match["fe"],
            "tls": bool(match["tls"]), "be": match["be"], "srv": match["srv"],
            "status": 0, "bytes": int(match["bytes"]), "ms": max(0, int(match["ta"])),
            "wait": int(match["tc"]), "term": match["term"], "host": "", "ua": "",
            "method": "TCP", "path": "",
        }
    return None


class AccessLog:
    def __init__(self) -> None:
        self.entries: deque = deque(maxlen=CAPACITY)
        # Open pages keep old entries, so the numbers must grow over a restart as well.
        self.last_id = int(time.time() * 1000)
        self.last_seen = 0.0
        self._complained = 0.0
        self._lock = threading.Lock()
        self._listeners: list = []

    def subscribe(self, callback) -> None:
        self._listeners.append(callback)

    def start(self) -> None:
        threading.Thread(target=self._listen, name="access-log", daemon=True).start()

    def _listen(self) -> None:
        while True:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
                    receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
                    receiver.bind(LISTEN)
                    while True:
                        self._take(receiver.recv(65535).decode("utf-8", "replace"))
            except OSError as exc:
                print(f"access log listener: {exc}", flush=True)
                time.sleep(10)

    def _take(self, line: str) -> None:
        """Any program of this machine can write here, and the guard depends on this thread."""
        try:
            self.feed(line)
        except Exception as exc:
            if time.time() - self._complained > 60:
                self._complained = time.time()
                print(f"access log: {type(exc).__name__}: {exc}", flush=True)

    def feed(self, line: str) -> None:
        self.last_seen = time.time()
        entry = parse_line(line)
        if entry is None or entry["fe"] == "stats" or entry["ua"] == sitecheck.USER_AGENT:
            return
        with self._lock:
            self.last_id += 1
            entry["id"] = self.last_id
            entry["ts"] = self.last_seen
            self.entries.append(entry)
        for callback in self._listeners:
            callback(entry)

    def since(self, last_id: int, limit: int = 200) -> list[dict]:
        if last_id >= self.last_id:
            return []
        with self._lock:
            result = []
            for entry in reversed(self.entries):
                if entry["id"] <= last_id or len(result) >= limit:
                    break
                result.append(entry)
        return result[::-1]

    def search(self, **filters) -> list[dict]:
        text = (filters.get("q") or "").lower()
        status, backend = filters.get("status") or "", filters.get("backend") or ""
        limit = filters.get("limit") or 200
        with self._lock:
            entries = list(self.entries)
        result = []
        for entry in reversed(entries):
            if status and not str(entry["status"]).startswith(status.rstrip("x")):
                continue
            if backend and entry["be"] != backend:
                continue
            if text and text not in (
                f"{entry['ip']} {entry['host']}{entry['path']} {entry['method']} http/{entry.get('http')} "
                f"{entry['be']} {entry['ua']}".lower()
            ):
                continue
            result.append(entry)
            if len(result) >= limit:
                break
        return result

    def hosts(self, seconds: int = 60) -> dict[str, int]:
        """Recent requests by "backend|host", used to animate the scheme."""
        cutoff = time.time() - seconds
        counter: Counter = Counter()
        with self._lock:
            for entry in reversed(self.entries):
                if entry["ts"] < cutoff:
                    break
                counter[f"{entry['be']}|{entry['host'].partition(':')[0]}"] += 1
        return dict(counter)

    def results(self, seconds: int) -> dict[str, dict]:
        """How many requests each service answered and how many of them failed."""
        cutoff = time.time() - seconds
        found: dict[str, dict] = {}
        with self._lock:
            for entry in reversed(self.entries):
                if entry["ts"] < cutoff:
                    break
                if entry["type"] != "http" or entry["status"] <= 0 or entry["be"] == entry["fe"]:
                    continue
                counts = found.setdefault(entry["be"], {"total": 0, "failed": 0, "status": 0})
                counts["total"] += 1
                if entry["status"] >= 500:
                    counts["failed"] += 1
                    counts["status"] = counts["status"] or entry["status"]
        return found

    def summary(self, seconds: int = 3600) -> dict:
        cutoff = time.time() - seconds
        with self._lock:
            entries = [entry for entry in self.entries if entry["ts"] >= cutoff]
        clients: dict[str, dict] = {}
        paths: Counter = Counter()
        errors: Counter = Counter()
        agents: Counter = Counter()
        statuses: Counter = Counter()
        versions: Counter = Counter()
        for entry in entries:
            client = clients.setdefault(entry["ip"], {"count": 0, "bytes": 0, "errors": 0})
            client["count"] += 1
            client["bytes"] += entry["bytes"]
            client["errors"] += entry["status"] >= 400
            if entry["type"] != "http":
                continue
            statuses[f"{entry['status'] // 100}xx" if entry["status"] > 0 else "aborted"] += 1
            if entry.get("http"):
                versions[f"HTTP/{entry['http']}"] += 1
            paths[f"{entry['host']}{entry['path']}"] += 1
            if entry["status"] >= 400:
                errors[f"{entry['status']} {entry['host']}{entry['path']}"] += 1
            if entry["ua"]:
                agents[entry["ua"]] += 1
        return {
            "count": len(entries),
            "since": entries[0]["ts"] if entries else None,
            "clients": [
                {"ip": ip, **data}
                for ip, data in sorted(clients.items(), key=lambda item: -item[1]["count"])[:10]
            ],
            "paths": paths.most_common(10),
            "errors": errors.most_common(10),
            "agents": agents.most_common(8),
            "statuses": dict(statuses), "versions": versions.most_common(),
        }


access_log = AccessLog()
