"""Looks at published sites the way visitors see them.

An open port proves little: the application behind it may answer every request
with an error. Each site is therefore opened through the web server once a minute, and
the answers given to real visitors count as well.
"""

import statistics
import threading
import time

from sqlalchemy.orm import Session

from . import journal, models, runtime, sitecheck
from .accesslog import access_log
from .database import SessionLocal
from .metrics import collector

INTERVAL = 60
RETRY = 15
FAILURES_BEFORE_EVENT = 2


def _behind_a_gate(db: Session, item: dict, result: dict) -> dict:
    """The web server answers for a protected service itself, so ask the service."""
    backend = db.get(models.Backend, item["backend_id"]) if item.get("backend_id") else None
    if not backend or not (backend.sso or backend.auth_credentials or backend.networks):
        return result
    if result["status"] not in {302, 401, 403}:
        return result
    server = next((server for server in backend.servers if server.enabled), None)
    if not server:
        return result
    tls = bool(server.ssl or backend.ssl_to_backend)
    return sitecheck.probe(server.address, server.port, tls=tls, host=item["host"])


class SiteWatch:
    def __init__(self) -> None:
        self.sites: dict[str, dict] = {}
        self.trouble: dict[str, dict] = {}
        self._wake = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._loop, name="site-watch", daemon=True).start()

    def wake(self) -> None:
        self._wake.set()

    def _loop(self) -> None:
        time.sleep(5)
        while True:
            try:
                runtime.sync()
                self.check()
            except Exception as exc:  # keep watching after any surprise
                print(f"site watch: {type(exc).__name__}: {exc}", flush=True)
            pending = any(0 < site["failures"] < FAILURES_BEFORE_EVENT for site in self.sites.values())
            self._wake.wait(RETRY if pending else INTERVAL)
            self._wake.clear()

    def check(self) -> None:
        if not collector.snapshot.get("ok"):
            return
        with SessionLocal() as db:
            items = sitecheck.targets(db)
            results = sitecheck.check_all(items)
            closed = {row.name for row in db.query(models.Backend).filter_by(maintenance=True)}
            now, sites, minute = time.time(), {}, {}
            for item in items:
                key = f"{item['host']}:{item['port']}"
                result = _behind_a_gate(db, item, results[key])
                working = sitecheck.is_working(result)
                before = self.sites.get(key)
                failures = 0 if working else (before["failures"] if before else 0) + 1
                site = {
                    **{field: item[field] for field in ("host", "port", "backend", "tls")},
                    "ok": working, "status": result["status"], "ms": result["ms"],
                    "error": result["error"], "failures": failures,
                    "since": before["since"] if before and before["ok"] == working else now,
                    "announced": before["announced"] if before else False, "checked": now,
                }
                paused = item["backend"] in closed
                if failures >= FAILURES_BEFORE_EVENT and not site["announced"] and not paused:
                    site["announced"] = True
                    if not self._servers_down(item["backend"]):
                        journal.add_event(
                            "site_down", "critical", item["host"],
                            service=item["backend"], status=result["status"], error=result["error"] or "",
                        )
                elif working and site["announced"]:
                    site["announced"] = False
                    journal.add_event("site_up", "good", item["host"], service=item["backend"])
                sites[key] = site
                if not paused:
                    minute[f"site:{item['host']}"] = {
                        "req": 1, "e4": 0, "e5": 0, "bin": 0, "bout": 0, "conn": 0,
                        "ms": result["ms"] or 0, "up": float(working),
                    }
            self.sites = sites
            if minute:
                journal.store_minute(int(now) // 60 * 60, minute)
            self.trouble = self._find_trouble(closed)

    @staticmethod
    def _servers_down(backend: str) -> bool:
        servers = collector.snapshot["proxies"].get(backend, {}).get("servers", {})
        return bool(servers) and all(server["up"] is False for server in servers.values())

    def _find_trouble(self, closed: set[str]) -> dict[str, dict]:
        trouble: dict[str, dict] = {}
        for site in self.sites.values():
            if site["failures"] >= FAILURES_BEFORE_EVENT:
                trouble[site["backend"]] = {
                    "kind": "site", "host": site["host"], "status": site["status"],
                    "error": site["error"],
                }
        for name, counts in access_log.results(WINDOW_SECONDS).items():
            if name not in trouble and counts["failed"] >= 5 and counts["failed"] / counts["total"] >= 0.5:
                trouble[name] = {
                    "kind": "answers", "failed": counts["failed"], "total": counts["total"],
                    "status": counts["status"],
                }
        for name, times in slower_than_usual().items():
            trouble.setdefault(name, {"kind": "slow", **times})
        return {name: value for name, value in trouble.items() if name not in closed}


WINDOW_SECONDS = 600


def slower_than_usual() -> dict[str, dict]:
    """Services whose answers take several times longer than in the last week."""
    result = {}
    for name, (current, requests, usual) in journal.response_times(WINDOW_SECONDS).items():
        if name.startswith(("*", "in:", "rpm_", "site:")) or requests < 20 or len(usual) < 24:
            continue
        if collector.snapshot["proxies"].get(name, {}).get("backend", {}).get("mode", "http") != "http":
            continue  # there it is the length of a session, and long ones are nothing bad
        typical = statistics.median(usual)
        if current > 300 and current > 3 * max(typical, 50):
            result[name] = {"ms": round(current), "usual": round(typical)}
    return result


site_watch = SiteWatch()
