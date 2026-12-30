"""Looks at published sites the way visitors see them.

An open port proves little: the application behind it may answer every request
with an error. Each site is therefore opened through the web server once a minute, and
the answers given to real visitors count as well.
"""

import json
import math
import statistics
import threading
import time

from sqlalchemy.orm import Session

from . import auth, journal, models, runtime, sitecheck, ssl_manager, topology, trace
from .accesslog import access_log
from .database import SessionLocal
from .engines import applied
from .metrics import collector

INTERVAL = 60
RETRY = 15
FAILURES_BEFORE_EVENT = 2
CERTIFICATE_INTERVAL = 3600
EXPIRY_NOTICES = (1, 3, 7, 14, 21)  # Certbot renews a month ahead, so 21 days mean that it could not


def check_certificates(db: Session) -> None:
    """Tell about certificates in use that end soon, once per step."""
    used = {
        certificate.id for frontend in db.query(models.Frontend).filter_by(enabled=True)
        for certificate in trace.frontend_certificates(frontend)
    }
    for certificate in db.query(models.Certificate).all():
        # Certbot renews behind the back of the manager.
        expires = ssl_manager.get_cert_expiry(certificate.cert_path) or certificate.expires_at
        if not expires:
            continue
        if expires != certificate.expires_at:
            certificate.expires_at = expires
            db.commit()
        left = (expires - auth.utcnow()).total_seconds() / 86400
        if certificate.id not in used or left > EXPIRY_NOTICES[-1]:
            continue
        step = next(days for days in EXPIRY_NOTICES if left <= days) if left > 0 else 0
        kind = "certificate_expiring" if step else "certificate_expired"
        told = next((
            event for event in journal.list_events(200, subject=certificate.domain)
            if event["kind"] == kind and event["data"].get("expires") == expires.isoformat()
        ), None)
        if told and told["data"].get("step", 0) <= step:
            continue
        journal.add_event(
            kind, "critical" if step <= 7 else "warning", certificate.domain,
            days=math.ceil(left) if step else 0, step=step, expires=expires.isoformat(),
        )


def learn_names(db: Session) -> None:
    """Certificates uploaded before 4.4 were known by one name only."""
    for certificate in db.query(models.Certificate).filter_by(cert_type="upload", san_domains=""):
        names = [name for name in ssl_manager.certificate_hosts(certificate.cert_path) if name != certificate.domain]
        if not names:
            continue
        certificate.san_domains = ",".join(names)
        db.flush()
        try:
            for frontend in db.query(models.Frontend).filter_by(enabled=True, ssl_enabled=True, ssl_crt_list=True):
                topology.frontend_certificates(frontend)
        except ValueError:
            # Together with the others of its set it would now be refused; leave it as it was.
            certificate.san_domains = ""
    db.commit()


def _behind_a_gate(item: dict, result: dict) -> dict:
    """The web server answers for a protected service itself, so ask the service."""
    if result["status"] not in {302, 401, 403} or not item.get("backend_id"):
        return result
    backend = applied.backend(item["backend_id"])
    if not backend or not (backend.get("sso") or _listed(backend.get("auth_users")) or backend.get("allow_networks")):
        return result
    seen = collector.snapshot["proxies"].get(backend["name"], {}).get("servers", {})
    servers = [
        (seen.get(row["name"], {}).get("up") is False, row) for row in applied.tables().get("servers", [])
        if row["backend_id"] == backend["id"] and row["enabled"]
        and not str(seen.get(row["name"], {}).get("status", "")).startswith(("MAINT", "DRAIN"))
    ]
    # One working server is enough for visitors; those known to be down are asked last.
    for _down, server in sorted(servers, key=lambda pair: pair[0]):
        tls = bool(server["ssl"] or backend["ssl_to_backend"])
        result = sitecheck.probe(server["address"].strip("[]"), server["port"], tls=tls, host=item["host"])
        if sitecheck.is_working(result):
            break
    return result


def _listed(value: str | list | None) -> list:
    """Lists are kept as JSON in the saved state."""
    return json.loads(value or "[]") if not isinstance(value, list) else value


def _only_applied(items: list[dict]) -> list[dict]:
    """A site that was saved but not applied yet is not down."""
    tables = applied.tables()
    if not tables:
        return items
    names = {
        str(rule.get(field) or "").lower() for rule in tables.get("routing_rules", []) for field in ("match_value", "match_host")
    } | {
        name.lower() for route in tables.get("passthrough_routes", []) for name in _listed(route.get("domains"))
    } | {
        str(row.get("value") or "").lower() for row in tables.get("global_config", [])
        if row.get("key") in {"portal_host", "status_host", "mcp_host"}
    }
    ports = {row["bind_port"] for row in tables.get("frontends", []) if row.get("enabled")}
    return [item for item in items if item["host"] in names and item["port"] in ports]


def _unchecked() -> set[str]:
    """Services whose owner switched the checks off everywhere; nobody wants to hear about them."""
    tables = applied.tables()
    checks: dict[int, list[bool]] = {}
    for server in tables.get("servers", []):
        if server["enabled"]:
            checks.setdefault(server["backend_id"], []).append(bool(server.get("check", True)))
    return {
        row["name"] for row in tables.get("backends", []) if row["id"] in checks and not any(checks[row["id"]])
    } | {
        f"rpm_pt_tls_{row['id']}" for row in tables.get("passthrough_routes", []) if not row.get("health_check", True)
    }


class SiteWatch:
    def __init__(self) -> None:
        self.sites: dict[str, dict] = {}
        self.trouble: dict[str, dict] = {}
        self._wake = threading.Event()
        # Sites whose failure is explained by something that is reported by itself.
        self._explained: set[str] = set()

    def start(self) -> None:
        threading.Thread(target=self._loop, name="site-watch", daemon=True).start()

    def wake(self) -> None:
        self._wake.set()

    def _loop(self) -> None:
        time.sleep(5)
        certificates_at = 0.0
        while True:
            try:
                runtime.sync()
                self.check()
                if time.monotonic() >= certificates_at:
                    with SessionLocal() as db:
                        runtime.forget_old(db)
                        if not certificates_at:
                            learn_names(db)
                        check_certificates(db)
                    certificates_at = time.monotonic() + CERTIFICATE_INTERVAL
            except Exception as exc:  # keep watching after any surprise
                print(f"site watch: {type(exc).__name__}: {exc}", flush=True)
            pending = any(0 < site["failures"] < FAILURES_BEFORE_EVENT for site in self.sites.values())
            self._wake.wait(RETRY if pending else INTERVAL)
            self._wake.clear()

    def check(self) -> None:
        serving = collector.snapshot.get("ok")
        if not serving and not (collector.snapshot.get("ts") and applied.tables()):
            return
        with SessionLocal() as db:
            unchecked = _unchecked()
            items = [item for item in _only_applied(sitecheck.targets(db)) if item["backend"] not in unchecked]
            results = sitecheck.check_all(items)
            # What is only prepared does not silence anything yet.
            services = applied.tables().get("backends")
            closed = {row["name"] for row in services if row.get("maintenance")} if services is not None else {
                row.name for row in db.query(models.Backend).filter_by(maintenance=True)
            }
            now, sites, minute, explained = time.time(), {}, {}, set()
            for item in items:
                key = f"{item['host']}:{item['port']}"
                result = _behind_a_gate(item, results[key])
                working = sitecheck.is_working(result)
                before = self.sites.get(key)
                reported = not serving or self._servers_down(item["backend"])
                if reported and not working:
                    explained.add(key)
                # Once the server is back, the application behind it gets the usual second chance.
                again = before and (reported or key not in self._explained)
                failures = 0 if working else (before["failures"] if again else 0) + 1
                site = {
                    **{field: item[field] for field in ("host", "port", "backend", "tls")},
                    "ok": working, "status": result["status"], "ms": result["ms"],
                    "error": result["error"], "failures": failures,
                    "since": before["since"] if before and before["ok"] == working else now,
                    "announced": before["announced"] if before else journal.last_kind(
                        ("site_down", "site_up"), item["host"], port=item["port"],
                    ) == "site_down", "checked": now,
                }
                paused = item["backend"] in closed
                if failures >= FAILURES_BEFORE_EVENT and not site["announced"] and not paused and not reported:
                    site["announced"] = True
                    journal.add_event(
                        "site_down", "critical", item["host"], service=item["backend"],
                        port=item["port"], status=result["status"], error=result["error"] or "",
                    )
                elif working and site["announced"]:
                    site["announced"] = False
                    journal.add_event("site_up", "good", item["host"], service=item["backend"], port=item["port"])
                sites[key] = site
                name = f"site:{item['host']}"
                # A host on two ports is as available as the worse of them.
                if not paused and (name not in minute or working < minute[name]["up"]):
                    minute[name] = {
                        "req": 1, "e4": 0, "e5": 0, "bin": 0, "bout": 0, "conn": 0,
                        "ms": result["ms"] or 0, "up": float(working),
                    }
            self.sites, self._explained = sites, explained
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
