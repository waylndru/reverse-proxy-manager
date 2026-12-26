"""Finds mistakes and risks in the saved configuration and the running service."""

import json
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from . import containers, engines, models, moving, protection, restore, runtime, trace
from .engines import haproxy
from .metrics import collector
from .accesslog import access_log
from .safety import names_match
from .watch import site_watch

ORDER = {"critical": 0, "warning": 1, "info": 2}


def _days_left(certificate: models.Certificate) -> int | None:
    if not certificate.expires_at:
        return None
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    return (certificate.expires_at.replace(tzinfo=None) - now).days


def _hides(earlier: models.RoutingRule, later: models.RoutingRule) -> bool:
    """Whether every request matched by ``later`` is already taken by ``earlier``."""
    first, second = earlier.match_value.lower(), later.match_value.lower()
    if earlier.match_host and earlier.match_host != later.match_host:
        return False
    if earlier.rule_type == later.rule_type == "sni":
        return names_match(first, second)
    if earlier.rule_type == "host":
        return names_match(first, second if later.rule_type == "host" else later.match_host)
    if earlier.rule_type == "path_prefix":
        return later.rule_type in {"path", "path_prefix"} and second.startswith(first)
    return earlier.rule_type == later.rule_type and first == second


def _never_applied() -> bool:
    """On a new installation HAProxy still has the file of its package. An unreadable file proves nothing."""
    if (restore.APPLIED_DIR / "state.json").exists() or engines.live() != "haproxy":
        return False
    config = engines.read_live()
    return bool(config) and haproxy.MONITOR_SOCKET not in config


def collect(db: Session) -> list[dict]:
    found: list[dict] = []

    def add(code: str, severity: str, page: str, target: int | None = None, **data) -> None:
        found.append({
            "code": code, "severity": severity, "page": page, "target": target, "data": data,
        })

    frontends = db.query(models.Frontend).all()
    backends = db.query(models.Backend).all()
    settings = {row.key: row.value for row in db.query(models.GlobalConfig).all()}
    snapshot = collector.snapshot

    if arrived := containers.setting(db, moving.MOVED):
        add("moved_in", "info", "changes", **json.loads(arrived))

    untouched = not snapshot["ok"] and _never_applied()
    if untouched:
        if snapshot["ts"]:
            add("not_applied", "info", "changes")
    elif snapshot["ts"] and not snapshot["ok"]:
        add("proxy_unreachable", "critical", "settings")
    elif snapshot.get("source") == "page":
        add("live_data_limited", "info", "changes")

    used: set[int] = set()
    for frontend in frontends:
        if frontend.default_backend_id:
            used.add(frontend.default_backend_id)
        rules = sorted(frontend.routing_rules, key=lambda item: (item.priority, item.id))
        used.update(rule.backend_id for rule in rules)
        if not frontend.enabled:
            continue
        for index, rule in enumerate(rules):
            blocker = next((item for item in rules[:index] if _hides(item, rule)), None)
            if blocker:
                add("rule_unreachable", "warning", "entries", frontend.id, frontend=frontend.name,
                    value=f"{rule.match_host}{rule.match_value}", by=f"{blocker.match_host}{blocker.match_value}")
            name = rule.match_value if rule.rule_type == "host" else rule.match_host
            if name and frontend.ssl_enabled and not trace.covering_certificate(frontend, name):
                add("host_without_certificate", "warning", "certificates", frontend.id,
                    host=name, frontend=frontend.name)
        if frontend.mode == "http" and frontend.bind_port == 80 and not frontend.http_to_https:
            redirected = "redirect scheme https" in (frontend.extra_config or "")
            if not redirected and not rules and not frontend.default_backend_id:
                add("no_redirect", "info", "entries", frontend.id, frontend=frontend.name)

    for backend in backends:
        states = snapshot.get("proxies", {}).get(backend.name, {}).get("servers", {})
        down = [name for name, state in states.items() if state["up"] is False]
        if down and len(down) == len(states):
            add("service_down", "critical", "services", backend.id, service=backend.name,
                check=states[down[0]]["check"])
        elif down:
            add("server_down", "warning", "services", backend.id, service=backend.name,
                servers=", ".join(down))
        trouble = site_watch.trouble.get(backend.name)
        if trouble and snapshot["ok"] and not (down and len(down) == len(states)):
            if trouble["kind"] == "slow":
                add("service_slow", "warning", "services", backend.id, service=backend.name,
                    ms=trouble["ms"], usual=trouble["usual"])
            else:
                add("service_failing", "critical", "services", backend.id, service=backend.name,
                    status=trouble["status"], error=trouble.get("error") or "")
        if not backend.enabled:
            continue
        if backend.id not in used:
            add("service_unused", "info", "services", backend.id, service=backend.name)
            continue
        if backend.maintenance:
            add("maintenance_on", "info", "services", backend.id, service=backend.name)
        servers = [server for server in backend.servers if server.enabled]
        if not servers and not backend.extra_config:
            add("no_servers", "warning", "services", backend.id, service=backend.name)
        if servers and not any(server.check for server in servers):
            add("no_health_check", "info", "services", backend.id, service=backend.name)

    portal = protection.portal_settings(settings)
    if portal and not any(
        frontend.enabled and frontend.mode == "http" and frontend.ssl_enabled for frontend in frontends
    ):
        add("portal_without_entry", "warning", "entries", host=portal.hosts[0])
    for frontend in frontends:
        if portal and frontend.enabled and frontend.mode == "http" and frontend.ssl_enabled:
            for name in portal.hosts:
                if not trace.covering_certificate(frontend, name):
                    add("host_without_certificate", "warning", "certificates", frontend.id,
                        host=name, frontend=frontend.name)
    if portal and any(backend.enabled and backend.sso for backend in backends):
        for route in db.query(models.PassthroughRoute).filter_by(enabled=True):
            inside = [name for name in route.domains if f".{name}".endswith(f".{portal.domain}")]
            if inside:
                add("pass_goes_through", "warning", "entries", route.frontend_id,
                    domain=inside[0], service=route.name, portal=portal.domain)
    if runtime.enforced is False and snapshot.get("ok"):
        add("blocking_inactive", "info", "changes")

    certificates = db.query(models.Certificate).all()
    in_use = {
        certificate.id for frontend in frontends if frontend.enabled
        for certificate in trace.frontend_certificates(frontend)
    }
    for certificate in certificates:
        days = _days_left(certificate)
        if days is None or certificate.id not in in_use:
            continue
        if days < 0:
            add("certificate_expired", "critical", "certificates", certificate.id,
                domain=certificate.domain)
        elif days < (21 if certificate.auto_renew else 30):
            add("certificate_expiring", "critical" if days < 7 else "warning", "certificates",
                certificate.id, domain=certificate.domain, days=days)

    if (
        engines.selected(db) == "haproxy"
        and not untouched
        and settings.get("stats_enabled") == "true"
        and settings.get("stats_user") == "admin"
        and settings.get("stats_pass") == "admin"
    ):
        add("default_stats_password", "warning", "settings", port=settings.get("stats_port"))

    recent = access_log.summary(900)
    failures = recent["statuses"].get("5xx", 0)
    total = sum(recent["statuses"].values())
    if total >= 20 and failures / total > 0.05:
        add("many_errors", "warning", "requests", percent=round(100 * failures / total))

    return sorted(found, key=lambda item: ORDER[item["severity"]])
