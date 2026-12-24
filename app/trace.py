"""Explains what the saved configuration does with a request."""

import ipaddress
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from . import certificate_sets, conditions, models, protection, runtime, sitecheck
from .engines import selected
from .metrics import collector
from .safety import names_match, tls_domains_overlap

UNSIMULATED = ("use_backend", "http-request", "tcp-request", "redirect", "default_backend")


def frontend_certificates(frontend: models.Frontend) -> list[models.Certificate]:
    if not frontend.ssl_enabled:
        return []
    if frontend.ssl_crt_list:
        if frontend.certificate_set:
            links = frontend.certificate_set.certificate_links
        else:
            links = frontend.certificate_links
        return [link.certificate for link in links]
    return [frontend.ssl_cert] if frontend.ssl_cert else []


def covering_certificate(frontend: models.Frontend, host: str) -> models.Certificate | None:
    for certificate in frontend_certificates(frontend):
        if any(
            certificate_sets.dns_name_matches(name, host)
            for name in certificate_sets.certificate_names(certificate)
        ):
            return certificate
    return None


def rule_matches(rule: models.RoutingRule, host: str, path: str, sni: str) -> bool:
    value = rule.match_value.lower()
    if rule.match_host and rule.match_host.lower() != host:
        return False
    if rule.rule_type == "host":
        return names_match(value, host)
    if rule.rule_type == "sni":
        return names_match(value, sni)
    if rule.rule_type == "path":
        return value == path.lower()
    return path.lower().startswith(value)


def _source_allowed(backend: models.Backend, source: str) -> bool | None:
    if not backend.networks or not source:
        return None
    address = ipaddress.ip_address(source)
    return any(address in ipaddress.ip_network(network) for network in backend.networks)


def _listener(candidates: list[models.Frontend], host: str) -> models.Frontend | None:
    """Two entries may share a port on different addresses; the one that knows the name is meant."""
    def knows(frontend: models.Frontend) -> bool:
        return any(
            names_match(name.lower(), host) for rule in frontend.routing_rules
            for name in (rule.match_host or (rule.match_value if rule.rule_type in {"host", "sni"} else ""),) if name
        )

    return next(filter(knows, candidates), candidates[0] if candidates else None)


def _blocked(db: Session, source: str) -> bool:
    if not source:
        return False
    address = ipaddress.ip_address(source)
    return any(
        address in ipaddress.ip_network(f"{item}/64" if ":" in item and "/" not in item else item, strict=False)
        for item in runtime.blocked_addresses(db)
    )


def trace(db: Session, url: str, source: str = "", live: bool = True, entry: int | None = None) -> dict:
    if "://" not in url:
        url = f"https://{url}"
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https", "tcp", "udp", "rdp"} or not parts.hostname:
        raise ValueError("Enter an address such as https://app.example.com/path")
    if source:
        ipaddress.ip_address(source)
    host = parts.hostname.lower()
    tls = parts.scheme == "https"
    port = parts.port or {"https": 443, "rdp": 3389}.get(parts.scheme, 80)
    path = parts.path or "/"

    steps: list[dict] = []

    def step(code: str, state: str = "ok", **data) -> None:
        steps.append({"code": code, "state": state, **data})

    result = {
        "request": {"scheme": parts.scheme, "host": host, "port": port, "path": path},
        "steps": steps, "outcome": None, "backend": None, "frontend": None, "live": None,
    }

    udp = parts.scheme == "udp"
    frontend = _listener([
        item for item in db.query(models.Frontend).filter_by(enabled=True, bind_port=port)
        if (item.mode == "udp") == udp and entry in {None, item.id}
    ], host)
    if not frontend:
        disabled = next((
            item for item in db.query(models.Frontend).filter_by(enabled=False, bind_port=port)
            if (item.mode == "udp") == udp
        ), None)
        step("no_listener", "fail", port=port, disabled=disabled.name if disabled else None)
        result["outcome"] = "refused"
        return result
    result["frontend"] = {"id": frontend.id, "name": frontend.name}
    step("listener", name=frontend.name, bind=f"{frontend.bind_address}:{port}", mode=frontend.mode)

    if _blocked(db, source):
        step("blocked", "fail", source=source)
        result["outcome"] = "refused"
        return result
    engine = selected(db)

    def no(status: str) -> str:
        """Only websites answer with an error; other connections just end."""
        return status if frontend.mode == "http" else "refused"

    def finish(backend: models.Backend | None) -> None:
        if backend is None:
            step("no_route", "fail")
            result["outcome"] = no("503")
            return
        result["backend"] = {"id": backend.id, "name": backend.name}
        if not backend.enabled:
            step("backend_disabled", "fail", name=backend.name)
            result["outcome"] = no("503")
            return
        step("backend", name=backend.name, mode=backend.mode, balance=backend.balance)
        allowed = _source_allowed(backend, source)
        if backend.networks:
            step("networks", {True: "ok", False: "fail", None: "info"}[allowed],
                 networks=backend.networks, source=source)
            if allowed is False:
                result["outcome"] = no("403")
                return
        if backend.mode == "http":
            if backend.rate_limit:
                step("rate_limit", "info", limit=backend.rate_limit)
            if backend.sso:
                step("sign_in", "info", users=backend.sso_users.split(), open_paths=backend.sso_open_paths.split())
            if backend.auth_credentials:
                step("password", "info", users=[item["username"] for item in backend.auth_credentials])
            if backend.maintenance:
                step("maintenance", "fail")
                result["outcome"] = no("503")
                return
        states = collector.snapshot["proxies"].get(backend.name, {}).get("servers", {})
        servers = [server for server in backend.servers if server.enabled]
        alive = 0
        if engine == "haproxy" or not (getattr(backend, f"extra_{engine}") or "").strip():
            lines = [line.strip() for line in (backend.extra_config or "").splitlines()]
            request = conditions.Request(host, port, path, tls, source)
            answer = next((
                (line, conditions.final_status(line)) for line in lines
                if conditions.final_status(line) and conditions.applies(line, request, conditions.named_acls(lines, request))
            ), None)
            if answer:
                step("extra_answer", "ok" if answer[1][0] in "23" else "fail", lines=[answer[0]], status=answer[1])
                result["outcome"] = answer[1] if backend.mode == "http" else no(answer[1])
                return
        for server in servers:
            up = states.get(server.name, {}).get("up")
            if (runtime.server_state(backend.name, server.name) == "maint"
                    or states.get(server.name, {}).get("status", "").startswith("MAINT")):
                up = False
            alive += up is not False
            step("server", "fail" if up is False else "ok" if up else "info",
                 name=server.name, address=f"{server.address}:{server.port}",
                 status=states.get(server.name, {}).get("status", ""))
        own = any(line.split()[:1] in (["server"], ["server-template"]) for line in (backend.extra_config or "").splitlines())
        if servers and not alive or not servers and not own and not backend.extra_nginx and not backend.extra_caddy:
            step("no_servers", "fail")
            result["outcome"] = no("503")
        else:
            result["outcome"] = "backend"

    routes = db.query(models.PassthroughRoute).filter_by(
        frontend_id=frontend.id, enabled=True
    ).all()
    passthrough = next((
        route for route in routes for name in route.domains
        if tls and (name == host or tls_domains_overlap(name, host))
    ), None)
    if passthrough:
        step("passthrough", name=passthrough.name,
             address=f"{passthrough.target_address}:{passthrough.target_port}")
        result["outcome"] = "passthrough"
    elif udp:
        if frontend.default_backend:
            step("default", name=frontend.default_backend.name)
        finish(frontend.default_backend)
    elif frontend.rdp != (parts.scheme == "rdp"):
        step("not_rdp" if parts.scheme == "rdp" else "only_rdp", "fail")
        result["outcome"] = "refused"
    elif frontend.ssl_enabled and not tls:
        step("plain_on_tls", "fail")
        result["outcome"] = "400"
    elif frontend.mode == "http" and tls and not frontend.ssl_enabled:
        step("tls_on_plain", "fail")
        result["outcome"] = "refused"
    else:
        rejected = False
        if frontend.ssl_enabled:
            certificate = covering_certificate(frontend, host)
            if certificate:
                step("certificate", domain=certificate.domain, id=certificate.id,
                     expires=certificate.expires_at.isoformat() if certificate.expires_at else None)
            elif frontend.ssl_strict_sni:
                step("certificate_rejected", "fail", host=host)
                result["outcome"] = "refused"
                rejected = True
            else:
                step("certificate_mismatch", "warn", host=host)
        acme = frontend.mode == "http" and port in (80, 443) and path.startswith(
            "/.well-known/acme-challenge/"
        )
        if rejected:
            pass
        elif acme:
            step("acme")
            result["outcome"] = "acme"
        elif frontend.mode == "http" and frontend.http_to_https and not frontend.ssl_enabled:
            step("redirect", location=f"https://{host}{path}")
            result["outcome"] = "301"
        else:
            lines = [line.strip() for line in (frontend.extra_config or "").splitlines()]
            native = "" if engine == "haproxy" else (getattr(frontend, f"extra_{engine}") or "").strip()
            if native:
                # These replace the directives of HAProxy, and nothing here reads them.
                step("extra_config", "warn", lines=native.splitlines()[:5])
                lines = []
            request = conditions.Request(host, port, path, tls, source)
            # "is_acme" is generated; such requests have been answered above.
            acls = {"is_acme": False, **conditions.named_acls(lines, request)}
            verdicts = [
                (line, conditions.applies(line, request, acls))
                for line in lines if line.startswith(UNSIMULATED)
            ]
            unknown = [line for line, verdict in verdicts if verdict is None]
            certain = [line for line, verdict in verdicts if verdict]
            if unknown:
                step("extra_config", "warn", lines=unknown[:5])
            answer = next(((line, conditions.final_status(line)) for line in certain
                           if conditions.final_status(line)), None)
            if answer and not unknown and frontend.mode == "http":
                step("extra_answer", "ok" if answer[1][0] in "23" else "fail", lines=[answer[0]], status=answer[1])
                result["outcome"] = answer[1]
                return _with_live(result, frontend, host, port, path, tls, live)
            if certain:
                step("extra_applies", "info", lines=certain[:5])
            portal = protection.portal_settings({row.key: row.value for row in db.query(models.GlobalConfig)})
            if portal and frontend.mode == "http" and tls and host in portal.hosts:
                step("own_page")
                result["outcome"] = "own"
                return _with_live(result, frontend, host, port, path, tls, live)
            chosen = None
            for rule in sorted(frontend.routing_rules, key=lambda item: (item.priority, item.id)):
                matched = rule_matches(rule, host, path, host if tls or frontend.rdp else "")
                step("rule", "ok" if matched else "skip", rule_type=rule.rule_type,
                     value=rule.match_value, host=rule.match_host, backend=rule.backend.name)
                if matched:
                    chosen = rule.backend
                    break
            if chosen is None and frontend.default_backend:
                chosen = frontend.default_backend
                step("default", name=chosen.name)
            finish(chosen)

    return _with_live(result, frontend, host, port, path, tls, live)


def _with_live(
    result: dict, frontend: models.Frontend, host: str, port: int, path: str, tls: bool, live: bool,
) -> dict:
    """Add what the web server itself answers to the same request."""
    if live and frontend.mode == "http":
        result["live"] = sitecheck.probe(
            sitecheck.local_address(frontend.bind_address), port,
            tls=tls, host=host, path=path, certificate=tls, timeout=5,
        )
    elif live and frontend.rdp and result["outcome"] == "backend":
        result["live"] = sitecheck.probe_computer(sitecheck.local_address(frontend.bind_address), port, host)
    return result
