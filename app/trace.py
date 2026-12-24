"""Explains what the saved configuration does with a request."""

import ipaddress
import re
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from . import certificate_sets, conditions, models, protection, runtime, sitecheck
from .engines import selected
from .metrics import collector
from .safety import names_match, tls_domains_overlap

UNSIMULATED = ("use_backend", "http-request", "tcp-request", "redirect", "default_backend")
# HAProxy goes through them in this order, wherever they stand.
CONNECTION_PHASES = ("tcp-request connection", "tcp-request session", "tcp-request content")
REQUEST_PHASES = ("http-request", "redirect")
LETS_PASS = re.compile(r"(?:http-request allow|tcp-request \w+ accept)\b")
# These end the request as well.
ENDS = re.compile(r"(?:http-request|tcp-request \w+) (auth|use-service|silent-drop)\b")
ENDS_WITH = {"auth": "401", "use-service": "unknown", "silent-drop": "refused"}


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
        return protection.plain_path(path).lower() == protection.plain_path(value)
    return protection.plain_path(path).lower().startswith(protection.plain_path(value))


def _extra_answer(verdicts: list[tuple[str, bool | None]], phases: tuple[str, ...]) -> tuple[str, list[str]] | None:
    """What the extra directives answer by themselves and the lines that decide it. The answer is
    "unknown" when it depends on a condition that is not understood; None lets the request go on."""
    doubtful: list[tuple[str, str]] = []
    skipped = False
    for phase in phases:
        gate = ""  # lets the request past the rest of this phase, perhaps
        for line, verdict in verdicts:
            if verdict is False or not line.startswith(phase):
                continue
            if LETS_PASS.match(line):
                if verdict:
                    break
                gate = line
                continue
            ends = ENDS.match(line)
            status = conditions.final_status(line) or (ENDS_WITH[ends[1]] if ends else None)
            if status is None:
                continue
            doubtful += [(gate, "unknown")] * bool(gate) + [(line, status)]
            if verdict and gate:
                skipped = True
                break
            if verdict:
                known = len({item[1] for item in doubtful}) == 1
                return status if known else "unknown", list(dict.fromkeys(item[0] for item in doubtful))
    return ("unknown", list(dict.fromkeys(item[0] for item in doubtful))) if skipped else None


def _extra_service(verdicts: list[tuple[str, bool | None]]) -> tuple[list[str | None], list[str]]:
    """Names of the services that extra directives may choose, and those lines. None stands
    for the ordinary default service."""
    names: list[str | None] = []
    lines = []
    for line, verdict in verdicts:
        words = line.split()
        if words[0] == "use_backend" and verdict is not False and len(words) > 1:
            names.append(words[1])
            lines.append(line)
            if verdict:
                return names, lines
    last = next((line for line, _verdict in reversed(verdicts) if line.startswith("default_backend ")), None)
    return [*names, last.split()[1] if last else None], [*lines, *([last] if last else [])]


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
    if not host.isascii():
        try:
            host = host.encode("idna").decode()
        except UnicodeError as exc:
            raise ValueError("Enter an address such as https://app.example.com/path") from exc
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

    def answered(lines: list[str], request: conditions.Request, acls: dict, phases: tuple[str, ...]) -> bool:
        """Whether extra directives end the request in one of these phases."""
        verdicts = [
            (line, conditions.applies(line, request, acls)) for line in lines if line.startswith(phases)
        ]
        unknown = [line for line, verdict in verdicts if verdict is None]
        answer = _extra_answer(verdicts, phases)
        if answer and answer[0] != "unknown":
            step("extra_answer", "ok" if answer[0][0] in "23" else "fail", lines=answer[1], status=answer[0])
            result["outcome"] = no(answer[0])
        elif answer or unknown:
            step("extra_config", "warn", lines=(answer[1] if answer else unknown)[:5])
            if answer:
                result["outcome"] = "unknown"
        return answer is not None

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
            if answered(lines, request, conditions.named_acls(lines, request), CONNECTION_PHASES + REQUEST_PHASES):
                return
        for server in servers:
            up = states.get(server.name, {}).get("up")
            if (runtime.server_state(backend.name, server.name) == "maint"
                    or states.get(server.name, {}).get("status", "").startswith("MAINT")):
                up = False
            alive += up is not False and server.weight != 0  # 0 gets no new visitors
            step("server", "fail" if up is False else "ok" if up else "info",
                 name=server.name, address=f"{server.address}:{server.port}",
                 status=states.get(server.name, {}).get("status", ""))
        own = any(line.split()[:1] in (["server"], ["server-template"]) for line in (backend.extra_config or "").splitlines())
        if not alive and not own and (servers or not backend.extra_nginx and not backend.extra_caddy):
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
        lines = [line.strip() for line in (frontend.extra_config or "").splitlines()]
        native = "" if engine == "haproxy" else (getattr(frontend, f"extra_{engine}") or "").strip()
        if native:
            lines = []
        request = conditions.Request(host, port, path, tls, source)
        acls = {"is_acme": acme, **conditions.named_acls(lines, request)}
        if rejected or answered(lines, request, acls, CONNECTION_PHASES):
            pass
        elif frontend.mode == "http" and frontend.http_to_https and not frontend.ssl_enabled and not acme:
            step("redirect", location=f"https://{host}{path}")
            result["outcome"] = "301"
        elif frontend.mode == "http" and answered(lines, request, acls, REQUEST_PHASES):
            pass
        elif acme:
            step("acme")
            result["outcome"] = "acme"
        else:
            if native:
                # These replace the directives of HAProxy, and nothing here reads them.
                step("extra_config", "warn", lines=native.splitlines()[:5])
            verdicts = [
                (line, conditions.applies(line, request, acls)) for line in lines if line.startswith(UNSIMULATED)
            ]
            certain = [
                line for line, verdict in verdicts
                if verdict and not line.startswith(("use_backend ", "default_backend "))
            ]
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
            names, choosing = _extra_service(verdicts)
            if choosing and (chosen is None or frontend.rdp):  # the rules of an RDP entry come after them
                default = frontend.default_backend.name if frontend.default_backend else None
                names = {name or (None if frontend.rdp else default) for name in names}
                chosen = db.query(models.Backend).filter_by(name=names.pop()).first() if len(names) == 1 else None
                if chosen is None:
                    step("extra_config", "warn", lines=choosing[:5])
                    result["outcome"] = "unknown"
                    return _with_live(result, frontend, host, port, path, tls, live)
                step("extra_applies", "info", lines=choosing[:5])
            elif chosen is None and frontend.default_backend:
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
