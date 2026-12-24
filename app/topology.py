"""What is switched on and how it fits together, the same for every web server."""

import ipaddress
from dataclasses import dataclass

from sqlalchemy.orm import Session

from . import certificate_sets, models, rdp
from .safety import bind_addresses_overlap, protocols, tls_domains_overlap

ACCESS_LOG_ADDRESS = "127.0.0.1:8403"
SYSTEM_CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
# A locked screen may stay silent for hours; dead connections are found by keep-alive packets.
RDP_TIMEOUT = "24h"


def internal_tls_port(frontend_id: int) -> int:
    port = 18000 + frontend_id
    if port > 65535:
        raise ValueError("Frontend id is too large to allocate an internal TLS listener")
    return port


def target(address: str, port: int) -> str:
    if ":" in address and not address.startswith("["):
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def backend_tls_options(backend: models.Backend, server: models.Server) -> str:
    if not backend.ssl_verify:
        return " ssl verify none"
    name = backend.ssl_server_name
    if not name:
        try:
            ipaddress.ip_address(server.address.strip("[]"))
        except ValueError:
            name = server.address
        else:
            raise ValueError(
                f"Backend '{backend.name}' verifies TLS certificates, but server "
                f"'{server.name}' is an IP address; set the TLS server name"
            )
    options = f" ssl verify required ca-file {SYSTEM_CA_FILE} sni str({name}) verifyhost {name}"
    return options + (f" check-sni {name}" if server.check else "")


def frontend_certificates(frontend: models.Frontend) -> tuple[list[models.Certificate], int | None]:
    """Checked certificates of a listener, the default one first, and the id of the default."""
    if not frontend.ssl_crt_list:
        return [frontend.ssl_cert], frontend.ssl_cert.id
    if frontend.certificate_set:
        certificates = certificate_sets.ordered_named_set_certificates(
            frontend.certificate_set
        )
        default_certificate_id = frontend.certificate_set.default_certificate_id
    else:
        certificates = certificate_sets.ordered_certificates(
            frontend.certificate_links
        )
        default_certificate_id = frontend.ssl_default_certificate_id
    certificate_sets.validate_certificate_set(
        certificates,
        default_certificate_id,
        [
            rule.match_value
            for rule in frontend.routing_rules
            if rule.rule_type == "host"
        ],
    )
    return certificates, default_certificate_id


def get_global_defaults(db: Session) -> dict:
    configs = db.query(models.GlobalConfig).all()
    return {c.key: c.value for c in configs}


def statistics_port(db: Session) -> int:
    """The port of the statistics page of HAProxy, or 0 without one."""
    settings = {**models.DEFAULT_SETTINGS, **get_global_defaults(db)}
    if settings["engine"] != "haproxy" or settings["stats_enabled"].lower() != "true":
        return 0
    return int(settings["stats_port"])


@dataclass(frozen=True)
class Topology:
    """Everything that is switched on, checked for conflicts. Shared by all engines."""

    frontends: list[models.Frontend]
    backends: list[models.Backend]
    passthrough_routes: list[models.PassthroughRoute]
    routes_by_frontend: dict[int, list[models.PassthroughRoute]]
    acme_routes_by_frontend: dict[int, list[models.PassthroughRoute]]


def _refuse_names(
    settings: dict, engine: str, page: int, frontends: list[models.Frontend], backends: list[models.Backend],
) -> None:
    """Names the chosen server would refuse, said in words that tell what to do."""
    if engine == "haproxy":
        # A service called "stats" still works next to the page of that name, so it may stay.
        used = {"rpm_blocked"} | ({"rpm_revoked"} if settings.get("portal_host") else set())
        if any(settings.get(key) for key in ("portal_host", "status_host", "mcp_host")):
            used.add("rpm_portal")
        if any(item.mode == "http" and item.bind_port in (80, 443) for item in frontends):
            used.add("acme_challenge")
        for item in [
            *(item for item in backends if item.mode != "udp" and item.name in used),
            *(item for item in frontends if item.mode != "udp" and page and item.name == "stats"),
        ]:
            raise ValueError(
                f"The manager itself uses the name '{item.name}'; give this "
                f"{'service' if isinstance(item, models.Backend) else 'entry point'} another name"
            )
    elif engine == "nginx":
        seen: dict[tuple[bool, str], str] = {}
        for backend in backends:
            if any(server.enabled for server in backend.servers):
                other = seen.setdefault((backend.mode == "http", backend.name.lower()), backend.name)
                if other != backend.name:
                    raise ValueError(
                        f"nginx does not tell the services '{other}' and '{backend.name}' apart; rename one of them"
                    )


def collect(db: Session, engine: str | None = None) -> Topology:
    frontends = db.query(models.Frontend).filter(models.Frontend.enabled == True).all()
    backends = db.query(models.Backend).filter(models.Backend.enabled == True).all()
    passthrough_routes = db.query(models.PassthroughRoute).filter(
        models.PassthroughRoute.enabled == True
    ).all()
    active_frontend_ids = {frontend.id for frontend in frontends}
    passthrough_routes = [
        route for route in passthrough_routes if route.frontend_id in active_frontend_ids
    ]
    real_proxy_names = {item.name for item in frontends} | {item.name for item in backends}
    generated_proxy_names = set()
    for route in passthrough_routes:
        generated_proxy_names.add(f"rpm_pt_tls_{route.id}")
        if route.forward_acme:
            generated_proxy_names.add(f"rpm_pt_acme_{route.id}")
        generated_proxy_names.add(f"rpm_terminated_{route.frontend_id}")
        generated_proxy_names.add(f"rpm_tls_terminate_{route.frontend_id}")
    for item in frontends:
        if item.rdp:
            generated_proxy_names |= {f"rpm_rdp_{item.id}", f"rpm_rdp_to_{item.id}"}
    collisions = sorted(real_proxy_names & generated_proxy_names)
    if collisions:
        raise ValueError(
            "Reserved passthrough proxy name conflicts with an existing object: "
            + ", ".join(collisions)
        )
    page = statistics_port(db)
    settings = {**models.DEFAULT_SETTINGS, **get_global_defaults(db)}
    _refuse_names(settings, engine or settings["engine"], page, frontends, backends)
    for frontend in frontends:
        if frontend.bind_port == page and "tcp" in protocols(frontend):
            raise ValueError(
                f"Port {page} of '{frontend.name}' belongs to the statistics page of HAProxy; "
                "change one of them"
            )
    routes_by_frontend: dict[int, list[models.PassthroughRoute]] = {}
    for route in passthrough_routes:
        routes_by_frontend.setdefault(route.frontend_id, []).append(route)

    for index, frontend in enumerate(frontends):
        for other in frontends[index + 1:]:
            if (
                frontend.bind_port == other.bind_port
                and protocols(frontend) & protocols(other)
                and bind_addresses_overlap(frontend.bind_address, other.bind_address)
            ):
                raise ValueError(
                    f"Frontend bind conflict: '{frontend.name}' "
                    f"({frontend.bind_address}:{frontend.bind_port}) and '{other.name}' "
                    f"({other.bind_address}:{other.bind_port})"
                )

    for frontend_id, routes in routes_by_frontend.items():
        frontend = next(item for item in frontends if item.id == frontend_id)
        if frontend.mode != "http" or not frontend.ssl_enabled:
            raise ValueError(
                f"Passthrough on '{frontend.name}' requires HTTP mode with SSL enabled"
            )
        internal_port = internal_tls_port(frontend.id)
        for other in frontends:
            if other.id == frontend.id:
                continue
            if (
                other.bind_port == internal_port
                and other.mode != "udp"
                and bind_addresses_overlap("127.0.0.1", other.bind_address)
            ):
                raise ValueError(
                    f"Internal TLS port 127.0.0.1:{internal_port} for '{frontend.name}' "
                    f"conflicts with frontend '{other.name}'"
                )
        for index, route in enumerate(routes):
            for other in routes[index + 1:]:
                for domain in route.domains:
                    for other_domain in other.domains:
                        if tls_domains_overlap(domain, other_domain):
                            raise ValueError(
                                f"Passthrough domain '{domain}' in '{route.name}' overlaps "
                                f"with '{other_domain}' in '{other.name}'"
                            )

    acme_routes_by_frontend: dict[int, list[models.PassthroughRoute]] = {}
    for route in passthrough_routes:
        if not route.forward_acme:
            continue
        tls_frontend = route.frontend
        matching_http_frontends = [
            frontend for frontend in frontends
            if frontend.mode == "http"
            and frontend.bind_port == 80
            and bind_addresses_overlap(frontend.bind_address, tls_frontend.bind_address)
        ]
        if not matching_http_frontends:
            raise ValueError(
                f"Passthrough route '{route.name}' forwards HTTP-01 but no matching "
                "active HTTP frontend is listening on port 80"
            )
        for frontend in matching_http_frontends:
            acme_routes_by_frontend.setdefault(frontend.id, []).append(route)

    inside = {port: fe for fe in frontends if fe.rdp for port, _name, _backend in rdp_ways(fe)}
    for frontend in frontends:
        owner = inside.get(frontend.bind_port)
        if owner and frontend.mode != "udp" and bind_addresses_overlap("127.0.0.1", frontend.bind_address):
            raise ValueError(
                f"Port 127.0.0.1:{frontend.bind_port} is needed by '{owner.name}' itself and "
                f"conflicts with frontend '{frontend.name}'"
            )

    for fe in frontends:
        for _port, _name, backend in rdp_ways(fe) if fe.rdp else ():
            if backend.ssl_to_backend or any(server.ssl for server in backend.servers):
                raise ValueError(f"'{backend.name}': RDP computers encrypt by themselves, switch off TLS to the server")
        if fe.default_backend and not fe.default_backend.enabled:
            raise ValueError(f"Frontend '{fe.name}' references disabled backend '{fe.default_backend.name}'")
        for backend in [fe.default_backend, *(rule.backend for rule in fe.routing_rules)]:
            if backend and (backend.mode == "udp") != (fe.mode == "udp"):
                raise ValueError(f"'{fe.name}' and '{backend.name}' must either both be UDP or neither of them")
        for rule in fe.routing_rules:
            if rule.backend and not rule.backend.enabled:
                raise ValueError(f"Frontend '{fe.name}' references disabled backend '{rule.backend.name}'")
        if fe.ssl_enabled and not fe.ssl_crt_list and not (fe.ssl_cert and fe.ssl_cert.combined_path):
            # Without "ssl crt" HAProxy would accept the bind as plaintext.
            raise ValueError(
                f"Frontend '{fe.name}' has SSL enabled but no certificate; "
                "select a certificate or disable the frontend"
            )

    return Topology(
        frontends, backends, passthrough_routes, routes_by_frontend, acme_routes_by_frontend
    )


def rdp_ways(frontend: models.Frontend) -> list[tuple[int, str, models.Backend]]:
    """Inner ports of an RDP entry: (port, name of the computer or "", service)."""
    rules = sorted(frontend.routing_rules, key=lambda rule: (rule.priority, rule.id))
    ways = [(rdp.rule_port(rule.id), rule.match_value.lower(), rule.backend) for rule in rules if rule.backend]
    if frontend.default_backend:
        ways.append((rdp.default_port(frontend.id), "", frontend.default_backend))
    return ways


def alt_svc(port: int) -> str:
    """Tells browsers that the site also speaks HTTP/3. Remembered for an hour only,
    so that switching it off does not leave them knocking for long."""
    return f"'h3=\":{port}\"; ma=3600'"
