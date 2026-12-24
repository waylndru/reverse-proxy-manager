"""What has to be served, independent of the server that will do it.

nginx and Caddy are generated from this plan. HAProxy has a generator of its own,
which predates it and speaks the language the extra directives are written in.
"""

import html
from dataclasses import dataclass, field, replace

from sqlalchemy.orm import Session

from .. import models, protection
from ..topology import (
    RDP_TIMEOUT, Topology, backend_tls_options, collect, frontend_certificates, get_global_defaults, rdp_ways,
)
from .extras import ALWAYS, Answer, Extras, HeaderChange, Test, milliseconds, negate, translate

CADDY_UDP_TIMEOUT = 30  # seconds; fixed in caddy-l4
ACME_PREFIX = "/.well-known/acme-challenge/"
ACME_ADDRESS = ("127.0.0.1", 8402)
IS_ACME = ((Test("path", "beg", (ACME_PREFIX,)),),)
MISDIRECTED = "Misdirected Request"


@dataclass(frozen=True)
class Service:
    """A backend together with its translated directives."""

    backend: models.Backend
    extras: Extras
    native: str

    @property
    def name(self) -> str:
        return self.backend.name

    @property
    def servers(self) -> list[models.Server]:
        return [server for server in self.backend.servers if server.enabled]

    @property
    def page(self) -> Answer | None:
        """An answer that replaces the servers for every request."""
        if self.backend.maintenance:
            text = html.escape(self.backend.maintenance_message or protection.DEFAULT_MESSAGE)
            return Answer(
                ALWAYS, 503, protection.MAINTENANCE_PAGE.format(message=text.replace("\n", "<br>")),
                "text/html; charset=utf-8",
                (("Retry-After", ("300",)), ("Cache-Control", ("no-store",))),
            )
        return next((answer for answer in self.extras.answers if answer.when == ALWAYS), None)

    @property
    def asks(self) -> bool:
        """Whether the manager decides about every request."""
        return self.backend.mode == "http" and bool(self.backend.sso or self.backend.auth_credentials)

    def tls_name(self, server: models.Server) -> str:
        """Name the certificate of a server must carry; empty when it is not verified."""
        if not self.backend.ssl_verify:
            return ""
        backend_tls_options(self.backend, server)  # refuses an address without a name
        return self.backend.ssl_server_name or server.address


@dataclass(frozen=True)
class Route:
    service: Service
    host: str = ""
    path: str = ""
    prefix: bool = False


def for_host(answer: Answer, host: str) -> Answer | None:
    """The answer without its checks of the name, once the name is known; None if it never applies."""
    alternatives = []
    for alternative in answer.when:
        rest = []
        for test in alternative:
            if test.kind != "host" or test.match not in {"str", "end"}:
                rest.append(test)
                continue
            values = [value.lower() for value in test.values]
            found = host in values if test.match == "str" else host.endswith(tuple(values))
            if found == test.negate:
                break
        else:
            alternatives.append(tuple(rest))
    if not alternatives:
        return None
    return replace(answer, when=ALWAYS if () in alternatives else tuple(alternatives))


@dataclass
class Site:
    """An HTTP listener."""

    frontend: models.Frontend
    certificates: list[models.Certificate]
    default_certificate: models.Certificate | None
    answers: list[Answer]
    extras: Extras
    native: str
    acme: bool
    acme_targets: dict[str, tuple[str, int]]
    portal_hosts: list[str]
    passthrough: list[models.PassthroughRoute]
    routes: list[Route]
    default: Service | None
    quic: bool = False

    @property
    def tls(self) -> bool:
        return bool(self.frontend.ssl_enabled)

    @property
    def http3(self) -> bool:
        return self.tls and bool(self.frontend.http3) and self.quic


@dataclass
class Stream:
    """A TCP or UDP listener."""

    frontend: models.Frontend
    certificates: list[models.Certificate]
    default_certificate: models.Certificate | None
    extras: Extras
    native: str
    routes: list[Route]
    default: Service | None

    @property
    def tls(self) -> bool:
        return bool(self.frontend.ssl_enabled)

    @property
    def udp(self) -> bool:
        return self.frontend.mode == "udp"

    def ways(self) -> list[tuple[int, Service]]:
        """Inner ports of an RDP entry and where they lead."""
        services = {service.backend.id: service for service in self.services}
        return [(port, services[backend.id]) for port, _name, backend in rdp_ways(self.frontend)]

    @property
    def services(self) -> list[Service]:
        found = [route.service for route in self.routes] + ([self.default] if self.default else [])
        return list({service.name: service for service in found}.values())


def entry_headers(site: Site, service: Service) -> list[HeaderChange]:
    """Directives of the entry point run before the service, which has the last word on who signed in."""
    own: set[str] = set()
    if service.backend.sso:
        own |= {name.lower() for name in ("Remote-User", *protection.lookalikes("Remote-User"))}
    if service.backend.auth_credentials:
        own.add("authorization")
    return [change for change in site.extras.headers if change.side == "response" or change.name.lower() not in own]


def refuse_unchecked(stream: Stream) -> None:
    """A TCP entry passes everything on, so rules about requests would silently not apply."""
    for service in stream.services:
        backend = service.backend
        if backend.mode == "http" and (service.asks or backend.rate_limit or service.page):
            raise ValueError(
                f"'{stream.frontend.name}' is a TCP entry point and cannot check the visitors of "
                f"'{backend.name}'; use an HTTP entry point for this service"
            )


@dataclass
class Plan:
    values: dict
    portal: protection.Portal | None
    services: dict[int, Service]
    sites: list[Site] = field(default_factory=list)
    streams: list[Stream] = field(default_factory=list)
    # What cannot be carried over exactly: {"kind", "code", "name", "text"}.
    notes: list[dict] = field(default_factory=list)

    def timeout(self, name: str, service: Service | None = None) -> int:
        """In milliseconds."""
        if service and name in service.extras.timeouts:
            return service.extras.timeouts[name]
        return milliseconds(self.values.get(f"timeout_{name}") or models.DEFAULT_SETTINGS[f"timeout_{name}"])

    def note(self, kind: str, code: str, name: str = "", text: str = "") -> None:
        entry = {"kind": kind, "code": code, "name": name, "text": text}
        if entry not in self.notes:
            self.notes.append(entry)

    def require_translatable(self) -> None:
        blocking = [note for note in self.notes if note["kind"] == "blocking"]
        if blocking:
            lines = "; ".join(f"{note['name']}: {note['text']}" for note in blocking[:5])
            raise ValueError(
                "These extra HAProxy directives have no counterpart here. Remove them or "
                f"write your own directives for this server instead: {lines}"
            )


def _extras(plan: Plan, item, engine: str, *, tls: bool, mode: str, acls: dict | None = None) -> tuple[Extras, str]:
    """Own directives for this engine replace the translation of the HAProxy ones."""
    native = (getattr(item, f"extra_{engine}") or "").strip()
    if native:
        return Extras(), native
    extras = translate(item.extra_config or "", tls=tls, mode=mode, acls=acls)
    for line in extras.ignored:
        plan.note("ignored", "directive", item.name, line)
    for line in extras.blocking:
        plan.note("blocking", "directive", item.name, line)
    if mode != "http" and isinstance(item, models.Backend) and extras.answers:
        plan.note("blocking", "directive", item.name, "tcp-request … reject")
    if mode == "http":
        later = [answer for answer in extras.answers if answer.when != ALWAYS]
        if isinstance(item, models.Backend) and later:
            plan.note("blocking", "directive", item.name, "http-request … if …")
    return extras, ""


def datagrams(topology: Topology, values: dict) -> Plan:
    """Only the UDP entries, for the nginx beside HAProxy."""
    plan = Plan(values, None, {
        backend.id: Service(backend, Extras(), (backend.extra_nginx or "").strip())
        for backend in topology.backends if backend.mode == "udp"
    })
    plan.streams = [
        Stream(
            frontend, [], None, Extras(), (frontend.extra_nginx or "").strip(), [],
            plan.services.get(frontend.default_backend_id),
        )
        for frontend in topology.frontends if frontend.mode == "udp"
    ]
    return plan


def build(db: Session, engine: str) -> Plan:
    from . import supports_http3

    quic = supports_http3(engine)
    topology = collect(db, engine)
    values = get_global_defaults(db)
    portal = protection.portal_settings(values)
    plan = Plan(values, portal, {})
    for backend in topology.backends:
        extras, native = _extras(plan, backend, engine, tls=True, mode=backend.mode)
        service = Service(backend, extras, native)
        plan.services[backend.id] = service
        if backend.mode == "http" and backend.sso and not (portal and portal.host):
            raise ValueError(
                f"'{backend.name}' asks visitors to sign in, but the sign-in page has no address yet"
            )
        if backend.sticky_sessions and engine == "nginx":
            plan.note("different", "sticky", backend.name)
        if backend.mode == "udp" and engine == "caddy" and backend.udp_timeout != CADDY_UDP_TIMEOUT:
            plan.note("different", "udp_timeout", backend.name)
    plain: dict[int, Service] = {}

    def behind(identifier: int | None, tls: bool) -> Service | None:
        """The service as this entry sees it: "ssl_fc" in its directives asks for the kind of entry."""
        service = plan.services.get(identifier)
        if tls or not service or "ssl_fc" not in (service.backend.extra_config or ""):
            return service
        if identifier not in plain:
            backend = service.backend
            plain[identifier] = Service(backend, *_extras(plan, backend, engine, tls=False, mode=backend.mode))
        return plain[identifier]

    for key in ("global_extra", "defaults_extra"):
        for line in (values.get(key) or "").splitlines():
            if line.strip():
                plan.note("ignored", "directive", key.removesuffix("_extra"), line.strip())
    if values.get("stats_enabled", "true") == "true":
        plan.note("ignored", "stats_page")

    for frontend in topology.frontends:
        tls = bool(frontend.ssl_enabled)
        certificates, default_id = frontend_certificates(frontend) if tls else ([], None)
        default_certificate = next((item for item in certificates if item.id == default_id), None)
        rules = sorted(frontend.routing_rules, key=lambda rule: (rule.priority, rule.id))
        default = behind(frontend.default_backend_id, tls)
        if frontend.mode == "udp" and engine == "caddy" and frontend.bind_address in {"*", "0.0.0.0", "::"}:
            plan.note("different", "udp_address", frontend.name)
        if frontend.mode in {"tcp", "udp"}:
            extras, native = _extras(plan, frontend, engine, tls=tls, mode="tcp")
            routes = [
                Route(behind(rule.backend_id, tls), host=rule.match_value.lower())
                for rule in rules if rule.backend_id in plan.services
            ]
            for service in [*(route.service for route in routes), default] if frontend.rdp else ():
                if service:
                    service.extras.timeouts.setdefault("tunnel", milliseconds(RDP_TIMEOUT))
            if engine == "caddy" and routes and default and not frontend.rdp and not tls:
                plan.note("different", "speaks_first", frontend.name)
            plan.streams.append(Stream(
                frontend, certificates, default_certificate, extras, native, routes, default
            ))
            continue
        if frontend.http3 and tls and not quic:
            plan.note("ignored", "http3", frontend.name)
        acme = frontend.bind_port in (80, 443)
        extras, native = _extras(
            plan, frontend, engine, tls=tls, mode="http",
            acls={"is_acme": f"path_beg {ACME_PREFIX}"} if acme else None,
        )
        passthrough = sorted(topology.routes_by_frontend.get(frontend.id, []), key=lambda item: item.id)
        answers = []
        names = [name for route in passthrough for name in route.domains]
        exact = tuple(name for name in names if not name.startswith("*."))
        endings = tuple(name[1:] for name in names if name.startswith("*."))
        tests = [Test("host", "str", exact, False, True)] if exact else []
        tests += [Test("host", "end", endings, False, True)] if endings else []
        if tests:
            answers.append(Answer(
                tuple((test,) for test in tests), 421, MISDIRECTED, "text/plain; charset=utf-8"
            ))
        if frontend.http_to_https and not tls:
            answers.append(Answer(
                negate(IS_ACME) if acme else ALWAYS, 301,
                location=("https://", ("var", "host"), ("var", "uri")),
            ))
        for route in topology.acme_routes_by_frontend.get(frontend.id, []):
            if any(name.startswith("*.") for name in route.domains):
                plan.note("different", "acme_wildcard", route.name)
        plan.sites.append(Site(
            frontend=frontend, certificates=certificates, default_certificate=default_certificate,
            answers=list(dict.fromkeys(answers + extras.answers)), extras=extras, native=native, acme=acme,
            acme_targets={
                name: (route.acme_address or route.target_address, route.acme_port)
                for route in topology.acme_routes_by_frontend.get(frontend.id, [])
                for name in route.domains if not name.startswith("*.")
            },
            portal_hosts=portal.hosts if portal and tls else [],
            passthrough=passthrough,
            routes=[
                Route(
                    behind(rule.backend_id, tls),
                    host=(rule.match_value if rule.rule_type in {"host", "sni"} else rule.match_host or "").lower(),
                    path=protection.plain_path(rule.match_value) if rule.rule_type in {"path", "path_prefix"} else "",
                    prefix=rule.rule_type == "path_prefix",
                )
                for rule in rules if rule.backend_id in plan.services
            ],
            default=default, quic=quic,
        ))
    return plan
