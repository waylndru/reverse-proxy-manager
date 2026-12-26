"""Writes the plan as nginx configuration.

TLS connections that stay encrypted share their port with ordinary sites: a
listener in the ``stream`` section reads the requested name and hands the
connection either to the server behind it or to the web server on a loopback
port, together with the address of the visitor.
"""

import re
from dataclasses import dataclass, field

from .. import passes, protection, rdp
from ..certificate_sets import certificate_names, dns_name_matches
from ..safety import bind_addresses_overlap, names_match
from ..topology import RDP_TIMEOUT, alt_svc, internal_tls_port, target
from .extras import ALWAYS, Answer, Condition, HeaderChange, milliseconds
from .plan import (
    ACME_ADDRESS, ACME_PREFIX, Plan, Service, Site, Stream, entry_headers, for_host, refuse_unchecked,
)

BLOCKED_HTTP = "# rpm:blocked-http"
BLOCKED_STREAM = "# rpm:blocked-stream"
AUTH_PATH = "/.rpm-auth"
NOWHERE = "127.0.0.1:9"  # discard: refuses at once
CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
MAX_WORKER_CONNECTIONS = 20_000
VARIABLES = {
    "host": "$host", "uri": "$request_uri", "path": "$uri", "source": "$remote_addr",
    "method": "$request_method",
}
METHODS = {
    "leastconn": "least_conn", "source": "hash $remote_addr consistent",
    "uri": "hash $request_uri consistent", "random": "random",
}


def _seconds(value: int) -> str:
    return f"{value}ms" if value % 1000 else f"{value // 1000}s"


def quote(text: str, variables: bool = False) -> str:
    """A quoted string. A dollar sign can only be written through a variable."""
    text = text.replace("\\", "\\\\").replace('"', '\\"')
    if not variables:
        text = text.replace("$", "${rpm_dollar}")
    return f'"{text}"'


def _pattern(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _expression(parts: tuple) -> str:
    """A string made of literal text and request variables."""
    text = ""
    for part in parts:
        if isinstance(part, str):
            text += part.replace("$", "${rpm_dollar}")
        else:
            kind = part[1]
            text += (
                f"$http_{kind[7:].lower().replace('-', '_')}" if kind.startswith("header:")
                else VARIABLES[kind]
            )
    return quote(text, variables=True)


def _put(headers: dict[str, str], values: dict[str, str]) -> None:
    """Header names are the same in capitals and small letters."""
    for name, value in values.items():
        headers[next((known for known in headers if known.lower() == name.lower()), name)] = value


@dataclass
class ResponseHeader:
    name: str
    hidden: bool = False  # whether the one of the server is held back
    values: list[str] = field(default_factory=list)

    def lines(self) -> list[str]:
        return [
            *([f"proxy_hide_header {self.name};"] if self.hidden else []),
            *(f"add_header {self.name} {value} always;" for value in self.values if value != '""'),
        ]


class Writer:
    def __init__(self, plan: Plan) -> None:
        self.plan = plan
        self.maps: list[str] = []
        self._variables: dict[object, str] = {}
        self.pages: dict[tuple[Answer, str], int] = {}
        self.alt_svc = ""

    def _variable(self, key: object, lines) -> str:
        """Define a mapping once and return the variable that holds its result."""
        if key not in self._variables:
            name = f"$rpm_v{len(self._variables) + 1}"
            self._variables[key] = name
            self.maps += [line.replace("@", name, 1) if index == 0 else line for index, line in enumerate(lines)]
        return self._variables[key]

    def _test(self, test) -> str:
        if test.kind == "source":
            return self._variable(("net", test.values), [
                "geo @ {", "    default 0;", *(f"    {value} 1;" for value in dict.fromkeys(test.values)), "}",
            ])
        source = (
            f"$http_{test.kind[7:].lower().replace('-', '_')}" if test.kind.startswith("header:")
            else VARIABLES[test.kind]
        )
        flag = "~*" if test.ignore_case else "~"
        shape = {"str": "^{}$", "beg": "^{}", "end": "{}$", "sub": "{}"}
        patterns = [
            value if test.match == "reg" else shape[test.match].format(re.escape(value))
            for value in dict.fromkeys(test.values)
        ]
        return self._variable((test.kind, test.match, test.values, test.ignore_case), [
            f"map {source} @ {{", "    default 0;", *(f"    {_pattern(flag + value)} 1;" for value in patterns), "}",
        ])

    def condition(self, when: Condition) -> str:
        """A variable that is 1 when the condition holds, or "" when it always does."""
        if when == ALWAYS:
            return ""
        tests = list(dict.fromkeys(self._test(test) for alternative in when for test in alternative))
        rows = []
        for alternative in when:
            wanted = {self._test(test): "0" if test.negate else "1" for test in alternative}
            rows.append("".join(wanted.get(name, ".") for name in tests))
        return self._variable(("condition", when), [
            f'map "{"".join(tests)}" @ {{', "    default 0;", *(f'    "~^{row}$" 1;' for row in dict.fromkeys(rows)), "}",
        ])

    # --- answers -------------------------------------------------------------

    def answer(self, answer: Answer) -> list[str]:
        """Directives for the rewrite phase of a server."""
        if answer.status == 0:
            action = "return 444;"
        elif answer.location:
            action = f"return {answer.status} {_expression(answer.location)};"
        elif answer.body or answer.headers:
            action = f"rewrite ^ {self.page_path(answer)} last;"
        else:
            action = f"return {answer.status};"
        variable = self.condition(answer.when)
        return [f"if ({variable}) {{", f"    {action}", "}"] if variable else [action]

    def page_path(self, answer: Answer, owner: str = "") -> str:
        return f"/.rpm-page-{self.pages.setdefault((answer, owner), len(self.pages) + 1)}"

    def page(self, answer: Answer, owner: str = "") -> list[str]:
        """The parser takes at most 4 KB per parameter, so long pages are joined from pieces."""
        lines = [f"location = {self.page_path(answer, owner)} {{", "    internal;"]
        if owner:
            lines.append(f"    set $rpm_be {quote(owner)};")
        lines.append(f"    default_type {quote(answer.content_type)};")
        lines += [f"    add_header {name} {_expression(value)} always;" for name, value in answer.headers]
        if answer.headers and self.alt_svc:
            lines.append(f"    {self.alt_svc}")
        if answer.status == 0:
            return [*lines, "    return 444;", "}"]
        if answer.location:
            return [*lines, f"    return {answer.status} {_expression(answer.location)};", "}"]
        pieces, piece = [], ""
        for char in answer.body:
            piece += char
            if len(piece.encode()) > 2000:
                pieces.append(piece)
                piece = ""
        pieces.append(piece)
        for index, piece in enumerate(pieces):
            lines.append(f"    set $rpm_part{index} {quote(piece)};")
        text = "".join(f"$rpm_part{index}" for index in range(len(pieces)))
        return [*lines, f'    return {answer.status} "{text}";', "}"]

    # --- services ------------------------------------------------------------

    def upstream(self, service: Service, http: bool) -> list[str]:
        backend, servers = service.backend, service.servers
        if not servers:
            return []
        balance = "source" if backend.sticky_sessions and backend.mode == "http" else backend.balance
        # One name in both sections would be the same piece of memory.
        zone = service.name if http or backend.mode != "http" else f"rpm_tcp_{backend.id}"
        lines = [f"upstream {service.name} {{", f"    zone {zone} {max(64, 2 * len(servers))}k;"]
        method = METHODS.get(balance)
        if method and not http and balance == "uri":
            method = None
        if method:
            lines.append(f"    {method};")
        weighted = any(server.weight != 100 for server in backend.servers)
        for index, server in enumerate(servers):
            options = ""
            if weighted and server.weight:
                options += f" weight={server.weight}"
            if server.max_connections:
                options += f" max_conns={server.max_connections}"
            if len(servers) > 1:
                options += " max_fails=3 fail_timeout=10s"
            if balance == "first" and index:
                options += " backup"
            if server.weight == 0:
                options += " down"
            lines.append(
                f"    server {target(server.address, server.port)}{options}; "
                f"# rpm:{service.name}/{server.name}"
            )
        if http:
            lines += ["    keepalive 16;", "    keepalive_timeout 30s;"]
        return [*lines, "}", ""]

    def _tls_to_server(self, service: Service) -> list[str]:
        backend, servers = service.backend, service.servers
        used = {bool(server.ssl or backend.ssl_to_backend) for server in servers}
        if used <= {False}:
            return []
        if len(used) > 1:
            raise ValueError(f"'{service.name}': nginx cannot mix servers with and without HTTPS")
        names = {service.tls_name(server) for server in servers}
        if len(names) > 1:
            raise ValueError(f"'{service.name}': nginx needs one TLS server name for all servers")
        name = names.pop()
        if not name:
            return ["proxy_ssl_verify off;"]
        return [
            "proxy_ssl_verify on;", "proxy_ssl_verify_depth 5;", f"proxy_ssl_trusted_certificate {CA_FILE};",
            "proxy_ssl_server_name on;", f"proxy_ssl_name {name};",
        ]

    def _header_changes(
        self, changes: list[HeaderChange], headers: dict[str, str], response: dict[str, ResponseHeader],
    ) -> None:
        for change in changes:
            own = change.name.lower().replace("-", "_")
            value = _expression(change.value) if change.action != "del" else '""'
            before = f"$upstream_http_{own}"
            if change.side == "request":
                known = {name.lower(): current for name, current in headers.items()}
                before = known.get(change.name.lower(), f"$http_{own}")
                if change.action == "add" and before != '""':
                    text = before[1:-1] if before.startswith('"') else before
                    value = self._variable(("add", before, value), [
                        f"map {before} @ {{", f"    '' {value};", f'    default "{text}, {value[1:]};', "}",
                    ])
            condition = self.condition(change.when)

            def choose(value: str, otherwise: str) -> str:
                return self._variable((condition, own, value, otherwise), [
                    f"map {condition} @ {{", f"    1 {value};", f"    default {otherwise};", "}",
                ]) if condition else value

            if change.side == "request":
                _put(headers, {change.name: choose(value, before)})
                continue
            header = response.setdefault(change.name.lower(), ResponseHeader(change.name))
            if change.action == "add":
                header.values.append(choose(value, '""'))
                continue
            before, *others = header.values if header.hidden else [before, *header.values]
            header.values = [choose(value, before), *(choose('""', other) for other in others if condition)]
            header.hidden = True

    def service(self, service: Service, site: Site) -> list[str]:
        """The inside of a location that leads to a service."""
        backend, plan = service.backend, self.plan
        lines = [f"set $rpm_be {quote(service.name)};"]
        if backend.networks:
            lines += [*(f"allow {network};" for network in backend.networks), "deny all;"]
        if backend.rate_limit:
            lines.append(f"limit_req zone=rpm_rate_{backend.id} burst={max(1, backend.rate_limit)} nodelay;")
        if service.asks:
            lines += [
                f"auth_request {AUTH_PATH}-{backend.id};",
                "auth_request_set $rpm_sign_in $upstream_http_x_rpm_location;",
                "auth_request_set $rpm_user $upstream_http_remote_user;",
                "error_page 401 = @rpm_sign_in;",
            ]
        page = service.page
        if page or not service.servers and not service.native:
            page = page or Answer(ALWAYS, 503)
            return [*lines, f"try_files /.rpm-none {self.page_path(page, service.name)};"]
        headers = {"Host": "$http_host", "Upgrade": "$rpm_upgrade", "Connection": "$rpm_connection"}
        if plan.portal and plan.portal.host:
            headers["Cookie"] = "$rpm_cookie"
        if backend.sso:
            headers |= {**dict.fromkeys(protection.CLAIMS, '""'), "Remote-User": "$rpm_user"}
        if backend.auth_credentials:
            headers["Authorization"] = '""'
        # As in HAProxy the entry point has the last word on responses. The order of the lines is only a habit.
        entry = entry_headers(site, service)
        response = {
            change.name.lower(): ResponseHeader(change.name)
            for change in [*entry, *service.extras.headers] if change.side == "response"
        }
        self._header_changes([change for change in entry if change.side == "request"], headers, response)
        if backend.forward_headers or service.extras.forward_for or site.extras.forward_for:
            _put(headers, {"X-Forwarded-For": "$proxy_add_x_forwarded_for"})
        if backend.forward_headers:
            _put(headers, {
                "X-Real-IP": "$remote_addr", "X-Forwarded-Host": "$http_host", "X-Forwarded-Proto": "$scheme",
                **dict.fromkeys(protection.lookalikes(*protection.FORWARDED), '""'),
            })
        if backend.security_headers:
            values = {
                "X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            }
            if site.tls:
                values = {"Strict-Transport-Security": '"max-age=31536000"', **values}
            for name, value in values.items():
                header = response.setdefault(name.lower(), ResponseHeader(name))
                header.hidden, header.values = True, [value]
        self._header_changes(service.extras.headers, headers, response)
        self._header_changes([change for change in entry if change.side == "response"], headers, response)
        shown = [line for header in response.values() for line in header.lines()]
        if site.http3:
            # A location with headers of its own does not inherit those of the server.
            shown += ["proxy_hide_header Alt-Svc;", self._alt_svc(site)]
        tls = self._tls_to_server(service)
        lines += [f"proxy_set_header {name} {value};" for name, value in headers.items()]
        lines += list(dict.fromkeys(shown))
        if backend.compression:
            types = protection.COMPRESSED_TYPES.replace("text/html ", "")
            lines += ["gzip on;", "gzip_proxied any;", "gzip_vary on;", f"gzip_types {types};"]
        # nginx has one limit for a silent server, also while a WebSocket is idle.
        read = _seconds(max(plan.timeout("server", service), plan.timeout("tunnel", service)))
        lines += [
            f"proxy_connect_timeout {_seconds(plan.timeout('connect', service))};",
            f"proxy_read_timeout {read};", f"proxy_send_timeout {read};", *tls,
        ]
        if service.native:
            lines += service.native.splitlines()
        if service.servers:
            for before, after in service.extras.paths[:1]:
                lines.append(f"rewrite {_pattern('^' + re.escape(before) + '(.*)$')} {after}$1 break;")
            lines.append(f"proxy_pass {'https' if tls else 'http'}://{service.name};")
        return lines

    def _auth(self, service: Service) -> list[str]:
        host, port = protection.PORTAL_ADDRESS
        return [
            f"location = {AUTH_PATH}-{service.backend.id} {{",
            "    internal;",
            # The question shares its variables with the request, which is logged with them.
            f"    set $rpm_be {quote(service.name)};",
            f"    proxy_pass http://{host}:{port}/check;",
            "    proxy_pass_request_body off;",
            f"    proxy_set_header Host {protection.CHECK_HOST};",
            '    proxy_set_header Content-Length "";',
            '    proxy_set_header Connection "";', '    proxy_set_header Upgrade "";',
            f"    proxy_set_header X-Rpm-Service {service.backend.id};",
            "    proxy_set_header X-Rpm-Host $http_host;",
            "    proxy_set_header X-Rpm-Uri $request_uri;",
            "    proxy_set_header X-Rpm-Method $request_method;",
            "    proxy_set_header X-Real-IP $remote_addr;",
            "}",
        ]

    # --- HTTP listeners ------------------------------------------------------

    def _locations(self, site: Site, host: str) -> list[str]:
        """Rules for one host name, in the order in which HAProxy would try them."""
        lines: list[str] = []
        if site.acme:
            address, port = site.acme_targets.get(host, ACME_ADDRESS)
            lines += [
                f"location ^~ {ACME_PREFIX} {{", '    set $rpm_be "acme_challenge";',
                "    proxy_set_header Host $http_host;", f"    proxy_pass http://{target(address, port)};", "}",
            ]
        if host in site.portal_hosts:
            address, port = protection.PORTAL_ADDRESS
            return [
                *lines, "location / {", f'    set $rpm_be "{protection.PORTAL_BACKEND}";',
                "    proxy_set_header Host $host;", "    proxy_set_header X-Real-IP $remote_addr;",
                f"    proxy_pass http://{address}:{port};", "}",
            ]
        used: list[Service] = []
        catch_all: Service | None = site.default
        for route in site.routes:
            if route.host and not names_match(route.host, host):
                continue
            if not route.path:
                catch_all = route.service
                break
            # Regular expressions are tried one after the other, the first match wins.
            # Applications often take several slashes for one, a rule has to as well.
            pattern = "^" + re.escape(route.path).replace("/", "/+") + ("" if route.prefix else "$")
            lines += [
                f"location ~* {_pattern(pattern)} {{",
                *(f"    {line}" for line in self.service(route.service, site)), "}",
            ]
            used.append(route.service)
        if catch_all:
            lines += ["location / {", *(f"    {line}" for line in self.service(catch_all, site)), "}"]
            used.append(catch_all)
        else:
            lines += ["location / {", "    return 503;", "}"]
        for service in {item.name: item for item in used}.values():
            if service.asks:
                lines += self._auth(service)
            if service.page or not service.servers and not service.native:
                lines += self.page(service.page or Answer(ALWAYS, 503), service.name)
        if any(service.asks for service in used):
            lines += [
                "location @rpm_sign_in {", "    if ($rpm_sign_in) {", "        return 302 $rpm_sign_in;", "    }", "    return 401;", "}",
            ]
        return lines

    @staticmethod
    def _alt_svc(site: Site) -> str:
        return f"add_header Alt-Svc {alt_svc(site.frontend.bind_port)} always;"

    def _server(self, site: Site, listen: str, names: list[str], certificate, host: str = "") -> list[str]:
        frontend = site.frontend
        self.alt_svc = self._alt_svc(site) if site.http3 else ""
        lines = [f"listen {listen};"]
        if site.http3:
            # One socket per worker keeps the packets of a connection together.
            first = " default_server" in listen
            address = self._stream_address(frontend) if first else self._address(frontend)
            lines += [f"listen {address} quic{' reuseport default_server' if first else ''};", self._alt_svc(site)]
        lines += [f"server_name {' '.join(names) or '_'};"]
        if site.tls:
            if certificate is None:
                lines.append("ssl_reject_handshake on;")
            else:
                lines += [
                    f"ssl_certificate {certificate.combined_path};",
                    f"ssl_certificate_key {certificate.combined_path};",
                ]
        if site.passthrough:
            lines += ["set_real_ip_from 127.0.0.1;", "real_ip_header proxy_protocol;"]
        lines += [
            f"set $rpm_fe {quote(frontend.name)};", 'set $rpm_be "";',
            "if ($rpm_blocked) {", "    return 444;", "}",
            "if ($rpm_two_names) {", "    return 400;", "}",
        ]
        known = host and not host.startswith("*.")
        answers = [for_host(answer, host) for answer in site.answers] if known else site.answers
        # Without their checks of the name some may have become the same.
        answers = list(dict.fromkeys(answer for answer in answers if answer))
        for answer in answers:
            lines += self.answer(answer)
        if site.native:
            lines += site.native.splitlines()
        lines += self._locations(site, host)
        for answer in answers:
            if answer.status and not answer.location and (answer.body or answer.headers):
                lines += self.page(answer)
        return ["server {", *(f"    {line}" for line in lines), "}", ""]

    def site(self, site: Site) -> list[str]:
        frontend = site.frontend
        if site.passthrough:
            listen = f"127.0.0.1:{internal_tls_port(frontend.id)}"
        else:
            listen = self._address(frontend)
        options = ""
        if site.tls:
            options += " ssl http2"
        if site.passthrough:
            options += " proxy_protocol"
        hosts = list(dict.fromkeys(
            [route.host for route in site.routes if route.host] + list(site.acme_targets) + site.portal_hosts
        ))
        strict = site.tls and frontend.ssl_strict_sni
        lines = self._server(
            site, f"{listen}{options} default_server{'' if site.passthrough else self._both_families(frontend)}", [],
            None if strict else site.default_certificate,
        )
        for host in hosts:
            certificate = next((
                item for item in site.certificates
                if any(dns_name_matches(name, host) for name in certificate_names(item))
            ), site.default_certificate)
            lines += self._server(site, listen + options, [host], certificate, host)
        # Names of a certificate without a rule of their own get the default service.
        taken = set(hosts)
        for certificate in site.certificates:
            names = [name for name in certificate_names(certificate) if name not in taken]
            taken.update(names)
            for name in [name for name in names if any(names_match(host, name) for host in hosts)]:
                # A rule for "*.example.com" is meant for this name as well.
                names.remove(name)
                lines += self._server(site, listen + options, [name], certificate, name)
            if names and (strict or certificate is not site.default_certificate):
                lines += self._server(site, listen + options, names, certificate)
        return lines

    # --- TCP listeners -------------------------------------------------------

    def dispatcher(self, site: Site) -> list[str]:
        """Shares a port between sites and connections that stay encrypted."""
        frontend = site.frontend
        inside = f"rpm_tls_terminate_{frontend.id}"
        lines = [
            f"upstream {inside} {{", f"    server 127.0.0.1:{internal_tls_port(frontend.id)};", "}",
        ]
        names = []
        for route in site.passthrough:
            port = passthrough_port(route.id)
            for other in [*self.plan.sites, *self.plan.streams]:
                if (
                    other.frontend.bind_port == port and other.frontend.mode != "udp"
                    and bind_addresses_overlap("127.0.0.1", other.frontend.bind_address)
                ):
                    raise ValueError(
                        f"Port 127.0.0.1:{port} is needed by passthrough '{route.name}' itself and "
                        f"conflicts with frontend '{other.frontend.name}'"
                    )
            lines += [
                f"upstream rpm_pt_tls_{route.id} {{", f"    server 127.0.0.1:{port};", "}",
                "server {", f"    listen 127.0.0.1:{port} proxy_protocol;",
                f"    proxy_pass {target(route.target_address, route.target_port)};",
                *self._stream_timeouts(None), "}",
            ]
            names += [f"    {name} rpm_pt_tls_{route.id};" for name in route.domains]
        variable = f"$rpm_to_{frontend.id}"
        return [
            *lines, *stream_log(frontend, variable), f"map $ssl_preread_server_name {variable} {{", "    hostnames;", f"    default {inside};", *names, "}",
            "server {", f"    listen {self._stream_address(frontend)};", "    ssl_preread on;", "    proxy_protocol on;",
            f"    access_log {LOG_TARGET} rpm_{frontend.id};", f"    proxy_pass {variable};",
            *self._stream_timeouts(None), "}", "",
        ]

    @staticmethod
    def _address(frontend) -> str:
        if frontend.bind_address in {"*", "0.0.0.0", ""}:
            return str(frontend.bind_port)
        return target(frontend.bind_address.strip("[]"), frontend.bind_port)

    @staticmethod
    def _both_families(frontend) -> str:
        """HAProxy and Caddy take "::" for IPv4 as well. nginx wants this said, once per address."""
        return " ipv6only=off" if frontend.bind_address.strip("[]") == "::" else ""

    def _stream_address(self, frontend) -> str:
        return self._address(frontend) + self._both_families(frontend)

    def _stream_timeouts(self, service: Service | None) -> list[str]:
        return [
            f"    proxy_connect_timeout {_seconds(self.plan.timeout('connect', service))};",
            f"    proxy_timeout {_seconds(self.plan.timeout('tunnel', service))};",
        ]

    @staticmethod
    def _stream_target(service: Service) -> str:
        if not service.servers:
            return NOWHERE
        if not service.backend.networks:
            return service.name
        return f"$rpm_gate_{service.backend.id}"

    @staticmethod
    def _refusals(stream: Stream) -> list[str]:
        """The first match wins in nginx, so refused addresses stand before a list of allowed ones."""
        refused: list[str] = []
        allowed: list[str] = []
        for answer in stream.extras.answers:
            for alternative in answer.when:
                networks = [value for test in alternative for value in test.values]
                if len(alternative) == 1 and not alternative[0].negate:
                    refused += [f"    deny {value};" for value in networks]
                elif alternative and all(test.negate for test in alternative) and len(answer.when) == 1 and not allowed:
                    allowed = [*(f"    allow {value};" for value in networks), "    deny all;"]
                else:
                    raise ValueError(f"'{stream.frontend.name}': this tcp-request rule cannot be carried over to nginx")
        # Lists of its own replace the common one, so the blocked clients are needed here too.
        return [f"    {BLOCKED_STREAM}", *refused, *allowed] if refused or allowed else []

    def computers(self, stream: Stream) -> list[str]:
        """An RDP entry: to the dispatcher, which finds out the name, and back from it."""
        frontend = stream.frontend
        lines = [
            "server {", f"    listen {self._stream_address(frontend)} so_keepalive=on;", *self._refusals(stream),
            f"    proxy_pass {rdp.LISTEN[0]}:{rdp.LISTEN[1]};", "    proxy_protocol on;",
            f"    proxy_connect_timeout {_seconds(self.plan.timeout('connect'))};",
            f"    proxy_timeout {_seconds(milliseconds(RDP_TIMEOUT))};",
            *(f"    {line}" for line in stream.native.splitlines()), "}", "",
        ]
        for port, service in stream.ways():
            # The visitor is known again, so networks and balancing work as usual.
            lines += [
                "server {", f"    listen 127.0.0.1:{port} proxy_protocol;", "    set_real_ip_from 127.0.0.1;",
                f"    proxy_pass {self._stream_target(service)};", "    proxy_socket_keepalive on;",
                *self._stream_timeouts(service), "}", "",
            ]
        return lines

    def stream(self, stream: Stream) -> list[str]:
        frontend, lines = stream.frontend, []
        if not stream.services:
            return []
        refuse_unchecked(stream)
        if frontend.rdp:
            return self.computers(stream)
        if len(stream.certificates) > 1:
            self.plan.note("different", "stream_certificates", frontend.name)

        target = self._stream_target
        variable = f"$rpm_to_{frontend.id}"
        source = "$ssl_server_name" if stream.tls else "$ssl_preread_server_name"
        first: dict[str, Service] = {}
        for route in stream.routes:
            # The map prefers the more exact name, HAProxy the rule that comes first.
            first.setdefault(route.host, next(
                item.service for item in stream.routes if names_match(item.host, route.host)
            ))
        default = target(stream.default) if stream.default else NOWHERE
        lines += [
            *stream_log(frontend, variable), f"map {source} {variable} {{", "    hostnames;", f"    default {default};",
            *(f"    {host} {target(service)};" for host, service in first.items()), "}",
            "server {", f"    listen {self._stream_address(frontend)}{' ssl' if stream.tls else ''};",
        ]
        lines += self._refusals(stream)
        if stream.tls:
            path = stream.default_certificate.combined_path
            lines += [f"    ssl_certificate {path};", f"    ssl_certificate_key {path};"]
        elif stream.routes:
            lines.append("    ssl_preread on;")
        tls = {tuple(self._tls_to_server(service)) for service in stream.services if service.servers}
        if len(tls) > 1:
            raise ValueError(f"'{frontend.name}': nginx cannot mix servers with and without TLS behind one TCP entry")
        if tls and (options := tls.pop()):
            lines += ["    proxy_ssl on;", *(f"    {line}" for line in options)]
        slowest = max(stream.services, key=lambda item: self.plan.timeout("tunnel", item))
        lines += [
            f"    access_log {LOG_TARGET} rpm_{frontend.id};", f"    proxy_pass {variable};",
            *self._stream_timeouts(slowest), *(f"    {line}" for line in stream.native.splitlines()), "}", "",
        ]
        return lines

    def datagrams(self, stream: Stream) -> list[str]:
        """A UDP entry. There is no name to choose by, so it leads to one service."""
        frontend, service = stream.frontend, stream.default
        if not service or not service.servers:
            return []
        networks = service.backend.networks
        return [
            *stream_log(frontend, service.name), "server {",
            f"    listen {self._stream_address(frontend)} udp reuseport;",
            *([f"    {BLOCKED_STREAM}", *(f"    allow {network};" for network in networks), "    deny all;"] if networks else []),
            f"    access_log {LOG_TARGET} rpm_{frontend.id};", f"    proxy_pass {service.name};",
            f"    proxy_timeout {service.backend.udp_timeout}s;",
            *(f"    {line}" for text in (service.native, stream.native) for line in text.splitlines()), "}", "",
        ]

    def streamed(self) -> list[Service]:
        """TCP and UDP services, and those for websites that a TCP entry leads to."""
        used = {service.name for stream in self.plan.streams for service in stream.services}
        return [
            service for service in self.plan.services.values()
            if service.backend.mode != "http" or service.name in used
        ]

    def gates(self) -> list[str]:
        """Services behind TCP entries that only some networks may reach."""
        lines = []
        for service in self.streamed():
            backend = service.backend
            if backend.mode == "udp" or not backend.networks or not service.servers:
                continue
            lines += [
                f"geo $rpm_net_{backend.id} {{", "    default 0;",
                *(f"    {network} 1;" for network in backend.networks), "}",
                f"map $rpm_net_{backend.id} $rpm_gate_{backend.id} {{", f"    1 {service.name};",
                f"    default {NOWHERE};", "}",
            ]
        return [*lines, ""] if lines else []


def passthrough_port(route_id: int) -> int:
    return 19000 + route_id


def _indent(lines: list[str]) -> list[str]:
    return [f"    {line}" if line else "" for line in lines]


# A visitor chooses these. Longer than a datagram, the whole line would be lost.
LOG_FORMAT = """map $http_user_agent $rpm_log_ua { "~^(?<rpm_cut_ua>.{0,300})" $rpm_cut_ua; }
map $http_host $rpm_log_host { "~^(?<rpm_cut_host>.{0,260})" $rpm_cut_host; }
map $request_uri $rpm_log_uri { "~^(?<rpm_cut_uri>.{0,2000})" $rpm_cut_uri; }
log_format rpm escape=json '{"type":"http","ip":"$remote_addr","fe":"$rpm_fe","be":"$rpm_be",'
    '"to":"$upstream_addr","tls":"$https","status":"$status","bytes":"$bytes_sent","time":"$request_time",'
    '"wait":"$upstream_header_time","http":"$server_protocol","host":"$rpm_log_host","ua":"$rpm_log_ua","method":"$request_method",'
    '"path":"$rpm_log_uri"}';""".splitlines()
LOG_TARGET = "syslog:server=127.0.0.1:8403,nohostname,tag=rpm"
ACCESS_LOG = f"access_log {LOG_TARGET} rpm;"


def stream_log(frontend, target: str) -> list[str]:
    """Each listener names its target itself: ``set`` runs before the name is known here."""
    return [
        f"""log_format rpm_{frontend.id} escape=json '{{"type":"{frontend.mode}","ip":"$remote_addr","fe":"{frontend.name}",'""",
        f"""    '"be":"{target}","to":"$upstream_addr","tls":"$ssl_protocol","status":"$status",'""",
        """    '"bytes":"$bytes_sent","in":"$bytes_received","time":"$session_time","wait":"$upstream_connect_time"}';""",
    ]


def generate(plan: Plan) -> str:
    plan.require_translatable()
    writer = Writer(plan)
    connections = min(MAX_WORKER_CONNECTIONS, 2 * int(plan.values.get("global_maxconn") or 50_000))
    client = _seconds(plan.timeout("client"))

    sites = [line for site in plan.sites for line in writer.site(site)]
    http_services = [service for service in plan.services.values() if service.backend.mode == "http"]
    http = [
        "default_type application/octet-stream;",
        "server_tokens off;", "merge_slashes off;", "underscores_in_headers on;", "root /var/empty;",
        "client_max_body_size 0;", f"client_header_timeout {client};", f"client_body_timeout {client};",
        f"send_timeout {client};", f"keepalive_timeout {client};", "large_client_header_buffers 8 32k;",
        "server_names_hash_max_size 4096;", "server_names_hash_bucket_size 256;",
        "map_hash_max_size 4096;", "map_hash_bucket_size 256;", "variables_hash_max_size 4096;",
        # After the sizes for maps. Without sites its variables would be unknown.
        *([*LOG_FORMAT, ACCESS_LOG] if sites else []),
        "proxy_headers_hash_max_size 1024;", "proxy_headers_hash_bucket_size 128;",
        "proxy_http_version 1.1;", "proxy_buffering off;", "proxy_request_buffering off;", "proxy_buffer_size 32k;",
        "proxy_buffers 8 32k;",
        "ssl_protocols TLSv1.2 TLSv1.3;",
        "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;",
        "ssl_session_cache shared:rpm_tls_sessions:5m;", "ssl_session_timeout 1h;", "limit_req_status 429;",
        "",
        "geo $rpm_dollar {", '    default "$";', "}",
        "geo $rpm_blocked {", "    default 0;", f"    {BLOCKED_HTTP}", "}",
        # Inside "h2c" further requests would come past every rule. Browsers do not use it.
        "map $http_upgrade $rpm_upgrade {", "    default $http_upgrade;", "    ~*h2c '';", "}",
        "map $rpm_upgrade $rpm_connection {", "    default upgrade;", "    '' '';", "}",
        # "GET https://one/ HTTP/1.1" with "Host: two": the rules go by the first name, applications by the second.
        'map "$host $http_host" $rpm_two_names {', "    default 1;", r'    "~*^(\S+) \1\.?(:\d*)?$" 0;', r'    "~^\S+ $" 0;', "}",
    ]
    if plan.portal and plan.portal.host:
        # Applications must never see the pass that opens all the others.
        http += [
            "map $http_cookie $rpm_cookie {", "    default $http_cookie;",
            # A map replaces one pass only. Honest browsers never send two.
            f'    "~(?:^|;)\\\\s*{passes.COOKIE}=.*;\\\\s*{passes.COOKIE}=" "";',
            f'    "~^(?<rpm_before>(?:.*;\\\\s*)?){passes.COOKIE}=[^;]*(?:;\\\\s*(?<rpm_after>.*))?$" $rpm_before$rpm_after;', "}",
        ]
    http += writer.maps
    http += [
        f"limit_req_zone $binary_remote_addr zone=rpm_rate_{service.backend.id}:2m rate={service.backend.rate_limit}r/m;"
        for service in http_services if service.backend.rate_limit
    ]
    http += ["", *(line for service in http_services for line in writer.upstream(service, True)), *sites]

    if any(site.http3 for site in plan.sites):
        # With HTTP/3 the name only arrives as :authority, which leaves $http_host empty.
        http = [line.replace("$http_host", "$rpm_host") for line in http] + [
            "map $server_port $rpm_authority {", "    443 $host;", "    default $host:$server_port;", "}",
            "map $http_host $rpm_host {", "    '' $rpm_authority;", "    default $http_host;", "}",
        ]

    streams = writer.streamed()
    for services in (http_services, streams):
        names: dict[str, str] = {}
        for service in services:
            other = names.setdefault(service.name.lower(), service.name)
            if other != service.name:
                raise ValueError(f"nginx cannot tell '{other}' and '{service.name}' apart; rename one of these services")
    dispatchers = [line for site in plan.sites if site.passthrough for line in writer.dispatcher(site)]
    listeners = [
        line for stream in plan.streams
        for line in (writer.datagrams(stream) if stream.udp else writer.stream(stream))
    ]
    result = [
        "# Written by Reverse Proxy Manager. Changes made here are replaced by the next apply.",
        "user www-data;", "worker_processes auto;", f"worker_rlimit_nofile {connections * 2};",
        "pid /run/reverse-proxy-nginx.pid;", "error_log stderr warn;", "",
        "events {", f"    worker_connections {connections};", "}", "",
        "http {", *_indent(http), "}", "",
    ]
    if dispatchers or listeners:
        result += [
            "stream {", *_indent([
                "map_hash_bucket_size 256;", "ssl_protocols TLSv1.2 TLSv1.3;",
                BLOCKED_STREAM, "",
                *(line for service in streams for line in writer.upstream(service, False)), *writer.gates(),
                *dispatchers, *listeners,
            ]), "}", "",
        ]
    return "\n".join(result)


def generate_datagrams(plan: Plan) -> str:
    """A configuration with nothing but UDP entries; empty when there are none."""
    writer = Writer(plan)
    listeners = [line for stream in plan.streams for line in writer.datagrams(stream)]
    if not listeners:
        return ""
    used = {stream.default.name: stream.default for stream in plan.streams if stream.default}
    connections = min(MAX_WORKER_CONNECTIONS, 2 * int(plan.values.get("global_maxconn") or 50_000))
    return "\n".join([
        "user www-data;", "worker_processes auto;", f"worker_rlimit_nofile {connections * 2};",
        "pid /run/reverse-proxy-udp.pid;", "error_log stderr warn;",
        "events {", f"    worker_connections {connections};", "}",
        "stream {", *_indent([
            BLOCKED_STREAM, *(line for service in used.values() for line in writer.upstream(service, False)), *listeners,
        ]), "}", "",
    ])


SERVER_LINE = re.compile(r"^(\s*server .+?)( down)?; # rpm:(\S+)$")


def activate(config: str, blocked: list[str], down: set[str]) -> str:
    """The same configuration with blocked clients and servers taken out of use."""
    lines = []
    for line in config.split("\n"):
        match = SERVER_LINE.match(line)
        if match and match[3] in down:
            line = f"{match[1]} down; # rpm:{match[3]}"
        indent = line[: len(line) - len(line.lstrip())]
        if line.strip() == BLOCKED_HTTP:
            lines += [f"{indent}{address} 1;" for address in blocked]
        elif line.strip() == BLOCKED_STREAM:
            lines += [f"{indent}deny {address};" for address in blocked]
        lines.append(line)
    return "\n".join(lines)
