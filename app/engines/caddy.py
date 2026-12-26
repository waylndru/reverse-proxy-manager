"""Writes the plan as Caddy JSON.

The plugins caddy-l4 and caddy-ratelimit are part of the build the manager
installs: the first one carries TCP services and connections that stay encrypted,
the second one limits how often an address may ask.
"""

import json
import re
import subprocess

from .. import passes, protection, rdp
from ..certificate_sets import certificate_names
from ..safety import every_depth
from ..topology import target
from .extras import ALWAYS, Answer, Condition, HeaderChange
from .plan import (
    ACME_ADDRESS, ACME_PREFIX, Plan, Service, Site, Stream, entry_headers, refuse_unchecked,
)

BINARY = "/usr/local/lib/reverse-proxy-manager/caddy"
CERTIFICATES = "/etc/reverse-proxy-manager/caddy/certs"
ADMIN = "unix//run/reverse-proxy-caddy/admin.sock"
ACCESS_LOG = {"output": "net", "address": "udp/127.0.0.1:8403", "soft_start": True}
# One entry is one datagram, and what does not fit is lost. Visitors choose these texts.
LOG_ENCODER = {
    "format": "filter", "wrap": {"format": "json"},
    "fields": {
        "request>headers": {"filter": "delete"}, "resp_headers": {"filter": "delete"},
        **{
            name: {"filter": "regexp", "regexp": f"(?s)^(.{{{size}}}).*$", "value": "${1}"}
            for name, size in (
                ("request>uri", 600), ("request>host", 300), ("request>method", 32),
                ("request>tls>server_name", 300), ("ua", 300),
            )
        },
    },
}
LOG_AGENT = {"handler": "log_append", "key": "ua", "value": "{http.request.header.User-Agent}"}
SERVICE = "rpm_service"
SERVERS = "rpm_servers"
VARIABLES = {
    "host": "{http.request.host}", "uri": "{http.request.uri}", "path": "{http.request.uri.path}",
    "source": "{http.request.remote.host}", "method": "{http.request.method}",
}
POLICIES = {
    "roundrobin": "round_robin", "leastconn": "least_conn", "source": "ip_hash", "uri": "uri_hash",
    "first": "first", "random": "random",
}
# Some applications refuse requests that name a proxy they do not know.
PROXY_HEADERS = ["X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "Via"]
MILLISECOND = 1_000_000  # durations are nanoseconds


def _variable(kind: str) -> str:
    return f"{{http.request.header.{kind[7:]}}}" if kind.startswith("header:") else VARIABLES[kind]


def _expression(parts: tuple) -> str:
    return "".join(
        part.replace("{", "\\{") if isinstance(part, str) else _variable(part[1]) for part in parts
    )


def _match(test) -> dict:
    values = list(dict.fromkeys(test.values))
    plain = test.match in {"str", "beg"} and not any(char in value for value in values for char in "*%{")
    if test.kind == "source":
        return {"remote_ip": {"ranges": values}}
    if test.kind == "host" and test.match == "str" and plain:
        return {"host": values}
    if test.kind == "method" and test.match == "str":
        return {"method": values}
    if test.kind == "path" and test.ignore_case and plain:
        return {"path": [value + ("*" if test.match == "beg" else "") for value in values]}
    shape = {"str": "^{}$", "beg": "^{}", "end": "{}$", "sub": "{}"}
    patterns = [
        value if test.match == "reg" else shape[test.match].format(re.escape(value)) for value in values
    ]
    pattern = ("(?i)" if test.ignore_case else "") + "|".join(f"(?:{item})" for item in patterns)
    if test.kind == "path":
        return {"path_regexp": {"pattern": pattern}}
    return {"vars_regexp": {_variable(test.kind): {"pattern": pattern}}}


def matchers(when: Condition) -> list[dict]:
    """Alternatives of conditions; an empty list matches every request."""
    if when == ALWAYS:
        return []
    result = []
    for alternative in when:
        group: dict = {}
        for test in alternative:
            item = _match(test)
            if test.negate:
                group.setdefault("not", []).append(item)
            elif item.keys() & group.keys():
                group.setdefault("not", []).append({"not": [item]})
            else:
                group |= item
        result.append(group)
    return result


def _route(handle: list[dict], match: list[dict] | None = None, terminal: bool = False) -> dict:
    route: dict = {"match": match} if match else {}
    route["handle"] = handle
    if terminal:
        route["terminal"] = True
    return route


def answer_handler(answer: Answer) -> dict:
    if answer.status == 0:
        return {"handler": "static_response", "abort": True}
    handler: dict = {"handler": "static_response", "status_code": answer.status}
    headers = {name: [_expression(value)] for name, value in answer.headers}
    if answer.location:
        headers["Location"] = [_expression(answer.location)]
    if answer.body:
        headers["Content-Type"] = [answer.content_type]
        handler["body"] = answer.body.replace("{", "\\{")
    if headers:
        handler["headers"] = headers
    return handler


def header_route(change: HeaderChange) -> dict:
    operation = (
        {"delete": [change.name]} if change.action == "del"
        else {change.action: {change.name: [_expression(change.value)]}}
    )
    if change.side == "response":
        operation["deferred"] = True
    return _route([{"handler": "headers", change.side: operation}], matchers(change.when))


def header_routes(changes: list[HeaderChange]) -> list[dict]:
    """A response passes the handlers backwards, so the last change of a name has to stand first."""
    answers = [change for change in changes if change.side == "response"]
    if len({change.name.lower() for change in answers}) == len(answers):
        return [header_route(change) for change in changes]
    return [header_route(answers.pop() if change.side == "response" else change) for change in changes]


def certificate_name(certificate) -> str:
    """File name of the copy that only Caddy may read; the root helper makes it."""
    return certificate.combined_path.rstrip("/").split("/")[-2]


def adapt(snippet: str, layer4: bool = False) -> list[dict]:
    """Directives in the syntax of a Caddyfile as routes."""
    text = f"{{\nlayer4 {{\n:1 {{\n{snippet}\n}}\n}}\n}}\n" if layer4 else f":1 {{\nroute {{\n{snippet}\n}}\n}}\n"
    try:
        result = subprocess.run(
            [BINARY, "adapt", "--adapter", "caddyfile", "--config", "-"],
            input=text, capture_output=True, text=True, timeout=15, check=False, env={"HOME": "/nonexistent"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"Caddy could not read the extra directives: {exc}") from exc
    if result.returncode:
        raise ValueError(f"Caddy does not understand the extra directives: {result.stderr.strip()[-400:]}")
    apps = json.loads(result.stdout)["apps"]
    return next(iter(apps["layer4" if layer4 else "http"]["servers"].values())).get("routes", [])


def in_use(service: Service) -> list:
    """Weight 0 means that a server gets nothing; Caddy refuses a service with only such servers."""
    return [server for server in service.servers if server.weight]


class Writer:
    def __init__(self, plan: Plan) -> None:
        self.plan = plan

    def _marker(self, service: Service) -> dict:
        """Lets ``activate`` and the access log recognise a service and its servers."""
        return {
            "handler": "vars", SERVICE: service.name,
            SERVERS: ",".join(server.name for server in in_use(service)),
        }

    def _balancing(self, service: Service, layer4: bool) -> dict:
        backend, servers = service.backend, in_use(service)
        policy: dict = {"policy": POLICIES.get(backend.balance, "round_robin")}
        if layer4 and policy["policy"] == "uri_hash":
            policy = {"policy": "round_robin"}
        if any(server.weight != 100 for server in backend.servers):
            policy = {"policy": "weighted_round_robin"}
            if not layer4:  # there the weight stands at the server
                policy["weights"] = [server.weight for server in servers]
        if backend.sticky_sessions and not layer4:
            policy = {"policy": "cookie", "name": "SERVERID", "fallback": policy}
        result: dict = {("selection" if layer4 else "selection_policy"): policy}
        if len(servers) > 1:
            result["try_duration"] = min(self.plan.timeout("connect", service), 5000) * MILLISECOND
        return result

    def _proxy(self, service: Service, site: Site) -> dict:
        backend, plan = service.backend, self.plan
        transport: dict = {
            "protocol": "http", "versions": ["1.1"],
            "dial_timeout": plan.timeout("connect", service) * MILLISECOND,
            "response_header_timeout": plan.timeout("server", service) * MILLISECOND,
        }
        encrypted = {bool(server.ssl or backend.ssl_to_backend) for server in in_use(service)}
        if len(encrypted) > 1:
            raise ValueError(f"'{service.name}': Caddy cannot mix servers with and without HTTPS")
        if encrypted == {True}:
            names = {service.tls_name(server) for server in in_use(service)}
            if len(names) > 1:
                raise ValueError(f"'{service.name}': Caddy needs one TLS server name for all servers")
            name = names.pop()
            transport["tls"] = {"server_name": name} if name else {"insecure_skip_verify": True}
        upstreams = []
        for server in in_use(service):
            upstream: dict = {"dial": target(server.address, server.port)}
            if server.max_connections:
                upstream["max_requests"] = server.max_connections
            upstreams.append(upstream)
        proxy: dict = {
            "handler": "reverse_proxy", "transport": transport, "upstreams": upstreams,
            "load_balancing": self._balancing(service, False), "flush_interval": -1,
        }
        if len(upstreams) > 1:
            proxy["health_checks"] = {"passive": {"fail_duration": 10_000 * MILLISECOND, "max_fails": 3}}
        hidden = PROXY_HEADERS
        if backend.forward_headers:
            hidden = ["Via"]
        elif service.extras.forward_for or site.extras.forward_for:
            hidden = PROXY_HEADERS[1:]
        headers = {"Host": ["{http.request.hostport}"]}
        for name in self._own_forwarded(service, site):
            # Caddy fills these in by itself, over whatever the directives have set.
            headers[name] = [f"{{http.vars.{self._kept(name)}}}"]
        proxy["headers"] = {"request": {"set": headers, "delete": [name for name in hidden if name not in headers]}}
        return proxy

    @staticmethod
    def _own_forwarded(service: Service, site: Site) -> list[str]:
        """Headers about the way of the request that the extra directives write themselves."""
        # The switch of the service comes after the directives of the entry point.
        changes = [*([] if service.backend.forward_headers else site.extras.headers), *service.extras.headers]
        written = {change.name.lower() for change in changes if change.side == "request" and change.action != "del"}
        return [name for name in PROXY_HEADERS if name.lower() in written]

    @staticmethod
    def _kept(name: str) -> str:
        return f"rpm_{name.lower().replace('-', '_')}"

    def _check(self, service: Service) -> list[dict]:
        """Ask the manager about every request, the way ``forward_auth`` does."""
        host, port = protection.PORTAL_ADDRESS
        remember = [
            _route([{"handler": "headers", "request": {"delete": list(protection.CLAIMS)}}]),
            _route(
                [{"handler": "headers", "request": {"set": {"Remote-User": ["{http.reverse_proxy.header.Remote-User}"]}}}],
                [{"not": [{"vars": {"{http.reverse_proxy.header.Remote-User}": [""]}}]}],
            ),
        ] if service.backend.sso else [_route([{"handler": "vars"}])]
        if service.backend.auth_credentials:
            remember.append(_route([{"handler": "headers", "request": {"delete": ["Authorization"]}}]))
        return [{
            "handler": "reverse_proxy", "upstreams": [{"dial": f"{host}:{port}"}],
            "rewrite": {"method": "GET", "uri": "/check"},
            "headers": {
                "request": {
                    "set": {
                        "Host": [protection.CHECK_HOST], "X-Rpm-Service": [str(service.backend.id)],
                        "X-Rpm-Redirect": ["1"], "X-Rpm-Host": ["{http.request.hostport}"],
                        "X-Rpm-Uri": ["{http.request.uri}"], "X-Rpm-Method": ["{http.request.method}"],
                        "X-Real-IP": ["{http.request.remote.host}"],
                    },
                    "delete": ["Upgrade", "Connection"],
                },
                "response": {"delete": ["X-Rpm-Location", "Via"]},
            },
            "handle_response": [{"match": {"status_code": [2]}, "routes": remember}],
        }]

    def service(self, service: Service, site: Site) -> list[dict]:
        """Routes for one service. The order of the rules is the same as in HAProxy."""
        backend, plan = service.backend, self.plan
        routes = [_route([
            self._marker(service), {"handler": "log_append", "key": "be", "value": service.name},
            {"handler": "log_append", "key": "to", "value": "{http.reverse_proxy.upstream.hostport}"},
            {"handler": "log_append", "key": "wait", "value": "{http.reverse_proxy.upstream.latency_ms}"},
        ])]
        if backend.networks:
            routes.append(_route(
                [{"handler": "static_response", "status_code": 403}],
                [{"not": [{"remote_ip": {"ranges": backend.networks}}]}], terminal=True,
            ))
        if backend.rate_limit:
            routes.append(_route([{"handler": "rate_limit", "rate_limits": {f"rpm_rate_{backend.id}": {
                "key": "{http.request.remote.host}", "window": "1m", "max_events": backend.rate_limit,
            }}}]))
        if service.asks:
            routes.append(_route(self._check(service)))
        # Inside such a connection further requests would come past every rule. Browsers do not use it.
        routes.append(_route(
            [{"handler": "headers", "request": {"delete": ["Upgrade", "Connection", "Http2-Settings"]}}],
            [{"header_regexp": {"Upgrade": {"pattern": "(?i)h2c"}}}],
        ))
        page = service.page
        if page or not in_use(service) and not service.native:
            return [*routes, _route([answer_handler(page or Answer(ALWAYS, 503))])]
        if plan.portal and plan.portal.host:
            # Applications must never see the pass that opens all the others.
            routes += [
                _route([{"handler": "headers", "request": {"replace": {"Cookie": [
                    # Every copy: an application can add one of its own.
                    {"search_regexp": rf";\s*{passes.COOKIE}=[^;]*", "replace": ""},
                    {"search_regexp": rf"^\s*{passes.COOKIE}=[^;]*(?:;\s*|$)", "replace": ""},
                ]}}}], [{"header": {"Cookie": [f"*{passes.COOKIE}=*"]}}]),
                _route([{"handler": "headers", "request": {"delete": ["Cookie"]}}],
                       [{"vars": {"{http.request.header.Cookie}": [""]}}]),
            ]
        routes += header_routes(entry_headers(site, service))
        if backend.forward_headers:
            routes.append(_route([{"handler": "headers", "request": {"set": {
                "X-Real-IP": ["{http.request.remote.host}"],
            }, "delete": protection.lookalikes(*protection.FORWARDED)}}]))
        routes += header_routes(service.extras.headers)
        if backend.security_headers:
            values = {
                "X-Content-Type-Options": ["nosniff"], "X-Frame-Options": ["SAMEORIGIN"],
                "Referrer-Policy": ["strict-origin-when-cross-origin"],
            }
            if site.tls:
                values["Strict-Transport-Security"] = ["max-age=31536000"]
            routes.append(_route([{"handler": "headers", "response": {"set": values, "deferred": True}}]))
        if backend.compression:
            routes.append(_route([{"handler": "encode", "encodings": {"gzip": {}}, "prefer": ["gzip"]}]))
        if service.native:
            routes += adapt(service.native)
        if in_use(service):
            for before, after in service.extras.paths[:1]:
                routes.append(_route([{"handler": "rewrite", "path_regexp": [
                    {"find": f"^{re.escape(before)}", "replace": after},
                ]}]))
            keep = {self._kept(name): f"{{http.request.header.{name}}}" for name in self._own_forwarded(service, site)}
            routes.append(_route([{**self._marker(service), **keep}, self._proxy(service, site)]))
        return routes

    @staticmethod
    def _policies(listener, **options) -> list[dict]:
        """One policy per certificate; names without one are refused unless the entry allows them."""
        def policy(certificate, match: dict) -> dict:
            return {
                **match, **options, "protocol_min": "tls1.2",
                "certificate_selection": {"any_tag": [f"certificate-{certificate.id}"]},
            }

        taken: set[str] = set()
        result = []
        for certificate in listener.certificates:
            names = [name for name in certificate_names(certificate) if name not in taken]
            taken.update(names)
            if names:
                result.append(policy(certificate, {"match": {"sni": names}}))
        # Exact names go first, so a wildcard cannot take them over.
        result.sort(key=lambda item: any(name.startswith("*") for name in item["match"]["sni"]))
        if not listener.frontend.ssl_strict_sni:
            name = certificate_names(listener.default_certificate)[0].replace("*.", "www.")
            result.append({**policy(listener.default_certificate, {}), "default_sni": name, "fallback_sni": name})
        return result

    def _dial(self, service: Service) -> dict:
        upstreams = []
        for server in in_use(service):
            network = "udp/" if service.backend.mode == "udp" else ""
            upstream: dict = {"dial": [network + target(server.address, server.port)]}
            if server.max_connections:
                upstream["max_connections"] = server.max_connections
            if any(item.weight != 100 for item in service.backend.servers):
                upstream["weight"] = server.weight
            if server.ssl or service.backend.ssl_to_backend:
                name = service.tls_name(server)
                upstream["tls"] = {"server_name": name} if name else {"insecure_skip_verify": True}
            upstreams.append(upstream)
        return {
            "handler": "proxy", "upstreams": upstreams, "load_balancing": self._balancing(service, True),
        }

    @staticmethod
    def _listen(frontend) -> str:
        network = "udp" if frontend.mode == "udp" else "tcp"
        # Without a network of its own "0.0.0.0" would open the port on IPv6 as well.
        if frontend.bind_address in {"*", "0.0.0.0", ""}:
            return f"{network}4/0.0.0.0:{frontend.bind_port}"
        return f"{network}/{target(frontend.bind_address.strip('[]'), frontend.bind_port)}"

    def site(self, site: Site) -> dict:
        frontend = site.frontend
        routes = [_route([LOG_AGENT])]
        routes += [_route([answer_handler(answer)], matchers(answer.when), True) for answer in site.answers]
        if site.native:
            routes += adapt(site.native)

        def to_address(name: str, address: tuple[str, int], match: dict, visitor: bool = False) -> dict:
            headers = {"X-Real-IP": ["{http.request.remote.host}"]} if visitor else {}
            proxy = {
                "handler": "reverse_proxy", "upstreams": [{"dial": target(*address)}],
                "headers": {"request": {"set": headers, "delete": PROXY_HEADERS}},
            }
            return _route([{"handler": "log_append", "key": "be", "value": name}, proxy], [match], True)

        if site.acme:
            by_target: dict[tuple[str, int], list[str]] = {}
            for name, address in site.acme_targets.items():
                by_target.setdefault(address, []).append(name)
            routes += [
                to_address("acme_challenge", address, {"host": names, "path": [f"{ACME_PREFIX}*"]})
                for address, names in by_target.items()
            ]
            routes.append(to_address("acme_challenge", ACME_ADDRESS, {"path": [f"{ACME_PREFIX}*"]}))
        if site.portal_hosts:
            routes.append(to_address(
                protection.PORTAL_BACKEND, protection.PORTAL_ADDRESS, {"host": site.portal_hosts}, True
            ))
        for route in site.routes:
            match: dict = {"host": every_depth(route.host)} if route.host else {}
            if route.path and not any(char in route.path for char in "*%{"):
                match["path"] = [route.path + ("*" if route.prefix else "")]
            elif route.path:
                match["path_regexp"] = {
                    "pattern": f"(?i)^{re.escape(route.path)}" + ("" if route.prefix else "$")
                }
            routes.append(_route(
                [{"handler": "subroute", "routes": self.service(route.service, site)}], [match], True
            ))
        if site.default:
            routes.append(_route([{"handler": "subroute", "routes": self.service(site.default, site)}], None, True))
        routes.append(_route([{"handler": "static_response", "status_code": 503}]))
        server: dict = {
            "listen": [self._listen(frontend)], "routes": routes, "protocols": ["h1", "h2", *(["h3"] if site.http3 else [])],
            "read_header_timeout": self.plan.timeout("client") * MILLISECOND,
            "idle_timeout": self.plan.timeout("client") * MILLISECOND,
            "automatic_https": {"disable": True}, "logs": {"default_logger_name": frontend.name},
        }
        if site.tls:
            server["tls_connection_policies"] = self._policies(
                site, alpn=[*(["h3"] if site.http3 else []), "h2", "http/1.1"]
            )
        if site.passthrough:
            server["listener_wrappers"] = [{"wrapper": "layer4", "routes": [
                _route([
                    {"handler": "vars", SERVICE: f"rpm_pt_tls_{route.id}", SERVERS: "passthrough_target"},
                    {"handler": "proxy", "upstreams": [{"dial": [target(route.target_address, route.target_port)]}]},
                ], [{"tls": {"sni": [name for domain in route.domains for name in every_depth(domain)]}}])
                for route in site.passthrough
            ]}, {"wrapper": "tls"}]
        return server

    def computers(self, stream: Stream) -> dict[str, dict]:
        """An RDP entry: to the dispatcher, which finds out the name, and back from it.

        The way back carries no PROXY line, because layer4 would then miss the end of the
        connection. The dispatcher looks after the allowed networks instead."""
        refuse_unchecked(stream)
        frontend = stream.frontend
        routes = [_route([{"handler": "close"}], matchers(answer.when)) for answer in stream.extras.answers]
        if stream.native:
            routes += adapt(stream.native, layer4=True)
        routes.append(_route([{
            "handler": "proxy", "proxy_protocol": "v1", "upstreams": [{"dial": [target(*rdp.LISTEN)]}],
        }]))
        servers = {frontend.name: {"listen": [self._listen(frontend)], "routes": routes}}
        for port, service in stream.ways():
            handlers = [self._marker(service), self._dial(service)] if in_use(service) else [{"handler": "close"}]
            servers[f"rpm_rdp_{port}"] = {"listen": [f"tcp/127.0.0.1:{port}"], "routes": [_route(handlers)]}
        return servers

    def stream(self, stream: Stream) -> dict | None:
        frontend = stream.frontend
        if not stream.services:
            return None
        refuse_unchecked(stream)

        def handlers(service: Service) -> list[dict]:
            result: list[dict] = []
            if service.backend.networks:
                result.append({"handler": "subroute", "routes": [_route(
                    [{"handler": "close"}], [{"not": [{"remote_ip": {"ranges": service.backend.networks}}]}]
                )]})
            if not in_use(service):
                return [*result, {"handler": "close"}]
            if stream.tls:
                result.append({"handler": "tls", "connection_policies": self._policies(stream)})
            return [*result, self._marker(service), self._dial(service)]

        routes = []
        for answer in stream.extras.answers:
            routes.append(_route([{"handler": "close"}], matchers(answer.when)))
        if stream.native:
            routes += adapt(stream.native, layer4=True)
        first: dict[str, Service] = {}
        for route in stream.routes:
            first.setdefault(route.host, route.service)
        routes += [
            _route(handlers(service), [{"tls": {"sni": every_depth(host)}}]) for host, service in first.items()
        ]
        if stream.default:
            routes.append(_route(handlers(stream.default)))
        return {"listen": [self._listen(frontend)], "routes": routes}


def generate(plan: Plan) -> str:
    plan.require_translatable()
    writer = Writer(plan)
    used = {item.id: item for listener in [*plan.sites, *plan.streams] for item in listener.certificates}
    apps: dict = {"http": {"servers": {site.frontend.name: writer.site(site) for site in plan.sites}}}
    streams = {stream.frontend.name: writer.stream(stream) for stream in plan.streams if not stream.frontend.rdp}
    for stream in plan.streams:
        if stream.frontend.rdp and stream.services:
            streams |= writer.computers(stream)
    if any(streams.values()):
        apps["layer4"] = {"servers": {name: value for name, value in streams.items() if value}}
    if used:
        apps["tls"] = {"certificates": {"load_files": [
            {
                "certificate": f"{CERTIFICATES}/{certificate_name(item)}.pem",
                "key": f"{CERTIFICATES}/{certificate_name(item)}.pem", "tags": [f"certificate-{item.id}"],
            }
            for item in used.values()
        ]}}
    config = {
        "admin": {"listen": ADMIN, "config": {"persist": False}},
        "logging": {"logs": {
            "default": {"level": "WARN", "exclude": ["http.log.access", "layer4", "caddy.listeners.layer4"]},
            "rpm": {
                "writer": ACCESS_LOG, "encoder": LOG_ENCODER, "include": ["http.log.access"],
            },
            # Connections are only described at this level.
            "rpm_tcp": {
                "writer": ACCESS_LOG, "encoder": {"format": "json"}, "level": "DEBUG",
                "include": ["layer4", "caddy.listeners.layer4"],
            },
        }},
        "apps": apps,
    }
    return json.dumps(config, ensure_ascii=False, indent=1) + "\n"


def _without(handlers: list[dict], down: set[str]) -> list[dict]:
    """Take servers out of a proxy that follows the marker of its service."""
    result, service, names = [], "", []
    for handler in handlers:
        if handler.get("handler") == "vars" and SERVICE in handler:
            service, names = handler[SERVICE], handler[SERVERS].split(",")
        if handler.get("handler") in {"proxy", "reverse_proxy"} and service and len(names) == len(handler["upstreams"]):
            keep = [index for index, name in enumerate(names) if f"{service}/{name}" not in down]
            if len(keep) < len(names):
                handler = {**handler, "upstreams": [handler["upstreams"][index] for index in keep]}
                balancing = json.loads(json.dumps(handler.get("load_balancing") or {}))
                for policy in (balancing.get("selection_policy"), balancing.get("selection")):
                    for item in (policy, (policy or {}).get("fallback")):
                        if item and "weights" in item:
                            item["weights"] = [item["weights"][index] for index in keep]
                if balancing:
                    handler["load_balancing"] = balancing
                if not keep:
                    handler = (
                        {"handler": "close"} if handler["handler"] == "proxy"
                        else {"handler": "static_response", "status_code": 503}
                    )
        if "routes" in handler:
            handler = {**handler, "routes": [
                {**route, "handle": _without(route["handle"], down)} for route in handler["routes"]
            ]}
        result.append(handler)
    return result


def activate(config: str, blocked: list[str], down: set[str]) -> str:
    """The same configuration with blocked clients and servers taken out of use."""
    value = json.loads(config)
    addresses = [{"remote_ip": {"ranges": blocked}}]
    for app, refusal in (("http", {"handler": "static_response", "abort": True}), ("layer4", {"handler": "close"})):
        for server in value["apps"].get(app, {}).get("servers", {}).values():
            wrappers = [item for item in server.get("listener_wrappers", []) if item["wrapper"] == "layer4"]
            for holder, action in [(server, refusal), *((item, {"handler": "close"}) for item in wrappers)]:
                holder["routes"] = [
                    {**route, "handle": _without(route["handle"], down)} for route in holder["routes"]
                ]
                if blocked:
                    holder["routes"].insert(0, _route([action], addresses))
    return json.dumps(value, ensure_ascii=False, indent=1) + "\n"
