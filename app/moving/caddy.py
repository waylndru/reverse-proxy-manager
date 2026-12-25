"""Reads what Caddy runs: its own JSON, in which every import and shortcut of a Caddyfile is worked in."""

import json
import re
from dataclasses import dataclass, field, replace

from .model import (
    REDIRECTS, Answer, Found, Listen, Lost, Place, Site, Target, Upstream, filled, literal,
    new_beginning, quoted, redirect, with_lines,
)

SAMPLES = {
    "{http.request.host}": "hdr(host),host_only", "{http.request.hostport}": "hdr(host)", "{http.request.uri}": "pathq",
    "{http.request.uri.path}": "path", "{http.request.remote.host}": "src", "{http.request.method}": "method",
    "{http.request.orig_uri}": "pathq", "{http.request.orig_uri.path}": "path",
}
OWN_HEADERS = re.compile(r"(?i)x-forwarded-.*|x-real-ip|upgrade|connection|accept-encoding")
FILES = {"file_server", "templates", "try_files"}
BALANCE = {"round_robin": "roundrobin", "least_conn": "leastconn", "ip_hash": "source", "client_ip_hash": "source",
           "uri_hash": "uri", "first": "first", "random": "random"}
HTTP_PORT, HTTPS_PORT = 80, 443


@dataclass(frozen=True)
class Way:
    """How far a request has come: its path, and what was done to it on the way."""

    path: str = "/"
    exact: bool = False
    strip: str = ""
    lines: tuple[str, ...] = ()
    compress: bool = False
    closed: str = ""
    networks: tuple[str, ...] = ()


@dataclass
class Names:
    """The sites of one server while its routes are read."""

    order: dict[tuple[str, ...], Site] = field(default_factory=dict)


def _listen(text: str) -> tuple[Listen, bool] | None:
    match = re.fullmatch(r"(?:(tcp|udp)[46]?/)?(\[[^\]]*\]|[^:/]*):(\d+)", text)
    if not match:
        return None
    address = match[2].strip("[]")
    return Listen("*" if address in {"", "0.0.0.0", "::", "*"} else address.replace("localhost", "127.0.0.1"), int(match[3])), match[1] == "udp"


class Reader:
    def __init__(self, server: dict) -> None:
        content = json.loads(server["files"].get(server["main"]) or "{}")
        self.http = content.get("http") or {}
        self.files = {tag: (item["certificate"], item["key"]) for item in content.get("load_files") or []
                      for tag in item.get("tags") or [""] if item.get("certificate") and item.get("key")}
        self.found = Found()

    def read(self) -> Found:
        servers = self.http.get("servers") or {}
        plain_port = self.http.get("http_port") or HTTP_PORT
        secure_port = self.http.get("https_port") or HTTPS_PORT
        redirected: list[str] = []
        for server in servers.values():
            listens = [item[0] for text in server.get("listen") or [] if (item := _listen(text)) and not item[1]]
            if not listens:
                continue
            automatic = server.get("automatic_https") or {}
            tls = bool(server.get("tls_connection_policies")) or any(item.port == secure_port for item in listens)
            tls = tls and not all(item.port == plain_port for item in listens)
            if automatic.get("disable") and not server.get("tls_connection_policies"):
                tls = False
            protocols = server.get("protocols") or ["h1", "h2", "h3"]
            for item in listens:
                item.quic = tls and "h3" in protocols
            sites = self._sites(server, listens, tls)
            if tls and not automatic.get("disable") and not automatic.get("disable_redirects"):
                redirected += [host for site in sites for host in site.hosts if any(item.port == secure_port for item in listens)]
        answered = {
            host for site in self.found.sites if not site.tls and any(item.port == plain_port for item in site.listens)
            for host in site.hosts
        }
        if hosts := [host for host in dict.fromkeys(redirected) if host not in answered]:
            self.found.sites.append(Site(
                hosts, [Listen("*", plain_port)], answers=[Answer("http-request redirect scheme https code 301")], to_https=True,
            ))
        return self.found

    def _sites(self, server: dict, listens: list[Listen], tls: bool) -> list[Site]:
        names = Names()
        self.blank = Site([], listens, tls)
        self._walk(server.get("routes") or [], Way(), (), names)
        tags = {}
        for policy in server.get("tls_connection_policies") or []:
            for tag in (policy.get("certificate_selection") or {}).get("any_tag") or []:
                for host in (policy.get("match") or {}).get("sni") or [""]:
                    tags[host] = tag
            if policy.get("client_authentication"):
                for site in names.order.values():
                    if set((policy.get("match") or {}).get("sni") or site.hosts) & set(site.hosts):
                        site.places = [replace_target(place, closed="client_certificate") for place in site.places]
        result = []
        for site in names.order.values():
            if not (site.places or site.answers or site.troubles):
                continue
            if tls:
                tag = next((tags[host] for host in [*site.hosts, ""] if host in tags), None)
                site.certificate = self.files.get(tag) or self.files.get("") or tuple(site.hosts[:1])
            result.append(site)
        self.found.sites += result
        return result

    def _site(self, hosts: tuple[str, ...], names: Names) -> Site:
        """Places of names that belong together; Caddy may name some of them again further in."""
        if hosts not in names.order:
            names.order[hosts] = Site(list(hosts), self.blank.listens, self.blank.tls)
        return names.order[hosts]

    def _walk(self, routes: list[dict], way: Way, hosts: tuple[str, ...], names: Names) -> None:
        for route in routes:
            for match in route.get("match") or [{}]:
                self._route(route, match, way, hosts, names)

    def _route(self, route: dict, match: dict, way: Way, hosts: tuple[str, ...], names: Names) -> None:
        inner = tuple(host.lower() for host in match.get("host") or hosts)
        if hosts and match.get("host"):
            inner = tuple(host for host in inner if host in hosts or any(
                name.startswith("*.") and host.endswith(name[1:]) for name in hosts)) or inner
        odd = [host for host in inner if not re.fullmatch(r"(\*\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*", host)]
        site = self._site(tuple(host for host in inner if host not in odd), names)
        for host in odd:
            site.say("lost", "name_pattern", host)
        if odd and not site.hosts:
            return
        inner = tuple(site.hosts)
        others = {key: value for key, value in match.items() if key not in {"host", "path"}}
        handlers = route.get("handle") or []
        kinds = {item.get("handler") for item in handlers}
        if set(others) == {"remote_ip"} or set(others) == {"client_ip"}:
            ranges = tuple(next(iter(others.values())).get("ranges") or ())
            way = replace(way, networks=tuple(_private(ranges)))
        elif set(others) == {"not"} and not match.get("path") and all(set(item) <= {"remote_ip", "client_ip"} for item in others["not"]) and (
            kinds <= {"static_response"} and handlers or self._refuses(handlers)
        ):
            # "Everybody but these is refused": the rest of this site is for these networks.
            ranges = [value for item in others["not"] for part in item.values() for value in part.get("ranges") or []]
            if way is None or way.path == "/":
                site.only = tuple(_private(ranges))
            else:
                kind = "path" if way.exact else "path_beg"
                site.answers.append(Answer("http-request deny", f"{kind} {way.path} }} !{{ src {' '.join(_private(ranges))}"))
            return
        elif others:
            if self._refuses(handlers) or self._asks(handlers):
                site.closed = "condition"
            elif kinds - {"vars", "headers", "encode"}:
                site.say("changed", "condition", ", ".join(sorted(others)))
            return
        for path in match.get("path") or [None]:
            self._handle(handlers, self._deeper(way, path, site), inner, names, site)

    def _refuses(self, handlers: list[dict]) -> bool:
        return any(
            item.get("handler") == "static_response" and (item.get("abort") or int(item.get("status_code") or 200) >= 400)
            or item.get("handler") == "subroute" and any(self._refuses(route.get("handle") or []) for route in item.get("routes") or [])
            for item in handlers
        )

    def _asks(self, handlers: list[dict]) -> bool:
        return any(
            item.get("handler") == "authentication" or item.get("handle_response")
            or any(self._asks(route.get("handle") or []) for route in item.get("routes") or []) for item in handlers
        )

    @staticmethod
    def _deeper(way: Way, path: str | None, site: Site) -> Way | None:
        if path is None or path in {"*", "/*"}:
            return way
        plain = path.rstrip("*")
        if not plain.startswith("/") or re.search(r"[*{}\s]", plain) or len(path) - len(plain) > 1:
            site.say("changed", "pattern", path)
            return None
        exact = plain == path
        if way.path != "/" and not plain.startswith(way.path):
            return None if not way.path.startswith(plain) else way
        return replace(way, path=plain, exact=exact)

    def _handle(self, handlers: list[dict], way: Way | None, hosts: tuple[str, ...], names: Names, site: Site) -> None:
        if way is None:
            return
        for item in handlers:
            kind = item.get("handler")
            try:
                if kind == "subroute":
                    routes = item.get("routes") or []
                    # What applies to every request comes first and stays with the rest.
                    for route in routes:
                        if not route.get("match") and not route.get("terminal"):
                            way = self._prepare(route.get("handle") or [], way, site)
                    self._walk(routes, way, hosts, names)
                elif kind == "reverse_proxy":
                    site.places.append(Place(way.path, way.exact, self._target(item, way, site)))
                elif kind == "static_response":
                    self._answer(item, way, site)
                elif kind in FILES:
                    # A path under a site that is proxied otherwise is less than the whole site.
                    site.say("lost" if way.path == "/" else "changed", "files" if way.path == "/" else "files_path", way.path)
                elif kind == "authentication" and way.path != "/" and len(handlers) == 1:
                    # A password for one path only: nobody enters there until the owner has decided.
                    site.answers.append(Answer("http-request deny", f"path{'' if way.exact else '_beg'} {way.path}"))
                    site.say("closed", "path", way.path)
                elif kind in {"rewrite", "headers", "encode", "authentication"}:
                    way = self._prepare([item], way, site)
                elif kind not in {"vars", "invoke", "log_append", "tracing", "request_body", "error", "intercept", "map"}:
                    site.say("changed", "handler", str(kind))
            except Lost as exc:
                site.troubles.append(exc.trouble if way.path == "/" else replace(exc.trouble, kind="lost", text=exc.trouble.text or way.path))

    def _prepare(self, handlers: list[dict], way: Way, site: Site) -> Way:
        """Changes on the way to the program. Twice is the same as once."""
        for item in handlers:
            kind = item.get("handler")
            if kind == "encode":
                way = replace(way, compress=True)
            elif kind == "authentication":
                way = replace(way, closed="password" if "http_basic" in (item.get("providers") or {}) else "sign_in")
            elif kind == "rewrite":
                if strip := item.get("strip_path_prefix"):
                    way = replace(way, strip=strip)
                elif set(item) - {"handler"}:
                    site.say("changed", "rewrite", str(item.get("uri") or ""))
            elif kind == "headers":
                lines = [*self._headers(item.get("response") or {}, "response", site), *self._headers(item.get("request") or {}, "request", site)]
                way = replace(way, lines=tuple(dict.fromkeys((*way.lines, *lines))))
        return way

    @staticmethod
    def _headers(change: dict, side: str, site: Site) -> list[str]:
        lines = []
        for name in change.get("delete") or []:
            if re.fullmatch(r"[\w-]+", name) and not (side == "request" and OWN_HEADERS.fullmatch(name)):
                lines.append(f"http-{side} del-header {name}")
        for how in ("set", "add"):
            for name, values in (change.get(how) or {}).items():
                if name.lower() == "alt-svc" or side == "request" and OWN_HEADERS.fullmatch(name):
                    continue
                if side == "request" and name.lower() == "host" and values and "request.host" in values[0]:
                    continue
                text = filled(values[0], SAMPLES if side == "request" else {}) if values else None
                if text is None:
                    site.say("changed", "header", name)
                elif values[0]:
                    lines.append(f"http-{side} {how}-header {name} {text}")
        return lines

    def _target(self, item: dict, way: Way, site: Site) -> Target:
        transport = item.get("transport") or {}
        if transport.get("protocol", "http") != "http":
            raise Lost("program", "FastCGI" if transport["protocol"] == "fastcgi" else str(transport["protocol"]))
        servers = []
        for upstream in item.get("upstreams") or []:
            dial = str(upstream.get("dial"))
            if dial.startswith("unix"):
                raise Lost("socket", dial)
            match = re.fullmatch(r"(?:tcp/)?(\[[^\]]+\]|[^:/{}]+):(\d+)", dial)
            if not match:
                raise Lost("address", dial)
            servers.append(Upstream(match[1].strip("[]"), int(match[2]), limit=int(upstream.get("max_requests") or 0)))
        if not servers:
            raise Lost("address", "dynamic upstreams")
        if item.get("handle_response"):
            # The answer of another program decides who may enter, as with forward_auth.
            raise Lost("sign_in", servers[0].host)
        tls = transport.get("tls")
        policy = ((item.get("load_balancing") or {}).get("selection_policy") or {}).get("policy", "random")
        target = Target(
            tuple(servers), tls=tls is not None, balance=BALANCE.get(policy, "roundrobin"), sticky=policy == "cookie",
            forward=True, compress=way.compress, networks=way.networks or site.only, closed=way.closed,
        )
        lines = list(way.lines)
        headers = item.get("headers") or {}
        request = headers.get("request") or {}
        host = ((request.get("set") or {}).get("Host") or [""])[0]
        if tls is not None:
            outside = next((server.host for server in servers if re.search(r"[a-z]", server.host) and "." in server.host), "")
            name = tls.get("server_name") or outside
            name = "" if "{" in name else name
            target = replace(target, tls_name=name, verify=bool(name) and not tls.get("insecure_skip_verify"))
            if host.startswith("{http.reverse_proxy.upstream."):
                lines += [f"http-request set-header Host {outside}"] if outside else []
                request = {**request, "set": {key: value for key, value in request["set"].items() if key != "Host"}}
        elif host.startswith("{http.reverse_proxy.upstream."):
            lines.append(f"http-request set-header Host {literal(servers[0].host)}")
            request = {**request, "set": {key: value for key, value in request["set"].items() if key != "Host"}}
        lines += [*self._headers(request, "request", site), *self._headers(headers.get("response") or {}, "response", site)]
        rewrite = item.get("rewrite") or {}
        strip = rewrite.get("strip_path_prefix") or way.strip
        if strip:
            before = strip.rstrip("/")
            lines.append(new_beginning(f"{before}/", "/"))
        elif rewrite.get("uri"):
            site.say("changed", "rewrite", str(rewrite["uri"]))
        return with_lines(target, *dict.fromkeys(lines))

    @staticmethod
    def _answer(item: dict, way: Way, site: Site) -> None:
        test = f"path {way.path}" if way.exact else f"path_beg {way.path}" if way.path != "/" else ""
        code = str(item.get("status_code") or 200)
        location = ((item.get("headers") or {}).get("Location") or [""])[0]
        if item.get("abort"):
            line = "http-request reject"
        elif location:
            number = int(code) if code.isdigit() and int(code) in REDIRECTS else 302
            if location in {"https://{http.request.host}{http.request.uri}", "https://{http.request.hostport}{http.request.uri}"} and not site.tls:
                line = f"http-request redirect scheme https code {number}"
                site.to_https = site.to_https or not test
            elif (text := filled(location, SAMPLES)) is None:
                raise Lost("redirect", location)
            else:
                line = redirect(text, number)
        else:
            body = str(item.get("body") or "")
            if not code.isdigit() or "{http." in body or "\n" in body:
                site.say("changed", "answer", way.path)
                body = ""
            line = f"http-request return status {code if code.isdigit() else 200}" + (
                f" content-type text/plain string {quoted(body)}" if body else "")
        if not test and site.places:
            return  # only for what nothing above has answered
        site.answers.append(Answer(line, test, (), way.path, way.exact))


def replace_target(place: Place, **changes) -> Place:
    return Place(place.path, place.exact, replace(place.target, **changes))


def _private(ranges) -> list[str]:
    """Caddy writes the private networks as a word of its own."""
    return [
        value for item in ranges for value in (
            ["192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "127.0.0.0/8", "fd00::/8", "::1"] if item == "private_ranges" else [item]
        )
    ]


def read(server: dict) -> Found:
    return Reader(server).read()


