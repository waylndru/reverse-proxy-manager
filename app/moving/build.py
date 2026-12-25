"""Turns what was read into services and entry points of the manager.

The result has the shape the import of a haproxy.cfg has, so both are saved by the same code.
"""

import ipaddress
import re
from dataclasses import dataclass, field, replace

from .. import containers
from .model import Answer, Found, Lost, Place, Site, Stream, Target, Trouble, answer_lines

LOCAL = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
HOST_NAMES = {"host.docker.internal", "gateway.docker.internal", "host.containers.internal"}


@dataclass
class Row:
    """One line of the list that the owner sees before anything happens."""

    host: str
    port: int
    protocol: str = "http"
    to: list[str] = field(default_factory=list)
    troubles: list[Trouble] = field(default_factory=list)

    @property
    def state(self) -> str:
        kinds = {item.kind for item in self.troubles}
        return next((kind for kind in ("lost", "closed", "changed") if kind in kinds), "ok")

    def out(self) -> dict:
        return {
            "host": self.host, "port": self.port, "protocol": self.protocol, "to": self.to, "state": self.state,
            "troubles": [vars(item) for item in self.troubles],
        }


class Around:
    """Where the names in a configuration lead when this machine asks and not the container."""

    def __init__(self, found: list[dict] | None, name: str = "") -> None:
        self.containers = found or []
        self.me = next((item for item in self.containers if item["name"] == name), None) if name else None
        self.inside = bool(name) and not (self.me and self.me["host_network"])

    def ports(self, listen, kind: str = "tcp") -> list[tuple[str, int, bool]]:
        """The addresses and ports of this machine that lead to one of the server, and whether UDP does too."""
        if not self.inside:
            return [(listen.address, listen.port, True)]
        kinds: dict[tuple[str, int], set[str]] = {}
        for item in (self.me or {}).get("ports", []):
            if item["port"] == listen.port and item["host_port"]:
                address = "*" if item["host_address"] in {"", "0.0.0.0", "::"} else item["host_address"]
                kinds.setdefault((address, item["host_port"]), set()).add(item["kind"])
        return [(address, port, "udp" in found) for (address, port), found in kinds.items() if kind in found]

    def _linked(self, container: dict, port: int) -> tuple[str, int, str]:
        address, place = containers.place(container, port) or containers.NOWHERE
        return address, place, f"{container['name']}:{port}"

    def resolve(self, host: str, port: int) -> tuple[str, int, str]:
        """Address and port, and the container behind them."""
        host = host.lower()
        if host in HOST_NAMES:
            return "127.0.0.1", port, ""
        if host in LOCAL or host.startswith("127."):
            if self.inside:
                raise Lost("inside", f"{host}:{port}")
            for container in self.containers:
                for own, address in containers.places(container).items():
                    if container is not self.me and address == ("127.0.0.1", port) and container["networks"]:
                        return *address, f"{container['name']}:{own}"
            return "127.0.0.1", port, ""
        for container in self.containers:
            if host in container["networks"].values():
                if container is self.me:
                    raise Lost("inside", f"{host}:{port}")
                return self._linked(container, port)
        try:
            ipaddress.ip_address(host)
            return host, port, ""
        except ValueError:
            pass
        if self.inside:
            mine = set((self.me or {}).get("networks", {}))
            near = [item for item in self.containers if item is not self.me and mine & set(item["networks"])]
            others = [item for item in self.containers if item is not self.me and not item["running"]]
            for group in (near, others):
                for test in (
                    lambda item: item["name"].lower() == host,
                    lambda item: (item["service"] or "").lower() == host and item["project"] == (self.me or {}).get("project"),
                    lambda item: (item["service"] or "").lower() == host,
                ):
                    if match := next(filter(test, group), None):
                        return self._linked(match, port)
            if "." not in host:
                raise Lost("name", host)
        return host, port, ""


def _short(text: str) -> str:
    return re.sub(r"[^a-z0-9_-]+", "-", text.lower()).strip("-")[:60]


class Builder:
    def __init__(self, around: Around, first: bool = False) -> None:
        self.around, self.first = around, first
        self.backends: list[dict] = []
        self.frontends: dict[tuple[int, str], dict] = {}
        self.rows: dict[tuple[str, int], Row] = {}
        self.known: dict[tuple, str] = {}
        self.names: set[str] = set()

    # --- services ---

    def _name(self, wish: str) -> str:
        wish = _short(wish) or "service"
        name, number = wish, 2
        while name in self.names:
            name, number = f"{wish}-{number}", number + 1
        self.names.add(name)
        return name

    def service(self, target: Target, host: str, mode: str = "http") -> tuple[str, list[str]]:
        """The name of the service and where it leads, in words."""
        servers = [(*self.around.resolve(item.host, item.port), item) for item in target.servers]
        key = (tuple(servers), replace(target, servers=(), name=""), mode)
        # Two sites with one program are one service, as long as nothing else differs.
        if key not in self.known:
            linked = servers[0][2].rpartition(":")[0]
            labels = host.removeprefix("*.").split(".")
            wish = linked or (target.name if not re.fullmatch(r"(backend|upstream|app|server)\d*", target.name) else "") or (
                labels[0] if len(labels) > 2 or len(labels) == 1 else ".".join(labels))
            self.known[key] = self._name(wish)
            self.backends.append(self._backend(self.known[key], servers, target, mode))
        shown = [link or (f"[{address}]:{port}" if ":" in address else f"{address}:{port}") for address, port, link, _item in servers]
        return self.known[key], shown

    @staticmethod
    def _backend(name: str, servers: list, target: Target, mode: str) -> dict:
        weights = {item.weight for *_place, item in servers}
        return {
            "name": name, "mode": mode, "balance": target.balance if mode != "udp" and len(servers) > 1 else "roundrobin",
            # The old server did not ask for a page, and some applications answer "/" with an error.
            "health_check": False, "sticky_sessions": target.sticky, "ssl_to_backend": target.tls, "ssl_verify": target.verify,
            "ssl_server_name": target.tls_name, "forward_headers": target.forward, "compression": target.compress,
            "allow_networks": "\n".join(target.networks), "maintenance": bool(target.closed),
            "extra_config": "\n".join(target.lines),
            "servers": [{
                "name": f"server{number}" if len(servers) > 1 else "server", "address": address, "port": port, "container": link,
                "weight": 100 if len(weights) == 1 else min(256, item.weight), "max_connections": item.limit,
                "enabled": item.enabled, "ssl": False,
            } for number, (address, port, link, item) in enumerate(servers, 1)],
        }

    # --- entry points ---

    def _entry(self, address: str, port: int, mode: str, tls: bool) -> dict | None:
        kind = "udp" if mode == "udp" else "tcp"
        entry = self.frontends.get((port, kind))
        if entry is None:
            name = {80: "http", 443: "https"}.get(port) if mode == "http" else None
            entry = self.frontends[port, kind] = {
                "name": name or f"{mode}-{port}", "mode": mode, "bind_address": address, "bind_port": port, "ssl_enabled": tls,
                "ssl_crt_list": False, "ssl_strict_sni": False, "http3": False, "http_to_https": False, "enabled": True,
                "maxconn": 10000, "extra": [], "rules": [], "default_backend_name": None, "certificates": {}, "sites": [],
                "first": True, "answers": [], "redirects": [], "all_https": False, "lost": [], "ssl_cert_path": None,
            }
        elif entry["mode"] != mode or entry["ssl_enabled"] != tls:
            return None
        if entry["bind_address"] != address:
            entry["bind_address"] = "*"
        return entry

    def row(self, host: str, port: int, protocol: str) -> Row:
        return self.rows.setdefault((host, port), Row(host, port, protocol))

    def site(self, site: Site) -> None:
        for listen in site.listens:
            for address, port, udp in self.around.ports(listen):
                self._site_at(site, address, port, listen.default, listen.quic and udp)

    def _site_at(self, site: Site, address: str, port: int, default: bool, quic: bool) -> None:
        protocol = "https" if site.tls else "http"
        shown = site.hosts or ([""] if site.places or site.troubles else [])
        entry = self._entry(address, port, "http", site.tls)
        if entry is None:
            for host in shown:
                self.row(host, port, protocol).troubles.append(Trouble("lost", "port", str(port)))
            return
        fresh = [host for host in site.hosts if not host.endswith(".*") and host not in entry["sites"]]
        first, entry["first"] = entry["first"], False
        # Where no server is named for strangers, nginx takes the first.
        default = default or self.first and first and bool(site.places) or not site.hosts and bool(site.places)
        rows = [self.row(host, port, protocol) for host in (fresh or shown[:1] if not site.hosts else fresh)]
        rows += [self.row(host, port, protocol) for host in site.hosts if host.endswith(".*")]
        for row in rows:
            row.troubles += [item for item in site.troubles if item not in row.troubles]
        if site.lost:
            entry["lost"] += fresh
            return
        entry["sites"] += fresh
        entry["http3"] = entry["http3"] or quic
        if site.tls and site.certificate:
            for host in fresh or [""]:
                entry["certificates"][host] = site.certificate
        if site.to_https and not site.hosts:
            entry["all_https"] = True
            return
        if site.to_https and fresh:
            entry["redirects"] += fresh
            for row in rows:
                row.to = ["https"]
            return
        ready = []
        for place in site.places:
            target = place.target
            if site.closed:
                target = replace(target, closed=target.closed or site.closed)
            if site.only and not target.networks:
                target = replace(target, networks=site.only)
            try:
                name, where = self.service(target, (site.hosts or [target.name or "site"])[0])
            except Lost as exc:
                for row in rows:
                    row.troubles.append(exc.trouble)
                continue
            for row in rows:
                row.to += [item for item in where if item not in row.to]
                if target.closed:
                    row.troubles.append(Trouble("closed", target.closed, "" if place.path == "/" else place.path))
            ready.append((place, name))
        self._answers(site, entry, fresh, rows)
        self._rules(entry, ready, fresh, rows, default)

    @staticmethod
    def _answers(site: Site, entry: dict, fresh: list[str], rows: list[Row]) -> None:
        # Those of the server come first, then the closest path.
        for answer in sorted(site.answers, key=lambda item: (item.path is not None, not item.exact, -len(item.path or ""))):
            hosts = [host for host in answer.hosts or fresh if host in fresh]
            if not hosts and (site.hosts or not site.places):
                continue
            entry["answers"].append((answer, hosts, site.places))
            if not answer.test:
                where = re.search(r"redirect (?:location|scheme) (\S+)|status (\d+)", answer.line)
                for row in rows:
                    if (not answer.hosts or row.host in answer.hosts) and not row.to:
                        row.to = [re.sub(r"%\[pathq]$", "", (where and (where[1] or where[2]) or "403").strip('"'))]

    @staticmethod
    def _rules(entry: dict, ready: list[tuple[Place, str]], fresh: list[str], rows: list[Row], default: bool) -> None:
        # nginx takes the longest path that fits, the manager the first in the list.
        ready.sort(key=lambda item: (not item[0].exact, -len(item[0].path)))
        for host in fresh:
            for place, name in ready:
                if place.path == "/" and not place.exact:
                    entry["rules"].append({"rule_type": "host", "match_value": host, "match_host": "", "backend_name": name})
                elif host.startswith("*."):
                    for row in rows:
                        row.troubles.append(Trouble("changed", "wildcard_path", place.path))
                else:
                    entry["rules"].append({
                        "rule_type": "path" if place.exact else "path_prefix", "match_value": place.path, "match_host": host,
                        "backend_name": name,
                    })
        if default and entry["default_backend_name"] is None:
            whole = next((name for place, name in ready if place.path == "/" and not place.exact), None)
            entry["default_backend_name"] = whole
            entry["strangers"] = [
                {"rule_type": "path" if place.exact else "path_prefix", "match_value": place.path, "match_host": "", "backend_name": name}
                for place, name in ready if place.path != "/" or place.exact
            ]
            entry["default_certificate"] = fresh[0] if fresh else ""

    def stream(self, stream: Stream) -> None:
        mode = "udp" if stream.udp else "tcp"
        for address, port, _udp in self.around.ports(stream.listen, mode):
            row = self.row("", port, mode)
            row.troubles += stream.troubles
            if row.state == "lost":
                continue
            entry = self._entry(address, port, mode, False)
            if entry is None:
                row.troubles.append(Trouble("lost", "port", str(port)))
                continue
            for host, target in [*stream.names, ("", stream.default)]:
                if target is None:
                    continue
                row = self.row(host, port, mode)
                try:
                    name, where = self.service(target, host or f"{mode}-{port}", mode)
                except Lost as exc:
                    row.troubles.append(exc.trouble)
                    continue
                row.to += where
                if host:
                    entry["rules"].append({"rule_type": "sni", "match_value": host, "match_host": "", "backend_name": name})
                else:
                    entry["default_backend_name"] = name

    def result(self) -> dict:
        frontends = []
        for entry in self.frontends.values():
            rules = [rule for rule in entry["rules"] if not (rule["match_host"] or rule["match_value"]).startswith("*.")]
            rules += [rule for rule in entry["rules"] if rule not in rules]
            rules += entry.pop("strangers", [])
            for answer, hosts, places in entry.pop("answers"):
                # Several names with the same directives share a line; closer names keep their own.
                entry["extra"] += answer_lines(answer, hosts, entry["sites"], places)
            if (lost := [host for host in entry["lost"] if host not in entry["sites"]]) and entry["default_backend_name"]:
                # Otherwise somebody else's application would open under this name.
                entry["extra"] += answer_lines(Answer("http-request return status 503"), lost, entry["sites"], [])
            whole, everybody = entry["redirects"], entry["all_https"]
            plain = [host for host in entry["sites"] if host not in whole]
            if (whole or everybody) and not plain and not rules and entry["default_backend_name"] is None:
                entry["http_to_https"] = True
            elif whole or everybody:
                entry["extra"] += answer_lines(Answer("http-request redirect scheme https code 301"), [] if everybody else whole, plain, [])
            if not (rules or entry["default_backend_name"] or entry["extra"] or entry["http_to_https"]):
                continue
            entry["routing_rules"] = rules
            entry["extra_config"] = "\n".join(dict.fromkeys(entry["extra"]))
            entry["ssl_crt_list"] = entry["ssl_enabled"]
            frontends.append(entry)
        used = {rule["backend_name"] for entry in frontends for rule in entry["routing_rules"]}
        used |= {entry["default_backend_name"] for entry in frontends}
        return {
            "global": {}, "defaults": {}, "frontends": frontends, "warnings": [],
            "backends": [item for item in self.backends if item["name"] in used],
        }


def build(found: Found, around: Around) -> tuple[dict, list[Row]]:
    builder = Builder(around, found.first_for_strangers)
    for site in found.sites:
        builder.site(site)
    for stream in found.streams:
        builder.stream(stream)
    return builder.result(), list(builder.rows.values())



