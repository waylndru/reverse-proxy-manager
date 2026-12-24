"""Access log messages of nginx and Caddy in the shape the rest of the manager uses."""

import json
import re
from collections import OrderedDict

from .. import rdp
from . import applied
from .health import addresses

NO_SERVER = "<NOSRV>"
MAX_DIALS = 5000
# Visitors choose these texts, and thousands of entries are kept.
LONGEST = {"host": 255, "ua": 300, "method": 32, "path": 300}


def server_name(backend: str, address: str) -> str:
    address = address.split(",")[-1].split(" : ")[-1].strip()
    if not address:
        return NO_SERVER
    if backend.startswith("rpm_"):
        return "passthrough_target" if backend.startswith("rpm_pt_tls_") else "portal"
    tables = applied.tables()
    identifier = next((row["id"] for row in tables.get("backends", []) if row["name"] == backend), None)
    host, _, port = address.rpartition(":")
    host = host.strip("[]")
    servers = [row for row in tables.get("servers", []) if row["backend_id"] == identifier and str(row["port"]) == port]
    # A server given by name is logged with its address.
    exact = next((row for row in servers if host in {row["address"].strip("[]"), *addresses(row["address"].strip("[]"))}), None)
    return (exact or (servers[0] if len(servers) == 1 else {"name": NO_SERVER}))["name"]


def _milliseconds(value: str) -> int:
    parts = re.findall(r"\d+(?:\.\d+)?", str(value or ""))
    return round(float(parts[-1]) * 1000) if parts else 0


def _entry(kind: str, ip: str, frontend: str, backend: str, address: str, **values) -> dict:
    values.update({field: values[field][:size] for field, size in LONGEST.items() if field in values})
    return {
        "type": kind, "ip": ip.removeprefix("::ffff:"), "fe": frontend, "tls": False,
        "be": backend or frontend, "srv": server_name(backend, address) if backend else NO_SERVER,
        "status": 0, "bytes": 0, "ms": 0, "wait": 0, "term": "", "host": "", "ua": "",
        "method": "" if kind == "http" else kind.upper(), "path": "", "http": "", **values,
    }


def _path(uri: str) -> str:
    if "://" in uri:
        uri = "/" + uri.split("://", 1)[1].partition("/")[2]
    return uri.partition("?")[0]


def http_version(protocol: str) -> str:
    """"HTTP/2.0" as "2", "HTTP/1.1" as "1.1"."""
    return protocol.partition("/")[2].removesuffix(".0") if protocol.startswith("HTTP/") else ""


def nginx(value: dict) -> dict | None:
    common = {
        "bytes": int(value["bytes"] or 0), "ms": _milliseconds(value["time"]), "wait": _milliseconds(value["wait"]),
        "tls": bool(value["tls"]),
    }
    if value["type"] != "http":
        if value["be"].startswith("rpm_tls_terminate_"):
            return None  # the decrypted half is logged as requests
        backend = "" if ":" in value["be"] else value["be"]
        return _entry(
            value["type"], value["ip"], value["fe"], backend, value["to"], **common, **{"in": int(value.get("in") or 0)}
        )
    status = int(value["status"] or 0)
    # 444 is nginx closing the connection without an answer.
    return _entry(
        "http", value["ip"], value["fe"], value["be"], value["to"], **common,
        http=http_version(value.get("http", "")), status=-1 if status in {444, 499} else status, host=value["host"].lower(), ua=value["ua"],
        method=value["method"], path=_path(value["path"]) if value["method"] else "<BADREQ>",
        term="PR--" if status == 444 else "",
    )


class Caddy:
    """Connections are described by several messages that share the address of the visitor."""

    def __init__(self) -> None:
        self._dials: OrderedDict[str, str] = OrderedDict()

    def parse(self, value: dict) -> dict | None:
        logger, message = value.get("logger", ""), value.get("msg", "")
        if logger.startswith("http.log.access"):
            return self._request(value)
        if message == "dial upstream":
            self._dials[value["remote"]] = value["upstream"]
            if len(self._dials) > MAX_DIALS:
                self._dials.popitem(last=False)
        elif message.endswith("connection stats"):
            return self._connection(value)
        return None

    @staticmethod
    def _request(value: dict) -> dict:
        request = value["request"]
        frontend = value["logger"].removeprefix("http.log.access.")
        status = int(value.get("status") or 0)
        # The headers are only there until the first configuration of this version is applied.
        agent = [value.get("ua") or ""] if "ua" in value else request.get("headers", {}).get("User-Agent") or [""]
        return _entry(
            "http", request["remote_ip"], frontend, value.get("be") or "", value.get("to") or "",
            tls="tls" in request, http=http_version(request.get("proto", "")), status=status or -1, bytes=int(value.get("size") or 0),
            ms=round(value.get("duration", 0) * 1000), wait=round(float(value.get("wait") or 0)),
            host=request["host"].lower(), ua=agent[0], method=request["method"], path=_path(request["uri"]),
            term="" if status else "PR--",
        )

    @staticmethod
    def _inside(tables: dict) -> set[int]:
        """Ports of RDP entries and the inner ones behind them."""
        entries = {row["id"]: row["bind_port"] for row in tables.get("frontends", []) if row.get("rdp") and row["enabled"]}
        return set(entries.values()) | {rdp.default_port(item) for item in entries} | {
            rdp.rule_port(rule["id"]) for rule in tables.get("routing_rules", []) if rule["frontend_id"] in entries
        }

    def _connection(self, value: dict) -> dict | None:
        upstream = self._dials.pop(value["remote"], "")
        udp = value.get("network") == "udp"
        local, _, port = value.get("local", "").rpartition(":")
        if upstream.endswith(f":{rdp.LISTEN[1]}") or port.isdigit() and int(port) in self._inside(applied.tables()):
            return None  # described by the RDP dispatcher
        if not port and not upstream:
            return None  # an ordinary site; its requests are logged one by one
        tables = applied.tables()
        frontend, backend = "", ""
        if port:
            rows = [
                row for row in tables.get("frontends", []) if str(row["bind_port"]) == port and row["enabled"] and (row["mode"] == "udp") == udp
            ]
            # Several entries may share a port on different addresses.
            row = next((row for row in rows if rdp.same_address(row.get("bind_address") or "", local.strip("[]"))), rows[0] if rows else {})
            frontend = row.get("name", port)
            names = {item["id"]: item["name"] for item in tables.get("backends", [])}
            used = [rule["backend_id"] for rule in tables.get("routing_rules", []) if rule["frontend_id"] == row.get("id")]
            used.append(row.get("default_backend_id"))
            backend = next((
                names[identifier] for identifier in used
                if identifier in names and server_name(names[identifier], upstream) != NO_SERVER
            ), "")
        else:
            host, _, number = upstream.rpartition(":")
            for route in tables.get("passthrough_routes", []):
                address = route["target_address"].strip("[]")
                if str(route["target_port"]) == number and host.strip("[]") in {address, *addresses(address)}:
                    backend = f"rpm_pt_tls_{route['id']}"
                    frontend = next(
                        (row["name"] for row in tables["frontends"] if row["id"] == route["frontend_id"]), ""
                    )
        return _entry(
            "udp" if udp else "tcp", value["remote"].rpartition(":")[0].strip("[]"), frontend, backend, upstream,
            bytes=int(value.get("written") or 0), **{"in": int(value.get("read") or 0)}, ms=round(value.get("duration", 0) * 1000),
        )


def computer(value: dict) -> dict:
    """An RDP session, described by our own dispatcher."""
    entry = _entry(
        "rdp", value["ip"], value["fe"], value["be"], "", tls=bool(value["host"]), host=value["host"],
        bytes=int(value["bytes"]), ms=int(value["ms"]), term=value["why"], ua=value["user"],
    )
    return {**entry, "srv": value["srv"], "in": int(value["in"])}


_caddy = Caddy()


def parse(line: str) -> dict | None:
    try:
        value = json.loads(line[line.index("{"):])
        if value.get("type") == "rdp":
            return computer(value)
        return _caddy.parse(value) if "logger" in value else nginx(value)
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return None
