"""Finds web applications in the local network, ready to be published."""

import concurrent.futures
import html
import http.client
import io
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time

from sqlalchemy.orm import Session

from . import models, sitecheck
from .routes import observability

PORTS = (
    80, 443, 81, 631, 1880, 2283, 3000, 3001, 3080, 4533, 5000, 5001, 5055, 5601, 5678, 6767, 7878,
    8000, 8006, 8007, 8080, 8081, 8083, 8086, 8088, 8090, 8096, 8112, 8123, 8181, 8200, 8384, 8443,
    8501, 8686, 8787, 8834, 8888, 8920, 8989, 9000, 9090, 9091, 9117, 9443, 9696, 10000, 19999, 32400,
)
MAX_ADDRESSES = 1024
LARGEST_PAGE, PAGE_SECONDS = 60_000, 5
_lock = threading.Lock()
state: dict = {"running": False, "network": "", "done": 0, "total": 0, "found": [], "finished": None}


def local_networks() -> list[str]:
    """Private networks this server belongs to, narrowed to a scannable size."""
    try:
        output = subprocess.run(
            ["ip", "-j", "-4", "addr", "show", "scope", "global"],
            capture_output=True, text=True, timeout=5, check=False,
        ).stdout
        interfaces = json.loads(output or "[]")
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    networks = []
    for interface in interfaces:
        if re.match(r"(docker|br-|veth|virbr)", interface.get("ifname", "")):
            continue
        for item in interface.get("addr_info", []):
            if "local" not in item:
                continue
            address = ipaddress.ip_interface(f"{item['local']}/{max(24, item['prefixlen'])}")
            if address.ip.is_private and address.network.num_addresses > 1:
                networks.append(str(address.network))
    return list(dict.fromkeys(networks))


def parse_network(value: str) -> ipaddress.IPv4Network:
    network = ipaddress.ip_network(value.strip(), strict=False)
    if network.version != 4 or not network.is_private or network.is_multicast or network.is_link_local:
        raise ValueError("Only private IPv4 networks such as 192.168.1.0/24 can be searched")
    if network.num_addresses > MAX_ADDRESSES:
        raise ValueError("This network is too large: use /22 or smaller")
    return network


class _Page(io.RawIOBase):
    """Reads an answer for a limited time, also from a device that sends a byte now and then."""

    def __init__(self, connection: socket.socket) -> None:
        self.connection, self.until = connection, time.monotonic() + PAGE_SECONDS

    def makefile(self, _mode: str) -> io.BufferedReader:
        return io.BufferedReader(self)

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        left = self.until - time.monotonic()
        if left <= 0:
            raise TimeoutError("timed out")
        self.connection.settimeout(min(left, 2))
        return self.connection.recv_into(buffer)


def _title(page: bytes) -> str:
    start = page.lower().find(b"<title")
    begin = page.find(b">", start) + 1
    end = page.lower().find(b"</title>", begin)
    if start < 0 or not begin or end < 0:
        return ""
    return " ".join(html.unescape(page[begin:end].decode("utf-8", "replace")).split())[:120]


def _is_open(target: tuple[str, int]) -> bool:
    if observability.closing.is_set():
        return False  # the service would have to wait for the whole queue
    try:
        with socket.create_connection(target, timeout=0.6):
            return True
    except OSError:
        return False


def identify(address: str, port: int) -> dict | None:
    """Ask for the front page; None when nothing there speaks HTTP."""
    for tls in ((True, False) if port in {443, 8443, 9443, 8006, 8007, 5001} else (False, True)):
        if observability.closing.is_set():
            return None
        connection = None
        try:
            connection = socket.create_connection((address, port), timeout=2)
            if tls:
                with sitecheck.deadline(connection, 4):
                    connection = sitecheck._tls_context().wrap_socket(connection)
            client = http.client.HTTPConnection(address, port)
            client.sock = connection
            client.request("GET", "/", headers={"User-Agent": sitecheck.USER_AGENT, "Accept": "text/html"})
            response, body = http.client.HTTPResponse(_Page(connection), method="GET"), b""
            response.begin()
            try:
                while len(body) < LARGEST_PAGE and (part := response.read1(LARGEST_PAGE)):
                    body += part
            except (OSError, http.client.HTTPException):
                pass  # the beginning is enough
        except (OSError, http.client.HTTPException, ValueError):
            continue
        finally:
            if connection is not None:
                connection.close()
        if response.status == 400 and not tls:
            continue  # a TLS port that got plain HTTP
        return {
            "address": address, "port": port, "scheme": "https" if tls else "http",
            "status": response.status, "title": _title(body),
            "server": (response.getheader("Server") or "")[:80],
        }
    return None


def _is_own(address: str) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind((address, 0))
        except OSError:
            return False
    return True


def _run(network: ipaddress.IPv4Network, known: dict[tuple[str, int], str], own_ports: set[int]) -> None:
    hosts = [str(host) for host in network.hosts()]
    own = {host for host in hosts if _is_own(host)}
    # The web server and the manager themselves are not applications to publish.
    targets = [(host, port) for host in hosts for port in PORTS if host not in own or port not in own_ports]
    state["total"] = len(targets)
    try:
        # One port after another would knock a single device too hard, so mix the hosts.
        targets.sort(key=lambda target: target[1])
        with concurrent.futures.ThreadPoolExecutor(max_workers=96) as pool:
            opened = []
            for target, answered in zip(targets, pool.map(_is_open, targets, chunksize=1)):
                state["done"] += 1
                if answered:
                    opened.append(pool.submit(identify, *target))
            for future in opened:
                item = future.result()
                if item:
                    item["published"] = known.get((item["address"], item["port"]))
                    state["found"].append(item)
        state["found"].sort(key=lambda item: (ipaddress.ip_address(item["address"]), item["port"]))
    finally:
        state.update(running=False, finished=time.time())


def start(db: Session, value: str) -> dict:
    network = parse_network(value)
    known = {
        (server.address, server.port): server.backend.name for server in db.query(models.Server)
    }
    own_ports = {port for (port,) in db.query(models.Frontend.bind_port).filter(
        models.Frontend.enabled.is_(True), models.Frontend.mode != "udp"
    )}
    stats = db.query(models.GlobalConfig).filter_by(key="stats_port").first()
    own_ports |= {int(os.environ.get("PORT", "8888")), int(stats.value) if stats else 8404}
    with _lock:
        if state["running"]:
            raise ValueError("A search is already running")
        state.update(running=True, network=str(network), done=0, total=0, found=[], finished=None)
    threading.Thread(target=_run, args=(network, known, own_ports), name="discovery", daemon=True).start()
    return state
