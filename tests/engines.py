"""Runs one saved configuration on HAProxy, nginx and Caddy and compares the answers.

Only for a machine or container that is thrown away afterwards:
    RPM_DISPOSABLE=yes python tests/engines.py [DATA_DIR]
Without DATA_DIR a sample that uses every feature is created. HTTP/3 is compared too
when the package aioquic can be imported and the server supports it. The addresses of all
servers are taken over by small stand-ins on the loopback interface.
"""

import ctypes
import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if os.environ.get("RPM_DISPOSABLE") != "yes":
    raise SystemExit("This changes the network of the whole system; run it in a disposable container")
ROOT = Path(__file__).resolve().parent.parent
BASE = Path("/opt/reverse-proxy-manager")
os.chdir(BASE)
sys.path.insert(0, str(BASE))
sys.dont_write_bytecode = True

from app import accesslog, engines, models, passes, portal, protection, rdp, restore, sitecheck, topology  # noqa: E402
from app.engines import haproxy  # noqa: E402
from app.database import SessionLocal, init_db  # noqa: E402
from app.engines import caddy, nginx, plan  # noqa: E402

OUTSIDE = "10.99.0.5"
SEEN = ("host", "x-real-ip", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "remote-user",
        "authorization", "cookie", "x-test", "via")


def sh(*command: str, check: bool = True) -> str:
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if check and result.returncode:
        raise SystemExit(f"{' '.join(command)}\n{result.stdout}{result.stderr}")
    return result.stdout + result.stderr


# --- servers behind the proxy ------------------------------------------------

class Stand(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def answer(self) -> None:
        size = int(self.headers.get("Content-Length") or 0)
        digest = hashlib.sha256()
        while size > 0 and (chunk := self.rfile.read(min(size, 1 << 16))):
            digest.update(chunk)
            size -= len(chunk)
        if self.headers.get("Upgrade", "").lower() == "websocket":
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            key = self.headers.get("Sec-WebSocket-Key", "") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
            self.end_headers()
            while line := self.rfile.readline():
                self.wfile.write(b"echo " + line)
            self.close_connection = True
            return
        body = json.dumps({
            "server": "%s:%s" % self.server.server_address[:2], "method": self.command, "path": self.path,
            "sha": digest.hexdigest()[:12],
            "headers": {key.lower(): ", ".join(self.headers.get_all(key)) for key in self.headers.keys()},
            "padding": "x" * 3000,
        }).encode()
        self.send_response(int(self.headers.get("X-Want", "200")))
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Frame-Options", "ALLOWALL")
        self.send_header("X-Upstream", "yes")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = answer


class Line(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        if self.request.recv(1000):
            self.request.sendall(("%s:%s" % self.server.server_address[:2]).encode())


class Udp(socketserver.ThreadingUDPServer):
    allow_reuse_address = daemon_threads = True


class Packet(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, answer = self.request
        answer.sendto(("%s:%s got " % self.server.server_address[:2]).encode() + data, self.client_address)


class Computer(socketserver.BaseRequestHandler):
    """Remote Desktop up to the encrypted part, which then says who answered."""

    def handle(self) -> None:
        first = self.request.recv(1000)
        wanted, _user = rdp.read_request(first)
        address, port = self.server.server_address[:2]
        chosen = rdp.offer(rdp.TLS if port == OLD_COMPUTER else rdp.NLA_PLUS, wanted)
        if not chosen:
            self.request.sendall(bytes.fromhex("030000130ed000001234000300080005000000"))
            return
        self.request.sendall(rdp.answer(chosen, 0x1F))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain("/tmp/stand/combined.pem")
        with context.wrap_socket(self.request, server_side=True) as session:
            if session.recv(4) == b"much":
                for _ in range(BIG):
                    session.sendall(bytes(1 << 20))
            else:
                digest = hashlib.sha256(first).hexdigest()[:8]
                session.sendall(f"{address}:{port} chose {chosen} after {digest}".encode())


OLD_COMPUTER = 3398  # knows TLS only
BIG = 64  # megabytes


class Tcp(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True

    def handle_error(self, *_):
        pass


class Web(ThreadingHTTPServer):
    def handle_error(self, *_):
        pass


def serve(address: str, port: int, tls: bool, tcp: bool, certificate: str, udp: bool = False) -> None:
    if udp:
        threading.Thread(target=Udp((address, port), Packet).serve_forever, daemon=True).start()
        return
    if (address, port) in computers:
        threading.Thread(target=Tcp((address, port), Computer).serve_forever, daemon=True).start()
        return
    server = Tcp((address, port), Line) if tcp else Web((address, port), Stand)
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate)
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def unshare_network() -> None:
    # os.unshare exists since Python 3.12.
    if ctypes.CDLL(None, use_errno=True).unshare(0x40000000):
        raise OSError(ctypes.get_errno(), "unshare")


def other_side(addresses: dict) -> None:
    """The servers live in a network of their own, so they may use the ports of the proxy too."""
    unshare_network()
    task = f"/proc/{os.getpid()}/task/{threading.get_native_id()}/ns/net"
    sh("nsenter", f"--net=/proc/{os.getpid()}/ns/net", "ip", "link", "add", "near", "type", "veth",
       "peer", "name", "far", "netns", task)
    sh("ip", "address", "add", "169.254.9.2/30", "dev", "far")
    sh("ip", "link", "set", "far", "up")
    outside = ["nsenter", f"--net=/proc/{os.getpid()}/ns/net", "ip"]
    sh(*outside, "address", "add", "169.254.9.1/30", "dev", "near")
    sh(*outside, "link", "set", "near", "up")
    for address in {address for address, _port, _udp in addresses}:
        sh("ip", "address", "add", f"{address}/32", "dev", "far")
        sh(*outside, "route", "add", f"{address}/32", "dev", "near")
    for (address, port, udp), (tls, tcp) in addresses.items():
        serve(address, port, tls, tcp, "/tmp/stand/combined.pem", udp)
    ready.set()
    threading.Event().wait()


ready = threading.Event()
computers: set[tuple[str, int]] = set()  # servers that RDP entries lead to
companions: list[subprocess.Popen] = []  # the nginx that carries UDP for HAProxy


def make_certificate(path: Path, *names: str) -> None:
    path.mkdir(parents=True, exist_ok=True)
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
       "-days", "30", "-subj", f"/CN={names[0]}", "-addext",
       "subjectAltName=" + ",".join(f"DNS:{name}" for name in names),
       "-keyout", str(path / "key.pem"), "-out", str(path / "fullchain.pem"))
    combined = path / "combined.pem"
    combined.write_text((path / "fullchain.pem").read_text() + (path / "key.pem").read_text())


# --- sample ------------------------------------------------------------------

def sample(db) -> None:
    certs = BASE / "data" / "certs"
    rows = []
    for index, names in enumerate((("*.example.com", "example.com"), ("wiki.example.org",)), 1):
        make_certificate(certs / f"c{index}", *names)
        rows.append(models.Certificate(
            domain=names[0], san_domains=",".join(names[1:]), cert_type="custom",
            cert_path="", key_path="", combined_path=str(certs / f"c{index}" / "combined.pem"),
        ))
    db.add_all(rows)
    db.flush()
    group = models.CertificateSet(name="all", default_certificate_id=rows[0].id)
    db.add(group)
    db.flush()
    db.add_all(models.CertificateSetCertificate(certificate_set_id=group.id, certificate_id=row.id) for row in rows)

    def backend(name: str, servers: int = 1, port: int = 80, **values) -> models.Backend:
        item = models.Backend(**{"name": name, "mode": "http", "balance": "roundrobin", **values})
        number = db.query(models.Backend).count() + 1
        item.servers = [
            models.Server(name=f"s{index + 1}", address=f"10.50.{number}.{index + 1}", port=port,
                          weight=100, max_connections=0, check=True, enabled=True)
            for index in range(servers)
        ]
        db.add(item)
        db.flush()
        return item

    password = [{"username": "guest", "hash": protection.hash_password("Secret-1")}]
    services = {
        "app.example.com": backend("app", 2, forward_headers=True, security_headers=True, compression=True),
        "plain.example.com": backend("plain", balance="first", servers=2),
        "sticky.example.com": backend("sticky", 2, sticky_sessions=True),
        "lan.example.com": backend("lan", allow_networks="10.99.0.0/16"),
        "door.example.com": backend("door", auth_users_json=json.dumps(password)),
        "closed.example.com": backend("closed", maintenance=True, maintenance_message='Back "soon" for $5'),
        "limited.example.com": backend("limited", rate_limit=5),
        "sso.example.com": backend("sso", sso=True, sso_users="anna", sso_open_paths="/public"),
        "tls.example.com": backend("tls", port=443, ssl_to_backend=True),
        "extra.example.com": backend("extra", extra_config=(
            "option forwardfor\nhttp-request set-header X-Real-IP %[src]\nhttp-request set-header X-Test 'a $1 b'\n"
            "http-response set-header X-Upstream changed\ntimeout server 10m"
        )),
        "folder.example.com": backend("folder", extra_config=r"http-request replace-path '^/fol\.der/(.*)' '/in/\1'"),
        "page.example.com": backend("page", servers=0, extra_config=(
            'http-request return status 200 content-type "text/html; charset=utf-8" string "<p>Hello {there}</p>"'
        )),
        "wiki.example.org": backend("wiki"),
    }
    api, exact, fallback = backend("api"), backend("exact"), backend("fallback")
    main = models.Frontend(
        name="https", bind_address="*", bind_port=443, mode="http", ssl_enabled=True, ssl_crt_list=True,
        certificate_set_id=group.id, ssl_strict_sni=True, http3=True, default_backend_id=fallback.id, extra_config=(
            "acl office src 10.99.0.0/16\nacl admin path_beg /admin\n"
            "http-request deny if admin !office\n"
            "http-request redirect location https://app.example.com/new code 302 if { path /old }"
        ),
    )
    web = models.Frontend(name="http", bind_address="*", bind_port=80, mode="http", http_to_https=True)
    inside = models.Frontend(name="inside", bind_address="*", bind_port=8000, mode="http", default_backend_id=fallback.id)
    desk, spare = backend("desk", port=3389, mode="tcp"), backend("spare", 2, port=3389, mode="tcp", balance="leastconn")
    guarded = backend("guarded", port=3389, mode="tcp", allow_networks="10.99.0.0/16")
    rdp = models.Frontend(
        name="rdp", bind_address="*", bind_port=3389, mode="tcp", ssl_enabled=True, ssl_cert_id=rows[0].id,
        default_backend_id=spare.id,
    )
    raw = models.Frontend(name="raw", bind_address="*", bind_port=3390, mode="tcp", default_backend_id=desk.id)
    sni = models.Frontend(name="sni", bind_address="*", bind_port=3391, mode="tcp")
    names = backend("names", 2, port=53, mode="udp", udp_timeout=5)
    tunnel = backend("tunnel", port=51820, mode="udp", balance="source", allow_networks="10.99.0.0/16")
    dns = models.Frontend(name="dns", bind_address="*", bind_port=5353, mode="udp", default_backend_id=names.id)
    # The same port number as the TCP entry above.
    vpn = models.Frontend(name="vpn", bind_address="*", bind_port=3390, mode="udp", default_backend_id=tunnel.id)
    pc, farm = backend("pc", port=3389, mode="tcp"), backend("farm", 2, port=3389, mode="tcp", balance="leastconn")
    vault = backend("vault", port=3389, mode="tcp", allow_networks="10.99.0.0/16")
    old = backend("old", port=OLD_COMPUTER, mode="tcp")
    computers_only = models.Frontend(name="desktops", bind_address="*", bind_port=3395, mode="tcp", rdp=True)
    with_default = models.Frontend(
        name="desktops-too", bind_address="*", bind_port=3396, mode="tcp", rdp=True, default_backend_id=pc.id,
    )
    db.add_all([main, web, inside, rdp, raw, sni, dns, vpn, computers_only, with_default])
    db.flush()
    rules = [
        (main, "path_prefix", "/api", api, "app.example.com"), (main, "path", "/Exact", exact, ""),
        *((main, "host", host, item, "") for host, item in services.items()),
        (inside, "host", "app.example.com", services["app.example.com"], ""),
        (rdp, "sni", "desk.example.com", desk, ""), (rdp, "sni", "guarded.example.com", guarded, ""),
    ]
    tls_echo = backend("tls-echo", port=8443, mode="tcp")
    rules.append((sni, "sni", "echo.example.com", tls_echo, ""))
    rules += [
        (computers_only, "sni", f"{item.name}.example.com", item, "") for item in (pc, farm, vault, old)
    ] + [(with_default, "sni", "farm.example.com", farm, "")]
    db.add_all(
        models.RoutingRule(frontend_id=item.id, rule_type=kind, match_value=value, backend_id=target.id,
                           match_host=host, priority=index * 10)
        for index, (item, kind, value, target, host) in enumerate(rules)
    )
    db.add(models.PassthroughRoute(
        name="mail", frontend_id=main.id, domains_json=json.dumps(["mail.example.com", "*.mail.example.com"]),
        target_address="10.60.0.1", target_port=443, health_check=True, forward_acme=True, acme_port=80, enabled=True,
    ))
    for key, value in {"portal_host": "in.example.com", "portal_domain": "example.com"}.items():
        db.add(models.GlobalConfig(key=key, value=value))
    db.add(models.PortalUser(username="anna", display_name="Anna", password_hash="x", is_active=True, created_at=portal.auth.utcnow()))
    db.add(models.PortalUser(username="bob", display_name="Bob", password_hash="x", is_active=True, created_at=portal.auth.utcnow()))
    db.commit()


# --- requests ----------------------------------------------------------------

def connect(port: int, sni: str | None, source: str = "127.0.0.1", alpn: list[str] | None = None) -> socket.socket:
    connection = socket.create_connection(("127.0.0.1", port), 5, (source, 0))
    if sni is None:
        return connection
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    if alpn:
        context.set_alpn_protocols(alpn)
    return context.wrap_socket(connection, server_hostname=sni or None)


def certificate(port: int, sni: str) -> str:
    try:
        with connect(port, sni, OUTSIDE) as connection:
            return hashlib.sha256(connection.getpeercert(binary_form=True)).hexdigest()[:12]
    except OSError:
        return "refused"


def ask(port: int, host: str, path: str = "/", *, tls: bool = True, sni: str | None = None, source: str = "127.0.0.1",
        method: str = "GET", headers: dict | None = None, body: bytes | None = None, keep: tuple = ()) -> dict:
    try:
        client = http.client.HTTPConnection(host, port, timeout=8)
        client.sock = connect(port, (sni or host) if tls else None, source)
        client.request(method, path, body, {"Host": host, **(headers or {})})
        response = client.getresponse()
        data = response.read()
    except (OSError, http.client.HTTPException) as exc:
        return {"refused": True, "why": type(exc).__name__}
    result: dict = {"status": response.status}
    for name in ("Location", "WWW-Authenticate", "Content-Encoding", "Retry-After", *keep):
        if response.getheader(name):
            result[name.lower()] = response.getheader(name)
    if response.getheader("X-Upstream"):
        result["upstream"] = response.getheader("X-Upstream")
    try:
        if response.getheader("Content-Encoding") == "gzip":
            import gzip
            data = gzip.decompress(data)
        value = json.loads(data)
        result |= {key: value[key] for key in ("server", "method", "path", "sha")}
        result["seen"] = {name: value["headers"][name] for name in SEEN if name in value["headers"]}
    except (ValueError, KeyError, TypeError):
        if response.status in (200, 503) and response.getheader("Content-Type", "").startswith("text/html"):
            result["page"] = hashlib.sha256(data).hexdigest()[:12] if b"rpm" not in data else ""
    return result


def upload(port: int, host: str, tls: bool) -> bool | None:
    """Whether a large file arrives whole; None where not even one byte gets to a server."""
    body = os.urandom(3_000_000)
    if not ask(port, host, "/upload", tls=tls, method="POST", body=b"x").get("sha"):
        return None  # sent to HTTPS, or a visitor has to sign in first
    answer = ask(port, host, "/upload", tls=tls, method="POST", body=body)
    return answer.get("sha") == hashlib.sha256(body).hexdigest()[:12]


def talk(port: int, sni: str | None, source: str = "127.0.0.1") -> str:
    try:
        with connect(port, sni, source) as connection:
            connection.sendall(b"hello\n")
            connection.settimeout(8)
            return connection.recv(1000).decode() or "closed"
    except OSError:
        return "closed"


def desktop(port: int, name: str | None, source: str, wanted: int = rdp.EVERYTHING, say: bytes = b"who?") -> str:
    """What a Remote Desktop client gets; the first packet has to arrive unchanged."""
    first = rdp.request(wanted)
    first = first[:3] + bytes([len(first) + 24, first[4] + 24]) + first[5:11] + b"Cookie: mstshash=owner\r\n" + first[11:]
    try:
        with socket.create_connection(("127.0.0.1", port), 5, (source, 0)) as plain:
            plain.settimeout(12)
            plain.sendall(first[:9])
            time.sleep(0.01)
            plain.sendall(first[9:])
            found = rdp.read_answer(plain.recv(100))
            if not found:
                return "refused in clear"
            context = ssl.create_default_context()
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            with context.wrap_socket(plain, server_hostname=name) as session:
                session.sendall(say)
                if say == b"much":
                    size, buffer = 0, bytearray(1 << 18)
                    while got := session.recv_into(buffer):
                        size += got
                    return f"{size >> 20} MB"
                answer = session.recv(1000).decode()
                ours = f"chose {found[0]} after {hashlib.sha256(first).hexdigest()[:8]}"
                return answer.partition(" ")[0] if answer.endswith(ours) else f"wrong: {answer}, {ours}"
    except OSError:
        return "refused"


def desktops(frontend) -> dict:
    result, port = {}, frontend.bind_port
    names = [rule.match_value for rule in frontend.routing_rules]
    for name in [*names, "unknown.example.com", None]:
        for source in ("127.0.0.1", OUTSIDE):
            for wanted in (rdp.EVERYTHING, rdp.NLA | rdp.TLS, rdp.TLS, 0):
                # Computers of different kinds behind one port are told apart after the first attempt.
                desktop(port, name, source, wanted)
                result[f"rdp {port} {name} from {source} wants {wanted}"] = desktop(port, name, source, wanted)
    if names:
        desktop(port, names[0], OUTSIDE)
        started = time.monotonic()
        result[f"rdp {port} much"] = desktop(port, names[0], OUTSIDE, say=b"much")
        if result[f"rdp {port} much"] == f"{BIG} MB":
            print(f"   {BIG / (time.monotonic() - started):.0f} MB/s through {frontend.name}")
    return result


def packets(port: int, source: str) -> str:
    """Three packets of one client; each must be answered, by the same server."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(1.5)
        client.bind((source, 0))
        client.connect((source, port))
        answers = []
        try:
            for index in range(3):
                client.send(b"packet %d" % index)
                answers.append(client.recv(1000).decode())
        except OSError:
            return f"silence after {len(answers)}"
    servers = {answer.partition(" ")[0] for answer in answers}
    ours = all(answer.endswith(f"got packet {index}") for index, answer in enumerate(answers))
    return f"{servers.pop()} answers" if ours and len(servers) == 1 else str(answers)


def ask3(port: int, host: str, path: str, method: str = "GET", body: bytes = b"") -> dict:
    """The same as ask(), over HTTP/3."""
    import asyncio

    from aioquic.asyncio.client import connect as quic
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration

    class Client(QuicConnectionProtocol):
        def __init__(self, *arguments, **options):
            super().__init__(*arguments, **options)
            self.http, self.answer, self.data = H3Connection(self._quic), {}, b""
            self.done = asyncio.get_running_loop().create_future()

        def quic_event_received(self, event):
            for item in self.http.handle_event(event):
                if isinstance(item, HeadersReceived):
                    self.answer |= {name.decode(): value.decode() for name, value in item.headers}
                elif isinstance(item, DataReceived):
                    self.data += item.data
                if getattr(item, "stream_ended", False) and not self.done.done():
                    self.done.set_result(True)

    async def run() -> tuple[dict, bytes]:
        options = QuicConfiguration(
            is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name=host,
        )
        async with quic("127.0.0.1", port, configuration=options, create_protocol=Client) as client:
            stream = client._quic.get_next_available_stream_id()
            authority = host if port == 443 else f"{host}:{port}"
            client.http.send_headers(stream, [
                (b":method", method.encode()), (b":scheme", b"https"), (b":authority", authority.encode()),
                (b":path", path.encode()), *([(b"content-length", str(len(body)).encode())] if body else []),
            ], end_stream=not body)
            if body:
                client.http.send_data(stream, body, end_stream=True)
            client.transmit()
            await asyncio.wait_for(client.done, 15)
            return client.answer, client.data

    try:
        answer, data = asyncio.run(asyncio.wait_for(run(), 20))
    except (OSError, TimeoutError) as exc:
        return {"refused": True, "why": type(exc).__name__}
    result: dict = {"status": int(answer[":status"]), "alt-svc": answer.get("alt-svc", "")}
    try:
        value = json.loads(data)
        result |= {key: value[key] for key in ("server", "method", "path", "sha")}
        result["seen"] = {name: value["headers"][name] for name in SEEN if name in value["headers"]}
    except (ValueError, KeyError, TypeError):
        pass
    return result


def http3(engine: str, port: int, hosts: list[str]) -> dict:
    """Every site has to answer over HTTP/3 as it does over HTTP/2."""
    try:
        import aioquic  # noqa: F401
    except ImportError:
        print(f"   {engine}: HTTP/3 not compared, the package aioquic is missing")
        return {}
    if not engines.supports_http3(engine):
        print(f"   {engine}: HTTP/3 not compared, this version does not have it")
        return {}
    result, compared = {}, ("status", "server", "path", "seen")
    for host in hosts:
        for path in ("/", "/a/b?q=1"):
            new, old = ask3(port, host, path), ask(port, host, path, keep=("Alt-Svc",))
            same = {key: tidy(new.get(key)) for key in compared} == {key: tidy(old.get(key)) for key in compared}
            same = same and f'h3=":{port}"' in old.get("alt-svc", "")
            if not same:
                result[f"h3 {host}{path}"] = {"h3": new, "h2": old}
    body = os.urandom(300_000)
    digest = ask3(port, "app.example.com", "/up", "POST", body).get("sha")
    if "app.example.com" in hosts and digest != hashlib.sha256(body).hexdigest()[:12]:
        result["h3 upload"] = digest
    print(f"   {engine}: {2 * len(hosts)} answers compared over HTTP/3")
    return result


def websocket(port: int, host: str, headers: dict | None = None) -> str:
    try:
        with connect(port, host) as connection:
            extra = "".join(f"{name}: {value}\r\n" for name, value in (headers or {}).items())
            connection.sendall((
                f"GET /ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{extra}\r\n"
            ).encode())
            stream = connection.makefile("rb")
            first = stream.readline().split()[1].decode()
            while stream.readline().strip():
                pass
            if first == "101":
                connection.sendall(b"one\n")
                return first + " " + stream.readline().decode().strip()
            return first
    except (OSError, IndexError) as exc:
        return type(exc).__name__


def raw(lines: list[str], sni: str = "sso.example.com", source: str = "127.0.0.1", more: str = "") -> str:
    """Sends a request exactly as written and tells which server saw it, and as whom."""
    message = "\r\n".join(lines) + "\r\n\r\n" + more
    data = b""
    try:
        with connect(443, sni, source) as line:
            line.settimeout(4)
            line.sendall(message.encode("latin-1"))
            while chunk := line.recv(65536):
                data += chunk
    except OSError:
        pass
    reached = []
    for part in re.findall(rb'\{"server".*?"padding"', data):
        value = json.loads(part.rpartition(b",")[0] + b"}")
        names = {key: item for key, item in value["headers"].items() if key.replace("_", "-") in {"remote-user", "x-real-ip"} and item != "127.0.0.1"}
        names |= {key: item for key, item in value["headers"].items() if item == "root"}  # claimed by the visitor
        if passes.COOKIE in value["headers"].get("cookie", ""):
            names["cookie"] = passes.COOKIE  # whoever has it could sign in as the visitor
        reached.append(f"{value['server']} {value['path']} {names or ''}".strip())
    return " + ".join(reached) or "kept out"


def attacks(pass_cookie: str, other_cookie: str) -> dict:
    """What a stranger or a visitor may try. Only the servers behind the proxy matter here, not the wording of the refusal."""
    host, end = "Host: sso.example.com", "Connection: close"
    tries = {f"path {path}": [f"GET {path} HTTP/1.1", host, end] for path in (
        "/public/ok", "/public/../x", "/public/%2e%2e/x", "/public%2f..%2fx", "/public/..;/x", "/public/.%2E/x", "/public//../x",
        "//x", "/./x", "/public\\..\\x", "/public/%5c../x", "/x?/public/", "/x#/public/", "/x;/public/", "/%70ublic/x", "/public/%252e%252e/x",
        "https://sso.example.com/x", "https://sso.example.com/public/../x", "https://plain.example.com/x", "http://sso.example.com/public/ok",
    )}
    for name, value in {
        "upper case": "SSO.EXAMPLE.COM", "dot": "sso.example.com.", "port": "sso.example.com:443", "other port": "sso.example.com:8443",
        "blank": " sso.example.com ", "user": "plain.example.com@sso.example.com", "list": "plain.example.com, sso.example.com",
    }.items():
        tries[f"host {name}"] = ["GET /x HTTP/1.1", f"Host: {value}", end]
    address = ["X-Real-IP: 6.6.6.6", "X_Real_IP: 6.6.6.6", "x_real-ip: 6.6.6.6", "X-Real_IP: 6.6.6.6"]
    spoof = ["Remote-User: root", "REMOTE-USER: root", "Remote_User: root", "remote_user: root", "Remote-User : root"]
    claims = ["Remote-Groups: root", "remote_email: root", "X-Forwarded-User: root", "X-Auth-Request_Groups: root"]
    tries |= {
        "two hosts": ["GET /x HTTP/1.1", "Host: plain.example.com", host, end],
        "two hosts turned": ["GET /x HTTP/1.1", host, "Host: plain.example.com", end],
        "address and host differ": ["GET https://sso.example.com/x HTTP/1.1", "Host: plain.example.com", end],
        "old protocol": ["GET /x HTTP/1.0", host], "old protocol without host": ["GET /x HTTP/1.0"],
        "forwarded host": ["GET /x HTTP/1.1", host, "X-Forwarded-Host: plain.example.com", "X-Original-URL: /public/", "X-Rewrite-URL: /public/", end],
        "manager's own headers": [
            "GET /x HTTP/1.1", host, "X-Rpm-Uri: /public/", "X-Rpm-Host: plain.example.com", "X-Rpm-Service: 1", "X-Rpm-User: anna", "X-Rpm-Method: GET", end,
        ],
        **{
            f"passes to another service {number}": ["GET /x HTTP/1.1", f"Host: {name}.example.com", *(f"Cookie: {line}" for line in lines), end]
            for number, (name, lines) in enumerate((name, lines) for name in ("app", "plain") for lines in (
                (f"{pass_cookie}; {other_cookie}",), (f"{other_cookie}; a=1; {pass_cookie}; b=2",), (pass_cookie, other_cookie),
                (f"{pass_cookie}; {pass_cookie}; {pass_cookie}",), (f'a="x; {pass_cookie}"',), (f"a=1;{pass_cookie};{other_cookie}",),
            ))
        },
        **{f"rule {path}": [f"GET {path} HTTP/1.1", "Host: app.example.com", end] for path in (
            "/%61pi/x", "//api/x", "/x/../api/x", "/x/%2e%2e/API/x", "/./api/x", "/api%2fx", "/%2561pi/../api/x", "/%41PI/x", "/%zz/../api/x", "/%61pi/x" + "%" * 5600,
        )},
        **{f"moved into {path}": [f"GET {path} HTTP/1.1", "Host: folder.example.com", end] for path in (
            "/fol.der/a/b?c=/fol.der/", "/fol.der/", "/folxder/a", "/x/fol.der/a",
        )},
        "two passes": ["GET /x HTTP/1.1", host, f"Cookie: {other_cookie}; {pass_cookie}", end],
        "two passes turned": ["GET /x HTTP/1.1", host, f"Cookie: {pass_cookie}; {other_cookie}", end],
        "two cookie lines": ["GET /x HTTP/1.1", host, f"Cookie: {other_cookie}", f"Cookie: {pass_cookie}", end],
        "open path as root": ["GET /public/ok HTTP/1.1", host, *spoof[:4], end],
        "signed in as root": ["GET /x HTTP/1.1", host, f"Cookie: {pass_cookie}", *spoof[:4], *claims, end],
        "header with a blank": ["GET /x HTTP/1.1", host, f"Cookie: {pass_cookie}", spoof[4], end],
        "name dropped on the way": ["GET /x HTTP/1.1", host, f"Cookie: {pass_cookie}", "Remote-User: root", "Connection: close, Remote-User"],
        "address made up": ["GET /x HTTP/1.1", "Host: app.example.com", *address, end],
        "second request after an open one": ["GET /public/ok HTTP/1.1", host, "", "GET /x HTTP/1.1", host, end],
        "local address claimed": ["GET /x HTTP/1.1", "Host: lan.example.com", "X-Forwarded-For: 10.99.0.5", "X-Real-IP: 10.99.0.5", "Forwarded: for=10.99.0.5", end],
        "admin address claimed": ["GET /admin/x HTTP/1.1", "Host: app.example.com", "X-Forwarded-For: 10.99.0.5", end],
        "admin by another way": ["GET //admin/x HTTP/1.1", "Host: app.example.com", end],
        "no password": ["GET /x HTTP/1.1", "Host: door.example.com", "Authorization: Basic Og==", end],
        "password twice": ["GET /x HTTP/1.1", "Host: door.example.com", "Authorization: Basic Og==", "Authorization: Basic Z3Vlc3Q6U2VjcmV0LTE=", end],
        "closed service": ["GET //x HTTP/1.1", "Host: closed.example.com", end],
    }
    hidden = "GET /x HTTP/1.1\r\nHost: sso.example.com\r\nConnection: close\r\n\r\n"
    result = {f"attack: {name}": raw(lines) for name, lines in tries.items()}
    result["attack: smuggled by length"] = raw(
        ["POST /public/ok HTTP/1.1", host, f"Content-Length: {len(hidden) + 5}", "Transfer-Encoding: chunked"], more="0\r\n\r\n" + hidden)
    result["attack: smuggled by encoding"] = raw(
        ["POST /public/ok HTTP/1.1", host, "Content-Length: 4", "Transfer-Encoding: xchunked", "Transfer-Encoding : chunked"], more="0\r\n\r\n" + hidden)
    result["attack: name of an open service, encrypted for another"] = raw(["GET /x HTTP/1.1", host, end], sni="plain.example.com")
    ordinary = raw(["GET /x HTTP/1.1", "Host: app.example.com", end]).split(":")[0].rpartition(".")[0]
    # Servers read odd requests differently; what counts is that nobody gets where they must not be.
    closed = {
        raw([f"GET {path} HTTP/1.1", f"Host: {name}.example.com", *more, end], source=OUTSIDE).split(":")[0]
        for name, path, more in (
            ("sso", "/public/ok", ()), ("lan", "/x", ()), ("door", "/x", ("Authorization: Basic Z3Vlc3Q6U2VjcmV0LTE=",)),
        )
    }
    open_paths = ("/public/ok", "http://sso.example.com/public/ok", "/public/%252e%252e/x")
    through = {}
    for name, reached in result.items():
        for one in reached.split(" + "):
            server, _, rest = one.partition(" ")
            path, _, names = rest.partition(" ")
            signed_in = pass_cookie in "".join(tries.get(name.removeprefix("attack: "), []))
            misled = name.startswith("attack: rule ") and server.startswith(f"{ordinary}.")
            if misled or re.search(rf"root|6\.6\.6\.6|{passes.COOKIE}", names) or server.split(":")[0] in closed and path not in open_paths and not signed_in:
                through[name] = reached
    return {"closed services": len(closed), "attacks": len(result), "attacks that got through": through}


def battery(engine: str, db, own_sample: bool, pass_cookie: str, other_cookie: str) -> dict:
    result: dict = {}
    for frontend in db.query(models.Frontend).filter_by(enabled=True):
        tls, port = bool(frontend.ssl_enabled), frontend.bind_port
        if frontend.mode == "udp":
            for source in ("127.0.0.1", OUTSIDE):
                result[f"udp {port} from {source}"] = packets(port, source)
            continue
        if frontend.rdp:
            result |= desktops(frontend)
            continue
        if frontend.mode == "tcp":
            names = [rule.match_value for rule in frontend.routing_rules]
            for name in [*names, "unknown.example.com"]:
                encrypted = name if tls or names else None
                for source in ("127.0.0.1", OUTSIDE):
                    result[f"tcp {port} {name} from {source}"] = talk(port, encrypted, source)
                if encrypted:
                    result[f"tcp {port} {name} certificate"] = certificate(port, name)
            continue
        hosts = {item["host"] for item in sitecheck.targets(db) if item["port"] == port}
        certificates = topology.frontend_certificates(frontend)[0] if tls else []
        names = [certificate.domain.replace("*", "nobody") for certificate in certificates]
        for host in sorted({*hosts, *names, "unknown.example.net"}):
            for path in ("/", "/a/b?q=1&to=https://x", "/.well-known/acme-challenge/token"):
                result[f"{port} {host}{path}"] = ask(port, host, path, tls=tls)
            if tls:
                result[f"{port} {host} certificate"] = certificate(port, host)
            result[f"{port} {host} HEAD"] = ask(port, host, tls=tls, method="HEAD")
        host = sorted(hosts)[0] if hosts else "x.example.com"
        result[f"{port} upload arrives"] = upload(port, host, tls)
        for route in db.query(models.PassthroughRoute).filter_by(frontend_id=frontend.id, enabled=True):
            own = next((name for name in names if name), host)
            result[f"{port} other name on an open connection"] = ask(port, route.domains[0], tls=tls, sni=own)
        if frontend.http3 and tls:
            # Whole names that belong to another server are refused here, and browsers start again.
            passed = {name for route in db.query(models.PassthroughRoute).filter_by(enabled=True) for name in route.domains}
            result |= http3(engine, port, sorted(hosts - passed - {"limited.example.com"}))
        for host in sorted(hosts):
            result[f"{port} {host} websocket"] = websocket(port, host) if tls else ""
    if not own_sample:
        return result
    sign_in = {"Cookie": f"a=1; {pass_cookie}; b=2"}
    html = {"Accept": "text/html,*/*"}
    basic = {"Authorization": "Basic " + base64.b64encode(b"guest:Secret-1").decode()}
    wrong = {"Authorization": "Basic " + base64.b64encode(b"guest:wrong").decode()}
    result |= {
        "path rule": ask(443, "app.example.com", "/API/x"), "path rule ends": ask(443, "app.example.com", "/ap"),
        "exact path": ask(443, "nobody.example.com", "/exact"), "exact path only": ask(443, "nobody.example.com", "/exact/"),
        "gzip": ask(443, "app.example.com", headers={"Accept-Encoding": "gzip"}),
        "security headers": ask(443, "app.example.com", keep=("Strict-Transport-Security", "X-Frame-Options", "Referrer-Policy")),
        "untouched header": ask(443, "plain.example.com", headers={"X-Forwarded-For": "1.2.3.4"}, keep=("X-Frame-Options",)),
        "forwarded twice": ask(443, "app.example.com", headers={"X-Forwarded-For": "1.2.3.4"}),
        "lan inside": ask(443, "lan.example.com", source=OUTSIDE), "lan outside": ask(443, "lan.example.com"),
        "password": ask(443, "door.example.com", headers=basic), "wrong password": ask(443, "door.example.com", headers=wrong),
        "password websocket": websocket(443, "door.example.com", basic),
        "sign-in asks": ask(443, "sso.example.com", "/x?y=1&z=ы".replace("ы", "%D1%8B"), headers=html),
        "sign-in for scripts": ask(443, "sso.example.com"), "signed in": ask(443, "sso.example.com", "/x", headers=sign_in),
        "signed in, spoofed": ask(443, "sso.example.com", headers={**sign_in, "Remote-User": "root"}),
        "not anna": ask(443, "sso.example.com", headers={"Cookie": other_cookie}),
        "forged pass": ask(443, "sso.example.com", headers={"Cookie": "rpm_pass=a.eyJzaWQiOiJ4In0.b"}),
        "open path": ask(443, "sso.example.com", "/public/x", headers={"Remote-User": "root"}),
        "odd open path": ask(443, "sso.example.com", "/public/../x"),
        "signed in websocket": websocket(443, "sso.example.com", sign_in), "sign-in websocket": websocket(443, "sso.example.com"),
        "pass is hidden": ask(443, "plain.example.com", headers=sign_in),
        "only the pass": ask(443, "plain.example.com", headers={"Cookie": pass_cookie}),
        "admin outside": ask(443, "app.example.com", "/admin/x"), "admin inside": ask(443, "app.example.com", "/admin/x", source=OUTSIDE),
        "old address": ask(443, "nobody.example.com", "/old"),
        "portal page": ask(443, "in.example.com")["status"], "portal check hidden": ask(443, "in.example.com", "/check"),
        "upstream error kept": ask(443, "plain.example.com", headers={"X-Want": "401"}),
        "limit": {ask(443, "limited.example.com").get("status") for _ in range(12)} == {200, 429},
        "wildcard passthrough": ask(443, "a.mail.example.com"),
    }
    result |= attacks(pass_cookie, other_cookie)
    return result


# --- engines -----------------------------------------------------------------

def start(engine: str, db) -> tuple[subprocess.Popen, str]:
    if engine == "haproxy":
        text, path = haproxy.generate_config(db), "/tmp/haproxy.cfg"
        command = ["haproxy", "-db", "-f", path]
        if companion := haproxy.companion_config(text):
            module = Path("/usr/lib/nginx/modules/ngx_stream_module.so")
            active = engines.activate("udp", companion, [], set())
            Path("/tmp/udp.conf").write_text((f"load_module {module};\n" if module.exists() else "") + active)
            companions.append(subprocess.Popen(["nginx", "-c", "/tmp/udp.conf", "-g", "daemon off;"]))
    elif engine == "nginx":
        built = plan.build(db, "nginx")
        text, path = nginx.generate(built), "/tmp/nginx.conf"
        module = Path("/usr/lib/nginx/modules/ngx_stream_module.so")
        text = (f"load_module {module};\n" if module.exists() else "") + text
        command = ["nginx", "-c", path, "-g", "daemon off;"]
    else:
        text, path = caddy.generate(plan.build(db, "caddy")), "/tmp/caddy.json"
        for row in db.query(models.Certificate).filter(models.Certificate.combined_path != ""):
            target = Path(caddy.CERTIFICATES) / f"{caddy.certificate_name(row)}.pem"
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(row.combined_path, target)
        command = [caddy.BINARY, "run", "--config", path]
    Path(path).write_text(text)
    log = open(f"/tmp/{engine}.log", "w")  # noqa: SIM115
    process = subprocess.Popen(command, stdout=log, stderr=log, env={**os.environ, "HOME": "/tmp"})
    ports = [row.bind_port for row in db.query(models.Frontend).filter_by(enabled=True) if row.mode != "udp"]
    deadline, problem = time.monotonic() + 15, ""
    while time.monotonic() < deadline and process.poll() is None:
        try:
            for port in ports:
                socket.create_connection(("127.0.0.1", port), 1).close()
            time.sleep(0.5)
            return process, text
        except OSError as exc:
            problem = f"port {port}: {exc}"
            time.sleep(0.1)
    raise SystemExit(f"{engine} did not start: {problem}\n" + Path(log.name).read_text()[-3000:])


# Differences that are known and harmless. HAProxy adds a second line for the visitor,
# the others append to the one that is there: applications read both the same way.
def tidy(value):
    if isinstance(value, dict):
        value = {key: tidy(item) for key, item in value.items() if key != "why"}
        if isinstance(value.get("www-authenticate"), str):
            value["www-authenticate"] = value["www-authenticate"].replace('"', "")
        if isinstance(value.get("server"), str):
            # Which server of a service answers is up to its balancing.
            value["server"] = re.sub(r"^(10\.50\.\d+)\.\d+", r"\1.x", value["server"])
    elif isinstance(value, str):
        value = re.sub(r"^(10\.50\.\d+)\.\d+", r"\1.x", value)
    return value


def main() -> None:
    folder = next((item for item in sys.argv[1:] if not item.startswith("-")), "")
    if folder:
        shutil.copytree(folder, BASE / "data", dirs_exist_ok=True)
    init_db()
    db = SessionLocal()
    if not folder:
        sample(db)
    restore.record_applied_state(haproxy.generate_config(db), restore.export_state(db))
    make_certificate(Path("/tmp/stand"), "stand.example.com")
    addresses: dict[tuple[str, int, bool], tuple[bool, bool]] = {}
    for backend in db.query(models.Backend):
        for server in backend.servers:
            tcp = backend.mode == "tcp"
            tls = bool(server.ssl or backend.ssl_to_backend) or tcp and server.port == 8443
            addresses[server.address, server.port, backend.mode == "udp"] = (tls, tcp)
    for route in db.query(models.PassthroughRoute):
        addresses[route.target_address, route.target_port, False] = (True, False)
        if route.forward_acme:
            addresses[route.acme_address or route.target_address, route.acme_port, False] = (False, False)
    computers.update(
        (server.address, server.port) for frontend in db.query(models.Frontend).filter_by(rdp=True, enabled=True)
        for _port, _name, backend in topology.rdp_ways(frontend) for server in backend.servers
    )
    sh("ip", "link", "set", "lo", "up")
    sh("ip", "address", "add", f"{OUTSIDE}/32", "dev", "lo")
    network = threading.Thread(target=other_side, args=(addresses,), daemon=True)
    network.start()
    if not ready.wait(20):
        raise SystemExit("The servers behind the proxy did not start")
    serve("127.0.0.1", 8402, False, False, "/tmp/stand/combined.pem")
    portal.start()
    cookies = ["", ""]
    if not folder:
        for index, user in enumerate(db.query(models.PortalUser).order_by(models.PortalUser.username)):
            now = portal.auth.utcnow()
            session = models.PortalSession(
                id=f"session-{index}-abcdefgh", user=user, created_at=now, expires_at=now + portal.LIFETIME,
                ip_address="", user_agent="",
            )
            db.add(session)
            db.commit()
            cookies[index] = f"{passes.COOKIE}={passes.issue(user.username, session.id, 3600)}"
    os.makedirs("/run/reverse-proxy-caddy", exist_ok=True)
    os.makedirs("/run/haproxy", exist_ok=True)
    receiver = accesslog.AccessLog()
    if "--raw" in sys.argv:
        feed = receiver.feed
        receiver.feed = lambda line: (print("RAW", line, flush=True), feed(line))
    receiver.start()

    choice = db.query(models.GlobalConfig).filter_by(key="engine").first() or models.GlobalConfig(key="engine", value="")
    db.add(choice)
    db.commit()
    dispatcher = subprocess.Popen([sys.executable, "-I", "-B", str(BASE / "app" / "rdp.py")])
    results, failed = {}, False
    for engine in ("haproxy", "nginx", "caddy"):
        choice.value = engine
        db.commit()
        restore.record_applied_state(haproxy.generate_config(db), restore.export_state(db))
        process, _text = start(engine, db)
        started = time.monotonic()
        results[engine] = battery(engine, db, not folder, *cookies)
        if not folder:
            for name, size in (("x", 1), ("long", 7000)):
                raw([f"GET /log-{name}?{'q' * size} HTTP/1.1", "Host: app.example.com", "User-Agent: " + "\x80" * size, "Connection: close"])
            until = time.monotonic() + 10
            while (missing := {"/log-x", "/log-long"} - {item.get("path") for item in receiver.entries}) and time.monotonic() < until:
                time.sleep(0.1)
            if missing:
                failed = True
                print(f"\n{engine}: requests that nobody would see in the log: {missing}")
        logged = len(receiver.entries)
        process.terminate()
        process.wait(20)
        while companions:
            beside = companions.pop()
            beside.terminate()
            beside.wait(20)
        if results[engine].get("attacks that got through") or results[engine].get("closed services", 3) != 3:
            failed = True
            print(f"\n{engine}: {json.dumps(results[engine]['attacks that got through'], indent=1)}")
        # Refused by all three would look like the same answer.
        for name in [name for name, value in results[engine].items() if name.endswith("upload arrives") and value is False]:
            failed = True
            print(f"\n{engine}: {name}: no")
        # Differences between HTTP/3 and HTTP/2 of one server.
        for name in [name for name in results[engine] if name.startswith("h3 ")]:
            failed = True
            print(f"\n{engine}: {name}\n  {json.dumps(results[engine].pop(name))}")
        if computers:
            seen = {(item["host"], item["be"], item["ip"], item["ua"]) for item in receiver.entries if item["type"] == "rdp"}
            if not folder and ("pc.example.com", "pc", OUTSIDE, "owner") not in seen or any(
                item["type"] == "tcp" and "rpm_rdp" in item["fe"] + item["be"] for item in receiver.entries
            ):
                failed = True
                print(f"\n{engine}: RDP sessions are not in the log as they should be: {sorted(seen)}")
        receiver.entries.clear()
        print(f"{engine}: {len(results[engine])} checks in {time.monotonic() - started:.1f} s, {logged} log entries")
    dispatcher.terminate()
    for engine in ("nginx", "caddy"):
        if engine == "caddy" and "untouched header" in results[engine]:
            # Caddy never passes on what a visitor claims about the way of the request.
            for check in ("untouched header", "forwarded twice"):
                for name in ("haproxy", engine):
                    results[name][check]["seen"].pop("x-forwarded-for", None)
        for name, expected in results["haproxy"].items():
            wanted, got = tidy(expected), tidy(results[engine][name])
            if wanted != got:
                failed = True
                print(f"\n{engine}: {name}\n  haproxy {json.dumps(wanted)}\n  {engine:7} {json.dumps(got)}")
    if "-v" in sys.argv:
        print(json.dumps(results["haproxy"], indent=1))
    raise SystemExit(1 if failed else 0)


main()
