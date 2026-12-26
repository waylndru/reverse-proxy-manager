"""Requests to published sites through the local web server."""

import contextlib
import functools
import http.client
import secrets
import socket
import ssl
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy.orm import Session

from . import models, rdp

TIMEOUT = 3.0
# Random, so a visitor cannot pass for one of our own checks in the log.
USER_AGENT = f"reverse-proxy-manager-check/{secrets.token_hex(8)}"


@functools.lru_cache(maxsize=1)
def _tls_context() -> ssl.SSLContext:
    # Availability is being tested here; certificate problems are reported apart.
    # Without the authorities of the system, which take long to load.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def local_address(bind_address: str) -> str:
    if bind_address in {"*", "0.0.0.0", ""}:
        return "127.0.0.1"
    if bind_address in {"::", "[::]"}:
        return "::1"
    return bind_address.strip("[]")


def describe_certificate(der: bytes) -> dict:
    result = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-enddate",
         "-ext", "subjectAltName", "-nameopt", "sep_comma_plus,utf8"],
        input=der, capture_output=True, timeout=5, check=False,
    )
    details = {"subject": "", "issuer": "", "expires": "", "names": []}
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line.startswith("subject="):
            details["subject"] = line[8:]
        elif line.startswith("issuer="):
            details["issuer"] = line[7:]
        elif line.startswith("notAfter="):
            details["expires"] = line[9:]
        elif "DNS:" in line:
            details["names"] = [
                item.strip()[4:] for item in line.split(",") if item.strip().startswith("DNS:")
            ]
    return details


@contextlib.contextmanager
def deadline(connection: socket.socket, seconds: float):
    """Ends the whole conversation in time, also with somebody who sends a byte now and then.

    The timeout of a socket is for each byte. Ours would hold up whoever waits for the answer, an apply included."""
    over, handle = threading.Event(), connection.dup()  # stays valid when TLS takes the socket over

    def end() -> None:
        over.set()
        with contextlib.suppress(OSError):
            handle.shutdown(socket.SHUT_RDWR)
    timer = threading.Timer(seconds, end)
    timer.daemon = True
    timer.start()
    try:
        yield
        if over.is_set():  # headers that were cut off look complete
            raise TimeoutError("timed out")
    except (OSError, http.client.HTTPException, ValueError) as exc:
        if over.is_set():
            raise TimeoutError("timed out") from exc
        raise
    finally:
        timer.cancel()
        timer.join()
        handle.close()


def probe(
    address: str,
    port: int,
    *,
    tls: bool,
    host: str,
    path: str = "/",
    method: str = "GET",
    certificate: bool = False,
    timeout: float = TIMEOUT,
) -> dict:
    result: dict = {"status": 0, "ms": None, "error": None, "location": None, "server": None}
    started = time.monotonic()
    connection = None
    try:
        connection = socket.create_connection((address, port), timeout=timeout)
        with deadline(connection, 2 * timeout):
            if tls:
                is_name = not host.replace(".", "").isdigit() and ":" not in host
                connection = _tls_context().wrap_socket(
                    connection, server_hostname=host if is_name else None
                )
                if certificate:
                    der = connection.getpeercert(binary_form=True)
                    result["certificate"] = describe_certificate(der) if der else None
            client = http.client.HTTPConnection(host, port, timeout=timeout)
            client.sock = connection
            client.request(method, path, headers={"Host": host, "User-Agent": USER_AGENT})
            response = client.getresponse()
            result.update(
                status=response.status,
                location=response.getheader("Location"),
                server=response.getheader("Server"),
            )
    except (OSError, http.client.HTTPException, ValueError) as exc:
        result["error"] = "timeout" if isinstance(exc, TimeoutError) else (str(exc) or type(exc).__name__)
    finally:
        if connection is not None:
            connection.close()
    result["ms"] = round((time.monotonic() - started) * 1000)
    return result


def probe_computer(address: str, port: int, host: str, timeout: float = 8.0) -> dict:
    """Begin a Remote Desktop session the way a client does, up to the certificate."""
    result: dict = {"computer": False, "ms": None, "error": None}
    started = time.monotonic()
    connection = None
    try:
        connection = socket.create_connection((address, port), timeout=timeout)
        with deadline(connection, 2 * timeout):
            connection.sendall(rdp.request(rdp.EVERYTHING))
            found = rdp.read_answer(connection.recv(100))
            if not found:
                raise OSError("the answer is not RDP")
            connection = _tls_context().wrap_socket(connection, server_hostname=host)
            result.update(computer=True, nla=found[0] != rdp.TLS)
            der = connection.getpeercert(binary_form=True)
            result["certificate"] = describe_certificate(der) if der else None
    except (OSError, ValueError) as exc:
        result["error"] = "timeout" if isinstance(exc, TimeoutError) else (str(exc) or type(exc).__name__)
    finally:
        if connection is not None:
            connection.close()
    result["ms"] = round((time.monotonic() - started) * 1000)
    return result


def targets(db: Session) -> list[dict]:
    """Every published host name together with the listener serving it."""
    found: dict[tuple[str, int], dict] = {}
    settings = {row.key: row.value for row in db.query(models.GlobalConfig)}
    own = [settings.get(key) for key in ("portal_host", "status_host", "mcp_host") if settings.get(key)]
    frontends = db.query(models.Frontend).filter(models.Frontend.enabled.is_(True)).all()
    for frontend in frontends:
        if frontend.mode != "http":
            continue
        names = [
            (rule.match_value, rule.backend.name, rule.backend_id)
            for rule in frontend.routing_rules
            if rule.rule_type == "host" and not rule.match_value.startswith("*.")
        ] + [
            (rule.match_host, rule.backend.name, rule.backend_id)
            for rule in frontend.routing_rules if rule.match_host
        ]
        for route in db.query(models.PassthroughRoute).filter_by(
            frontend_id=frontend.id, enabled=True
        ):
            names.extend(
                (name, f"rpm_pt_tls_{route.id}", None)
                for name in route.domains if not name.startswith("*.")
            )
        if frontend.ssl_enabled:
            names.extend((name, "rpm_portal", None) for name in own)
        for name, backend, backend_id in names:
            found.setdefault((name.lower(), frontend.bind_port), {
                "host": name.lower(), "port": frontend.bind_port,
                "address": local_address(frontend.bind_address),
                "tls": bool(frontend.ssl_enabled), "frontend_id": frontend.id,
                "backend": backend, "backend_id": backend_id,
            })
    return list(found.values())


def check_all(items: list[dict]) -> dict[str, dict]:
    if not items:
        return {}
    with ThreadPoolExecutor(max_workers=min(12, len(items))) as pool:
        results = pool.map(
            lambda item: probe(item["address"], item["port"], tls=item["tls"], host=item["host"]),
            items,
        )
        return {f"{item['host']}:{item['port']}": result for item, result in zip(items, results)}


def is_working(result: dict) -> bool:
    return 0 < result["status"] < 500


def compare(
    before: dict[str, dict], after: dict[str, dict], closed: set[str] = frozenset()
) -> list[dict]:
    return [
        {
            "site": site,
            "before": before[site],
            "after": after[site],
            "broken": site not in closed
            and is_working(before[site]) and not is_working(after[site]),
            "fixed": not is_working(before[site]) and is_working(after[site]),
        }
        for site in sorted(before)
        if site in after
    ]
