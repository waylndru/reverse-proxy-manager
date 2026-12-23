import grp
import subprocess
import os
import shutil
import tempfile
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy.orm import Session

from . import certificate_sets, models, protection, rdp
from .privileged import PrivilegedOperationError, run_helper
from .safety import bind_addresses_overlap, protocols, tls_domains_overlap

HAPROXY_CONFIG = "/etc/haproxy/haproxy.cfg"
SERVICE_GROUP = "haproxy-manager"
# Read-only statistics for the service account; the helper allows exactly this.
MONITOR_SOCKET = "/run/haproxy/haproxy-manager.sock"
ACCESS_LOG_ADDRESS = "127.0.0.1:8403"
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
# Browsers append the port to the name on every port except 80 and 443.
HOST_FETCH = "hdr(host),host_only"
BACKUP_DIR = DATA_DIR / "backups"
TMP_DIR = DATA_DIR / "tmp"
SYSTEM_CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
# Version 1 snapshots (2026-12) paired a backup with the wrong database state and
# are deliberately not accepted as restore points.
STATE_VERSION = 2
CRT_LIST_DIR = DATA_DIR / "certs" / "crt-lists"
# Of any engine: name, moment and suffix.
BACKUP_RE = re.compile(r"(haproxy|nginx|caddy)_(\d{8})_(\d{6})(?:_(\d{6}))?\.(?:cfg|conf|json)")
CRT_LIST_FILE_RE = re.compile(
    r"^(?:set|frontend)-\d+(?:-[a-f0-9]{16})?\.txt$"
)


TLS_DEFAULTS = (
    "ssl-default-bind-options ssl-min-ver TLSv1.2",
    "ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
)


def _service_group_exists() -> bool:
    try:
        grp.getgrnam(SERVICE_GROUP)
    except KeyError:
        return False
    return True


def _internal_tls_port(frontend_id: int) -> int:
    port = 18000 + frontend_id
    if port > 65535:
        raise ValueError("Frontend id is too large to allocate an internal TLS listener")
    return port


def _target(address: str, port: int) -> str:
    if ":" in address and not address.startswith("["):
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def _backend_tls_options(backend: models.Backend, server: models.Server) -> str:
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


def _unique_acl_name(base: str, used: set[str]) -> str:
    """HAProxy ORs ACLs sharing a name, which would merge rules of different priority."""
    name = base
    number = 1
    while name in used:
        number += 1
        name = f"{base}_{number}"
    used.add(name)
    return name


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


def _write_frontend_crt_list(frontend: models.Frontend) -> Path:
    certificates, _default = frontend_certificates(frontend)
    file_prefix = (
        f"set-{frontend.certificate_set.id}" if frontend.certificate_set else f"frontend-{frontend.id}"
    )
    content = "".join(
        f"{certificate.combined_path}\n"
        for certificate in certificates
    )
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]
    path = CRT_LIST_DIR / f"{file_prefix}-{digest}.txt"
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_file():
        if path.read_text(encoding="utf-8") != content:
            raise ValueError(f"Certificate list hash collision at {path}")
        return path
    descriptor, raw_path = tempfile.mkstemp(
        prefix=f".{path.name}.",
        dir=path.parent,
        text=True,
    )
    temporary = Path(raw_path)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    return path


def _crt_lists_referenced_by(config_text: str) -> set[Path]:
    paths = set()
    for raw_path in re.findall(r"\bcrt-list\s+(\S+)", config_text):
        path = Path(raw_path)
        try:
            if path.resolve().parent == CRT_LIST_DIR.resolve():
                paths.add(path.resolve())
        except OSError:
            continue
    return paths


def cleanup_crt_lists(current_config: str = "") -> int:
    CRT_LIST_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    referenced = _crt_lists_referenced_by(current_config)
    live_path = Path(HAPROXY_CONFIG)
    if live_path.is_file():
        try:
            referenced.update(
                _crt_lists_referenced_by(
                    live_path.read_text(encoding="utf-8")
                )
            )
        except OSError:
            pass
    for backup in backup_files():
        try:
            referenced.update(_crt_lists_referenced_by(backup.read_text(encoding="utf-8")))
        except OSError:
            continue

    deleted = 0
    for path in CRT_LIST_DIR.iterdir():
        if (
            path.is_file()
            and CRT_LIST_FILE_RE.fullmatch(path.name)
            and path.resolve() not in referenced
        ):
            path.unlink()
            deleted += 1
    return deleted


def get_global_defaults(db: Session) -> dict:
    configs = db.query(models.GlobalConfig).all()
    return {c.key: c.value for c in configs}


@dataclass(frozen=True)
class Topology:
    """Everything that is switched on, checked for conflicts. Shared by all engines."""

    frontends: list[models.Frontend]
    backends: list[models.Backend]
    passthrough_routes: list[models.PassthroughRoute]
    routes_by_frontend: dict[int, list[models.PassthroughRoute]]
    acme_routes_by_frontend: dict[int, list[models.PassthroughRoute]]


def collect(db: Session) -> Topology:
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
        generated_proxy_names.add(f"hpm_pt_tls_{route.id}")
        if route.forward_acme:
            generated_proxy_names.add(f"hpm_pt_acme_{route.id}")
        generated_proxy_names.add(f"hpm_terminated_{route.frontend_id}")
        generated_proxy_names.add(f"hpm_tls_terminate_{route.frontend_id}")
    for item in frontends:
        if item.rdp:
            generated_proxy_names |= {f"hpm_rdp_{item.id}", f"hpm_rdp_to_{item.id}"}
    collisions = sorted(real_proxy_names & generated_proxy_names)
    if collisions:
        raise ValueError(
            "Reserved passthrough proxy name conflicts with an existing object: "
            + ", ".join(collisions)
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
        internal_port = _internal_tls_port(frontend.id)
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


# A locked screen may stay silent for hours; dead connections are found by keep-alive packets.
RDP_TIMEOUT = "24h"


def rdp_ways(frontend: models.Frontend) -> list[tuple[int, str, models.Backend]]:
    """Inner ports of an RDP entry: (port, name of the computer or "", service)."""
    rules = sorted(frontend.routing_rules, key=lambda rule: (rule.priority, rule.id))
    ways = [(rdp.rule_port(rule.id), rule.match_value.lower(), rule.backend) for rule in rules if rule.backend]
    if frontend.default_backend:
        ways.append((rdp.default_port(frontend.id), "", frontend.default_backend))
    return ways


def _rdp_lines(entries: list[models.Frontend]) -> list[str]:
    """The way from the dispatcher, which has found out the name, to the services."""
    lines = []
    for frontend in entries:
        ways = rdp_ways(frontend)
        lines += [
            f"backend hpm_rdp_to_{frontend.id}", "    mode tcp", f"    timeout tunnel {RDP_TIMEOUT}",
            f"    server dispatcher {rdp.LISTEN[0]}:{rdp.LISTEN[1]} send-proxy", "",
        ]
        if not ways:
            continue
        lines.append(f"frontend hpm_rdp_{frontend.id}")
        lines += [f"    bind 127.0.0.1:{port} accept-proxy name {name or 'default'}" for port, name, _backend in ways]
        lines += ["    mode tcp", "    option tcplog"]
        lines += [
            f"    use_backend {backend.name} if {{ so_name {name} }}" for _port, name, backend in ways if name
        ]
        if frontend.default_backend:
            lines.append(f"    default_backend {frontend.default_backend.name}")
        lines.append("")
    return lines


def generate_config(db: Session) -> str:
    gc = get_global_defaults(db)

    topology = collect(db)
    http3 = any(fe.http3 and fe.mode == "http" and fe.ssl_enabled for fe in topology.frontends) and _has_quic()
    config_lines = []

    config_lines.append("global")
    config_lines.append(f"    log /dev/log local0")
    config_lines.append(f"    log /dev/log local1 notice")
    config_lines.append(f"    log {ACCESS_LOG_ADDRESS} len 4096 format raw local0")
    config_lines.append(f"    chroot /var/lib/haproxy")
    config_lines.append(f"    stats socket /run/haproxy/admin.sock mode 660 level admin")
    if _service_group_exists():
        config_lines.append(
            f"    stats socket {MONITOR_SOCKET} mode 660 group {SERVICE_GROUP} level user"
        )
    config_lines.append(f"    stats timeout 30s")
    config_lines.append(f"    user haproxy")
    config_lines.append(f"    group haproxy")
    config_lines.append(f"    daemon")
    config_lines.append(f"    maxconn {gc.get('global_maxconn', '50000')}")
    config_lines.extend(f"    {line}" for line in TLS_DEFAULTS)
    if http3:
        # Builds with the OpenSSL of the system only speak QUIC when told so.
        config_lines.append("    limited-quic")
    if gc.get("global_extra"):
        config_lines.append(gc["global_extra"])
    config_lines.append("")

    config_lines.append("defaults")
    config_lines.append(f"    log     global")
    config_lines.append(f"    option  dontlognull")
    config_lines.append(f"    timeout connect {gc.get('timeout_connect', '5s')}")
    config_lines.append(f"    timeout client  {gc.get('timeout_client', '50s')}")
    config_lines.append(f"    timeout server  {gc.get('timeout_server', '50s')}")
    config_lines.append(f"    timeout tunnel  {gc.get('timeout_tunnel', '1h')}")
    config_lines.append(f"    errorfile 400 /etc/haproxy/errors/400.http")
    config_lines.append(f"    errorfile 403 /etc/haproxy/errors/403.http")
    config_lines.append(f"    errorfile 408 /etc/haproxy/errors/408.http")
    config_lines.append(f"    errorfile 500 /etc/haproxy/errors/500.http")
    config_lines.append(f"    errorfile 502 /etc/haproxy/errors/502.http")
    config_lines.append(f"    errorfile 503 /etc/haproxy/errors/503.http")
    config_lines.append(f"    errorfile 504 /etc/haproxy/errors/504.http")
    if gc.get("defaults_extra"):
        config_lines.append(gc["defaults_extra"])
    config_lines.append("")

    stats_enabled = gc.get("stats_enabled", "true")
    if stats_enabled == "true":
        stats_port = gc.get("stats_port", "8404")
        config_lines.append("frontend stats")
        config_lines.append(f"    bind *:{stats_port}")
        config_lines.append(f"    mode http")
        config_lines.append(f"    stats enable")
        config_lines.append(f"    stats uri /stats")
        config_lines.append(f"    stats refresh 10s")
        stats_user = gc.get("stats_user", "admin")
        stats_pass = gc.get("stats_pass", "admin")
        config_lines.append(f"    stats auth {stats_user}:{stats_pass}")
        config_lines.append("")

    # HAProxy has no UDP: these entries are described at the end for the nginx beside it.
    frontends = [item for item in topology.frontends if item.mode != "udp"]
    backends = [item for item in topology.backends if item.mode != "udp"]
    passthrough_routes = topology.passthrough_routes
    routes_by_frontend = topology.routes_by_frontend
    acme_routes_by_frontend = topology.acme_routes_by_frontend

    needs_acme_backend = False
    portal = protection.portal_settings(gc)
    portal_hosts = portal.hosts if portal else []
    termination_backends: list[tuple[models.Frontend, int]] = []

    for fe in frontends:
        routes = routes_by_frontend.get(fe.id, [])
        frontend_name = fe.name
        bind_address = fe.bind_address
        bind_port = fe.bind_port
        if routes:
            internal_port = _internal_tls_port(fe.id)
            termination_backend = f"hpm_tls_terminate_{fe.id}"
            config_lines.append(f"frontend {fe.name}")
            config_lines.append(f"    bind {fe.bind_address}:{fe.bind_port}")
            config_lines.append("    mode tcp")
            if fe.maxconn:
                config_lines.append(f"    maxconn {fe.maxconn}")
            config_lines.append("    option tcplog")
            config_lines.append(f"    {protection.BLOCKED_CONNECTION}")
            config_lines.append("    tcp-request inspect-delay 5s")
            config_lines.append("    tcp-request content accept if { req_ssl_hello_type 1 }")
            for route in sorted(routes, key=lambda item: item.id):
                backend_name = f"hpm_pt_tls_{route.id}"
                for domain_index, domain in enumerate(route.domains):
                    acl_name = f"hpm_pt_{route.id}_{domain_index}"
                    if domain.startswith("*."):
                        config_lines.append(
                            f"    acl {acl_name} req.ssl_sni -m end {domain[1:]}"
                        )
                    else:
                        config_lines.append(
                            f"    acl {acl_name} req.ssl_sni -i {domain}"
                        )
                    config_lines.append(
                        f"    use_backend {backend_name} if {acl_name}"
                    )
            config_lines.append(f"    default_backend {termination_backend}")
            config_lines.append("")
            termination_backends.append((fe, internal_port))
            frontend_name = f"hpm_terminated_{fe.id}"
            bind_address = "127.0.0.1"
            bind_port = internal_port

        config_lines.append(f"frontend {frontend_name}")

        bind_line = f"    bind {bind_address}:{bind_port}"
        if routes:
            # The dispatcher announces the real client address to this listener.
            bind_line += " accept-proxy"
        if fe.ssl_enabled:
            if fe.ssl_crt_list:
                tls_options = f" ssl crt-list {_write_frontend_crt_list(fe)}"
            else:
                tls_options = f" ssl crt {fe.ssl_cert.combined_path}"
            if fe.ssl_strict_sni:
                tls_options += " strict-sni"
            bind_line += tls_options
            if fe.mode == "http":
                bind_line += " alpn h2,http/1.1"
        config_lines.append(bind_line)
        with_http3 = http3 and fe.http3 and fe.mode == "http" and fe.ssl_enabled
        if with_http3:
            family = "quic6" if ":" in fe.bind_address else "quic4"
            config_lines.append(f"    bind {family}@{fe.bind_address}:{fe.bind_port}{tls_options} alpn h3")

        config_lines.append(f"    mode {fe.mode}")
        if with_http3:
            config_lines.append(f"    http-after-response set-header alt-svc {alt_svc(fe.bind_port)}")
        if fe.maxconn:
            config_lines.append(f"    maxconn {fe.maxconn}")
        if not routes:
            config_lines.append(f"    {protection.BLOCKED_CONNECTION}")

        if fe.mode == "tcp":
            config_lines.append(f"    option tcplog")
            if fe.rdp:
                config_lines.append("    option clitcpka")
                config_lines.append(f"    default_backend hpm_rdp_to_{fe.id}")
            has_sni = any(r.rule_type == "sni" for r in fe.routing_rules)
            if has_sni and not fe.ssl_enabled and not fe.rdp:
                config_lines.append(f"    tcp-request inspect-delay 5s")
                config_lines.append(f"    tcp-request content accept if {{ req_ssl_hello_type 1 }}")
        else:
            config_lines.append(f"    option httplog")
            # Both appear in the standard HTTP log line as {host|user agent}.
            config_lines.append("    capture request header Host len 100")
            config_lines.append("    capture request header User-Agent len 160")
            # Also ends connections that were open when the client got blocked.
            config_lines.append(f"    {protection.BLOCKED_REQUEST}")
            if routes:
                config_lines += protection.misdirected_lines(
                    [name for route in routes for name in route.domains]
                )
            has_acme = fe.bind_port in (80, 443)
            if has_acme:
                config_lines.append(f"    acl is_acme path_beg /.well-known/acme-challenge/")
                needs_acme_backend = True
            # A TLS listener never receives plain HTTP, so only redirect elsewhere.
            if fe.http_to_https and not fe.ssl_enabled:
                redirect = "    http-request redirect scheme https code 301"
                config_lines.append(f"{redirect} unless is_acme" if has_acme else redirect)
            if has_acme:
                for route in acme_routes_by_frontend.get(fe.id, []):
                    acl_name = f"hpm_pt_acme_host_{route.id}"
                    domains = " ".join(route.domains)
                    config_lines.append(
                        f"    acl {acl_name} {HOST_FETCH} -i {domains}"
                    )
                    config_lines.append(
                        f"    use_backend hpm_pt_acme_{route.id} if is_acme {acl_name}"
                    )
                config_lines.append(f"    use_backend acme_challenge if is_acme")
            if portal_hosts and fe.ssl_enabled:
                config_lines.append(
                    f"    use_backend {protection.PORTAL_BACKEND} if {{ {HOST_FETCH} -i {' '.join(portal_hosts)} }}"
                )

        acl_names = set(re.findall(r"^\s*acl\s+(\S+)", fe.extra_config or "", re.MULTILINE))
        for rule in [] if fe.rdp else sorted(fe.routing_rules, key=lambda r: (r.priority, r.id)):
            backend = db.get(models.Backend, rule.backend_id)
            if not backend:
                continue

            prefix, fetch = {
                "sni": ("sni", "ssl_fc_sni" if fe.ssl_enabled else "req.ssl_sni"),
                "host": ("host", HOST_FETCH),
                "path": ("path", "path"),
                "path_prefix": ("pathpfx", "path_beg"),
            }[rule.rule_type]
            acl_name = _unique_acl_name(f"{prefix}_{backend.name}", acl_names)
            condition = acl_name
            config_lines.append(f"    acl {acl_name} {fetch} -i {rule.match_value}")
            if rule.match_host:
                host_acl = _unique_acl_name(f"host_{backend.name}", acl_names)
                config_lines.append(f"    acl {host_acl} {HOST_FETCH} -i {rule.match_host}")
                condition = f"{host_acl} {acl_name}"
            config_lines.append(f"    use_backend {backend.name} if {condition}")

        if fe.default_backend and not fe.rdp:
            config_lines.append(f"    default_backend {fe.default_backend.name}")

        if fe.extra_config:
            for line in fe.extra_config.strip().split("\n"):
                config_lines.append(f"    {line}")

        config_lines.append("")

    for frontend, internal_port in termination_backends:
        config_lines.append(f"backend hpm_tls_terminate_{frontend.id}")
        config_lines.append("    mode tcp")
        config_lines.append(
            f"    server local_tls 127.0.0.1:{internal_port} send-proxy-v2"
        )
        config_lines.append("")

    for route in sorted(passthrough_routes, key=lambda item: item.id):
        config_lines.append(f"backend hpm_pt_tls_{route.id}")
        config_lines.append("    mode tcp")
        server_line = (
            f"    server passthrough_target {_target(route.target_address, route.target_port)}"
        )
        if route.health_check:
            server_line += " check"
        config_lines.append(server_line)
        config_lines.append("")
        if route.forward_acme:
            config_lines.append(f"backend hpm_pt_acme_{route.id}")
            config_lines.append("    mode http")
            acme_address = route.acme_address or route.target_address
            config_lines.append(
                f"    server acme_target {_target(acme_address, route.acme_port)}"
            )
            config_lines.append("")

    entries = [fe for fe in frontends if fe.rdp]
    config_lines.extend(_rdp_lines(entries))
    computers = {backend.id for fe in entries for _port, _name, backend in rdp_ways(fe)}

    config_lines.extend(protection.userlist_lines(backends))

    for be in backends:
        config_lines.append(f"backend {be.name}")
        config_lines.append(f"    mode {be.mode}")
        config_lines.append(f"    balance {be.balance}")

        if be.mode == "http" and be.health_check:
            config_lines.append(f"    option httpchk GET {be.health_check_uri}")

        if be.sticky_sessions and be.mode == "http":
            config_lines.append(f"    cookie SERVERID insert indirect nocache")

        if be.id in computers:
            config_lines.append("    option srvtcpka")
            if "timeout tunnel" not in (be.extra_config or ""):
                config_lines.append(f"    timeout tunnel {RDP_TIMEOUT}")

        config_lines.extend(protection.rule_lines(be, portal))

        if be.extra_config:
            for line in be.extra_config.strip().split("\n"):
                config_lines.append(f"    {line}")

        # HAProxy's implicit weight is 1, so 100 may only be left out when no
        # other server in the backend is weighted differently.
        weighted = any(srv.weight != 100 for srv in be.servers)
        for srv in be.servers:
            if not srv.enabled:
                continue
            srv_line = f"    server {srv.name} {srv.address}:{srv.port}"
            if srv.check:
                srv_line += " check"
                if be.health_check_interval:
                    srv_line += f" inter {be.health_check_interval}"
            if weighted:
                srv_line += f" weight {srv.weight}"
            if srv.max_connections > 0:
                srv_line += f" maxconn {srv.max_connections}"
            if srv.ssl or be.ssl_to_backend:
                srv_line += _backend_tls_options(be, srv)
            if be.sticky_sessions and be.mode == "http":
                srv_line += f" cookie {srv.name}"
            config_lines.append(srv_line)

        config_lines.append("")

    config_lines.extend(protection.shared_lines(portal))
    if needs_acme_backend:
        config_lines.append("backend acme_challenge")
        config_lines.append("    mode http")
        config_lines.append(f"    server acme 127.0.0.1:8402")
        config_lines.append("")

    config_lines.extend(_companion_lines(topology, gc))
    return "\n".join(config_lines)


COMPANION_PREFIX = "#udp "


def alt_svc(port: int) -> str:
    """Tells browsers that the site also speaks HTTP/3. Remembered for an hour only,
    so that switching it off does not leave them knocking for long."""
    return f"'h3=\":{port}\"; ma=3600'"


def _has_quic() -> bool:
    from . import engines

    return engines.supports_http3("haproxy")


def _companion_lines(topology: Topology, values: dict) -> list[str]:
    """What the nginx beside HAProxy does. It travels inside this file, so that
    reviews, restore points and rollbacks cover it as well."""
    from .engines import nginx, plan

    text = nginx.generate_datagrams(plan.datagrams(topology, values))
    if not text:
        return []
    return [
        "# HAProxy cannot carry UDP. The manager runs nginx next to it with these lines:",
        *(f"{COMPANION_PREFIX}{line}" for line in text.splitlines() if line.strip()), "",
    ]


def companion_config(config: str) -> str:
    """The configuration of the nginx beside HAProxy; empty without UDP entries."""
    lines = [
        line.removeprefix(COMPANION_PREFIX) for line in config.split("\n") if line.startswith(COMPANION_PREFIX)
    ]
    return "\n".join(lines) + "\n" if lines else ""


def validate_config(config_text: str) -> tuple[bool, str]:
    TMP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            prefix="haproxy-validation-",
            suffix=".cfg",
            dir=TMP_DIR,
            delete=False,
            encoding="utf-8",
        ) as f:
            f.write(config_text)
            tmp_path = f.name
        os.chmod(tmp_path, 0o600)
        result = subprocess.run(
            ["/usr/sbin/haproxy", "-c", "-f", tmp_path],
            capture_output=True, text=True, timeout=10,
        )
        valid = result.returncode == 0
        msg = result.stdout + result.stderr
        return valid, msg.strip()
    except Exception as e:
        return False, str(e)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)


def apply_config(config_text: str) -> tuple[bool, str]:
    valid, msg = validate_config(config_text)
    if not valid:
        return False, f"Config validation failed: {msg}"
    try:
        message = run_helper("apply", text_input=config_text, timeout=20)
        return True, message or "Config applied successfully"
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def apply_and_reload_config(config_text: str) -> tuple[bool, str]:
    valid, msg = validate_config(config_text)
    if not valid:
        return False, f"Config validation failed: {msg}"
    try:
        message = run_helper("apply-reload", text_input=config_text, timeout=30)
        return True, message or "Config applied and HAProxy reloaded"
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def check_policy(config_text: str) -> tuple[bool, str]:
    """Ask the privileged helper whether it would accept this configuration."""
    try:
        return True, run_helper("check", text_input=config_text, timeout=20)
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def live_config_uses(path: str) -> bool:
    """Whether the running configuration loads this file, also via crt-lists."""
    try:
        config = Path(HAPROXY_CONFIG).read_text(encoding="utf-8")
    except OSError:
        return False
    texts = [config]
    for crt_list in _crt_lists_referenced_by(config):
        try:
            texts.append(crt_list.read_text(encoding="utf-8"))
        except OSError:
            continue
    return any(path in text.split() for text in texts)


def _control_haproxy(action: str) -> tuple[bool, str]:
    try:
        message = run_helper(action, timeout=20)
        return True, message or f"HAProxy {action} completed"
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def _backup_state_path(config_path: Path) -> Path:
    return config_path.with_suffix(".state.json")


def _backup_certs_dir(config_path: Path) -> Path:
    return config_path.with_suffix(".certs")


def backup_has_state(config_path: Path) -> bool:
    try:
        state = json.loads(_backup_state_path(config_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(state, dict) and state.get("version") == STATE_VERSION


def remove_backup_files(config_path: Path) -> None:
    config_path.unlink(missing_ok=True)
    _backup_state_path(config_path).unlink(missing_ok=True)
    shutil.rmtree(_backup_certs_dir(config_path), ignore_errors=True)


def backup_files() -> list[Path]:
    """Backups of every engine, the newest first."""
    if not BACKUP_DIR.is_dir():
        return []
    return sorted(
        (path for path in BACKUP_DIR.iterdir() if BACKUP_RE.fullmatch(path.name)),
        key=lambda path: path.name.split("_", 1)[1],
        reverse=True,
    )


def get_backups() -> list[dict]:
    backups = []
    for f in backup_files():
        backups.append({
            "filename": f.name,
            "engine": f.name.split("_", 1)[0],
            "path": str(f),
            "size": f.stat().st_size,
            "created": _backup_created_at(f).isoformat(),
            "has_state": backup_has_state(f),
        })
    return backups


def _backup_created_at(path: Path) -> datetime:
    match = BACKUP_RE.fullmatch(path.name)
    if match:
        value = datetime.strptime(
            f"{match.group(2)}{match.group(3)}{match.group(4) or '000000'}",
            "%Y%m%d%H%M%S%f",
        )
        return value.replace(tzinfo=timezone.utc)
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)


def prune_backups(limit: int) -> int:
    if not 5 <= limit <= 500:
        raise ValueError("Config backup limit must be between 5 and 500")
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    deleted = 0
    for path in backup_files()[limit:]:
        remove_backup_files(path)
        deleted += 1
    # Remove orphaned restore-point sidecars whose config file is gone.
    remaining = {path.stem for path in backup_files()}
    for sidecar in BACKUP_DIR.glob("*_*.state.json"):
        if sidecar.name.removesuffix(".state.json") not in remaining:
            sidecar.unlink(missing_ok=True)
    for sidecar_dir in BACKUP_DIR.glob("*_*.certs"):
        if sidecar_dir.name.removesuffix(".certs") not in remaining:
            shutil.rmtree(sidecar_dir, ignore_errors=True)
    return deleted


def storage_summary() -> dict:
    backups = get_backups()
    crt_lists = []
    if CRT_LIST_DIR.is_dir():
        for path in sorted(CRT_LIST_DIR.glob("*.txt")):
            crt_lists.append({
                "filename": path.name,
                "size": path.stat().st_size,
            })
    return {
        "config_backup_count": len(backups),
        "config_backup_bytes": sum(item["size"] for item in backups),
        "crt_list_count": len(crt_lists),
        "crt_list_bytes": sum(item["size"] for item in crt_lists),
    }
