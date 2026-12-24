"""HAProxy: its configuration, checked and applied."""

import grp
import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path

from sqlalchemy.orm import Session

from .. import models, protection, rdp, storage
from ..privileged import PrivilegedOperationError, run_helper
from ..topology import (
    ACCESS_LOG_ADDRESS, RDP_TIMEOUT, Topology, alt_svc, backend_tls_options, collect, frontend_certificates,
    get_global_defaults, internal_tls_port, rdp_ways, target,
)

CONFIG = "/etc/haproxy/haproxy.cfg"
SERVICE_GROUP = "reverse-proxy-manager"
# Read-only statistics for the service account; the helper allows exactly this.
MONITOR_SOCKET = "/run/haproxy/reverse-proxy-manager.sock"
# Browsers append the port to the name on every port except 80 and 443.
HOST_FETCH = "hdr(host),host_only"
CRT_LIST_FILE_RE = re.compile(r"^(?:set|frontend)-\d+(?:-[a-f0-9]{16})?\.txt$")
TLS_DEFAULTS = (
    "ssl-default-bind-options ssl-min-ver TLSv1.2",
    "ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
)
COMPANION_PREFIX = "#udp "


def _service_group_exists() -> bool:
    try:
        grp.getgrnam(SERVICE_GROUP)
    except KeyError:
        return False
    return True


def _unique_acl_name(base: str, used: set[str]) -> str:
    """HAProxy ORs ACLs sharing a name, which would merge rules of different priority."""
    name = base
    number = 1
    while name in used:
        number += 1
        name = f"{base}_{number}"
    used.add(name)
    return name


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
    path = storage.CRT_LIST_DIR / f"{file_prefix}-{digest}.txt"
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
            if path.resolve().parent == storage.CRT_LIST_DIR.resolve():
                paths.add(path.resolve())
        except OSError:
            continue
    return paths


def cleanup_crt_lists(current_config: str = "") -> int:
    storage.CRT_LIST_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    referenced = _crt_lists_referenced_by(current_config)
    live_path = Path(CONFIG)
    if live_path.is_file():
        try:
            referenced.update(
                _crt_lists_referenced_by(
                    live_path.read_text(encoding="utf-8", errors="replace")
                )
            )
        except OSError:
            pass
    for backup in storage.backup_files():
        try:
            referenced.update(_crt_lists_referenced_by(backup.read_text(encoding="utf-8")))
        except OSError:
            continue

    deleted = 0
    for path in storage.CRT_LIST_DIR.iterdir():
        if (
            path.is_file()
            and CRT_LIST_FILE_RE.fullmatch(path.name)
            and path.resolve() not in referenced
        ):
            path.unlink()
            deleted += 1
    return deleted


def _rdp_lines(entries: list[models.Frontend]) -> list[str]:
    """The way from the dispatcher, which has found out the name, to the services."""
    lines = []
    for frontend in entries:
        ways = rdp_ways(frontend)
        lines += [
            f"backend rpm_rdp_to_{frontend.id}", "    mode tcp", f"    timeout tunnel {RDP_TIMEOUT}",
            f"    server dispatcher {rdp.LISTEN[0]}:{rdp.LISTEN[1]} send-proxy", "",
        ]
        if not ways:
            continue
        lines.append(f"frontend rpm_rdp_{frontend.id}")
        lines += [f"    bind 127.0.0.1:{port} accept-proxy name {name or 'default'}" for port, name, _backend in ways]
        lines += ["    mode tcp", "    option tcplog"]
        lines += [
            f"    use_backend {backend.name} if {{ so_name {name} }}" for _port, name, backend in ways if name
        ]
        if frontend.default_backend:
            lines.append(f"    default_backend {frontend.default_backend.name}")
        lines.append("")
    return lines


def _own_lines(text: str) -> str:
    """Only the manager itself writes lines for the nginx beside HAProxy."""
    return re.sub(rf"^(?={COMPANION_PREFIX})", "    ", text, flags=re.MULTILINE)


def generate_config(db: Session) -> str:
    gc = get_global_defaults(db)

    topology = collect(db, "haproxy")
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
        config_lines.append(_own_lines(gc["global_extra"]))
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
        config_lines.append(_own_lines(gc["defaults_extra"]))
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
        config_lines.append(f"    stats auth {protection.argument(f'{stats_user}:{stats_pass}')}")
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
            internal_port = internal_tls_port(fe.id)
            termination_backend = f"rpm_tls_terminate_{fe.id}"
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
                backend_name = f"rpm_pt_tls_{route.id}"
                for domain_index, domain in enumerate(route.domains):
                    acl_name = f"rpm_pt_{route.id}_{domain_index}"
                    if domain.startswith("*."):
                        config_lines.append(
                            f"    acl {acl_name} req.ssl_sni -m end -i {domain[1:]}"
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
            frontend_name = f"rpm_terminated_{fe.id}"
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
                config_lines.append(f"    default_backend rpm_rdp_to_{fe.id}")
            has_sni = any(r.rule_type == "sni" for r in fe.routing_rules)
            if has_sni and not fe.ssl_enabled and not fe.rdp:
                config_lines.append(f"    tcp-request inspect-delay 5s")
                config_lines.append(f"    tcp-request content accept if {{ req_ssl_hello_type 1 }}")
        else:
            config_lines.append(f"    option httplog")
            # Otherwise a reload cuts off visitors who keep their connection open and are about to ask again.
            config_lines.append("    option idle-close-on-response")
            # Both appear in the standard HTTP log line as {host|user agent}.
            config_lines.append("    capture request header Host len 100")
            config_lines.append("    capture request header User-Agent len 160")
            # Also ends connections that were open when the client got blocked.
            config_lines.append(f"    {protection.BLOCKED_REQUEST}")
            if routes:
                config_lines += protection.misdirected_lines(
                    [name for route in routes for name in route.domains]
                )
            config_lines += protection.path_lines([
                rule.match_value for rule in fe.routing_rules if rule.rule_type in {"path", "path_prefix"}
            ])
            has_acme = fe.bind_port in (80, 443)
            if has_acme:
                config_lines.append(f"    acl is_acme path_beg /.well-known/acme-challenge/")
                needs_acme_backend = True
            # A TLS listener never receives plain HTTP, so only redirect elsewhere.
            if fe.http_to_https and not fe.ssl_enabled:
                redirect = "    http-request redirect scheme https code 301"
                if fe.bind_port != 80:
                    # "scheme" would keep the port of this entry in the address.
                    redirect = "    http-request redirect location https://%[hdr(host),host_only]%[pathq] code 301"
                config_lines.append(f"{redirect} unless is_acme" if has_acme else redirect)
            if has_acme:
                for route in acme_routes_by_frontend.get(fe.id, []):
                    acl_name = f"rpm_pt_acme_host_{route.id}"
                    domains = " ".join(route.domains)
                    config_lines.append(
                        f"    acl {acl_name} {HOST_FETCH} -i {domains}"
                    )
                    config_lines.append(
                        f"    use_backend rpm_pt_acme_{route.id} if is_acme {acl_name}"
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
            value, how = rule.match_value, "-i"
            if rule.rule_type in {"host", "sni"} and value.startswith("*."):
                value, how = value[1:], "-m end -i"
            config_lines.append(f"    acl {acl_name} {fetch} {how} {protection.argument(value)}")
            if fe.mode == "http" and rule.rule_type in {"path", "path_prefix"}:
                match = "str" if rule.rule_type == "path" else "beg"
                config_lines.append(
                    f"    acl {acl_name} {protection.CLEAN_PATH} -m {match} -i "
                    f"{protection.argument(protection.plain_path(value))}"
                )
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
        config_lines.append(f"backend rpm_tls_terminate_{frontend.id}")
        config_lines.append("    mode tcp")
        config_lines.append(
            f"    server local_tls 127.0.0.1:{internal_port} send-proxy-v2"
        )
        config_lines.append("")

    for route in sorted(passthrough_routes, key=lambda item: item.id):
        config_lines.append(f"backend rpm_pt_tls_{route.id}")
        config_lines.append("    mode tcp")
        server_line = (
            f"    server passthrough_target {target(route.target_address, route.target_port)}"
        )
        if route.health_check:
            server_line += " check"
        config_lines.append(server_line)
        config_lines.append("")
        if route.forward_acme:
            config_lines.append(f"backend rpm_pt_acme_{route.id}")
            config_lines.append("    mode http")
            acme_address = route.acme_address or route.target_address
            config_lines.append(
                f"    server acme_target {target(acme_address, route.acme_port)}"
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
            config_lines.append(f"    option httpchk GET {protection.argument(be.health_check_uri.partition('#')[0] or '/')}")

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
                srv_line += backend_tls_options(be, srv)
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


def _has_quic() -> bool:
    from . import supports_http3

    return supports_http3("haproxy")


def _companion_lines(topology: Topology, values: dict) -> list[str]:
    """What the nginx beside HAProxy does. It travels inside this file, so that
    reviews, restore points and rollbacks cover it as well."""
    from . import nginx, plan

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
    storage.TMP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            prefix="haproxy-validation-",
            suffix=".cfg",
            dir=storage.TMP_DIR,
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
        message = run_helper("apply", text_input=config_text, timeout=60)
        return True, message or "Config applied successfully"
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def apply_and_reload_config(config_text: str) -> tuple[bool, str]:
    valid, msg = validate_config(config_text)
    if not valid:
        return False, f"Config validation failed: {msg}"
    try:
        message = run_helper("apply-reload", text_input=config_text, timeout=120)
        return True, message or "Config applied and HAProxy reloaded"
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def check_policy(config_text: str) -> tuple[bool, str]:
    """Ask the privileged helper whether it would accept this configuration."""
    try:
        return True, run_helper("check", text_input=config_text, timeout=40)
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def live_config_uses(path: str) -> bool:
    """Whether the running configuration loads this file, also via crt-lists."""
    try:
        config = Path(CONFIG).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    texts = [config]
    for crt_list in _crt_lists_referenced_by(config):
        try:
            texts.append(crt_list.read_text(encoding="utf-8"))
        except OSError:
            continue
    return any(path in text.split() for text in texts)


def control(action: str) -> tuple[bool, str]:
    try:
        message = run_helper(action, timeout=60)
        return True, message or f"HAProxy {action} completed"
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
