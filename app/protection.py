"""Per-service protection rendered into HAProxy backend rules."""

import html
import subprocess

from . import models

COMPRESSED_TYPES = (
    "text/html text/plain text/css text/javascript application/javascript "
    "application/json application/xml image/svg+xml"
)
MAINTENANCE_PAGE = (
    "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
    "<title>503</title><style>body{{margin:0;min-height:100vh;display:grid;place-items:center;"
    "font:18px/1.5 system-ui,sans-serif;background:#d8e0da;color:#14302c}}"
    "p{{max-width:32em;padding:2em;border-left:6px solid #2446c4}}</style><p>{message}</p>"
)
DEFAULT_MESSAGE = "Maintenance in progress. Please come back in a few minutes."


def hash_password(password: str) -> str:
    result = subprocess.run(
        ["openssl", "passwd", "-6", "-stdin"],
        input=password, capture_output=True, text=True, timeout=10, check=False,
    )
    value = result.stdout.strip()
    if result.returncode != 0 or not value.startswith("$6$"):
        raise ValueError("Could not hash the password")
    return value


def userlist_name(backend: models.Backend) -> str:
    return f"hpm_users_{backend.id}"


def userlist_lines(backends: list[models.Backend]) -> list[str]:
    lines = []
    for backend in backends:
        if backend.mode != "http" or not backend.auth_credentials:
            continue
        lines.append(f"userlist {userlist_name(backend)}")
        for item in backend.auth_credentials:
            lines.append(f"    user {item['username']} password {item['hash']}")
        lines.append("")
    return lines


def _quoted(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
    return f'"{escaped}"'


def rule_lines(backend: models.Backend) -> list[str]:
    """Order matters: network, request rate, password, maintenance, then headers."""
    networks = " ".join(backend.networks)
    if backend.mode != "http":
        return [f"    tcp-request content reject unless {{ src {networks} }}"] if networks else []

    lines = []
    if networks:
        lines.append(f"    http-request deny deny_status 403 unless {{ src {networks} }}")
    if backend.rate_limit:
        lines += [
            "    stick-table type ipv6 size 100k expire 2m store http_req_rate(1m)",
            "    http-request track-sc2 src",
            "    http-request deny deny_status 429 "
            f"if {{ sc_http_req_rate(2) gt {backend.rate_limit} }}",
        ]
    if backend.auth_credentials:
        lines += [
            f"    http-request auth realm {backend.name} "
            f"unless {{ http_auth({userlist_name(backend)}) }}",
            # The application must not receive the password of the outer gate.
            "    http-request del-header Authorization",
        ]
    if backend.maintenance:
        page = MAINTENANCE_PAGE.format(
            message=html.escape(backend.maintenance_message or DEFAULT_MESSAGE).replace("\n", "<br>")
        )
        lines.append(
            '    http-request return status 503 content-type "text/html; charset=utf-8" '
            f"hdr Retry-After 300 hdr Cache-Control no-store string {_quoted(page)}"
        )
    if backend.forward_headers:
        lines += [
            "    option forwardfor",
            "    http-request set-header X-Real-IP %[src]",
            "    http-request set-header X-Forwarded-Host %[req.hdr(host)]",
            "    http-request set-header X-Forwarded-Proto https if { ssl_fc }",
            "    http-request set-header X-Forwarded-Proto http unless { ssl_fc }",
        ]
    if backend.security_headers:
        lines += [
            '    http-response set-header Strict-Transport-Security "max-age=31536000" if { ssl_fc }',
            "    http-response set-header X-Content-Type-Options nosniff",
            "    http-response set-header X-Frame-Options SAMEORIGIN",
            "    http-response set-header Referrer-Policy strict-origin-when-cross-origin",
        ]
    if backend.compression:
        lines += [
            "    compression algo gzip",
            f"    compression type {COMPRESSED_TYPES}",
        ]
    return lines
