"""Per-service protection rendered into HAProxy backend rules."""

import hmac
import html
import re
import subprocess
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

from . import models, passes

# Runtime tables: filled over the admin socket, so nothing has to be reloaded.
BLOCKED_TABLE = "rpm_blocked"
REVOKED_TABLE = "rpm_revoked"
PORTAL_BACKEND = "rpm_portal"
PORTAL_ADDRESS = ("127.0.0.1", 8405)
# Host name under which nginx and Caddy ask whether a request may pass. Visitors only
# ever reach the portal through the names of the sign-in and status pages.
CHECK_HOST = "check.rpm.internal"
_IS_BLOCKED = f"{{ src,ipmask(32,64),in_table({BLOCKED_TABLE}) }}"
BLOCKED_CONNECTION = f"tcp-request connection reject if {_IS_BLOCKED}"
BLOCKED_REQUEST = f"http-request reject if {_IS_BLOCKED}"

# A browser may reuse its connection to one site for another name of the same
# certificate. Requests for a name that is passed through undecrypted then end up
# here; 421 makes the browser open a connection of its own.
MISDIRECTED = (
    'http-request return status 421 content-type "text/plain; charset=utf-8" '
    'string "Misdirected Request" if { hdr(host),host_only '
)


def misdirected_lines(domains: list[str]) -> list[str]:
    exact = [name for name in domains if not name.startswith("*.")]
    wildcard = [name[1:] for name in domains if name.startswith("*.")]
    lines = [f"    {MISDIRECTED}-i {' '.join(exact)} }}"] if exact else []
    if wildcard:
        lines.append(f"    {MISDIRECTED}-m end -i {' '.join(wildcard)} }}")
    return lines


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


@dataclass(frozen=True)
class Portal:
    """Where people sign in, for which domain, and the public status address."""

    host: str
    domain: str
    status_host: str
    mcp_host: str = ""

    @property
    def hosts(self) -> list[str]:
        return [name for name in (self.host, self.status_host, self.mcp_host) if name]


def portal_settings(values: dict) -> Portal | None:
    portal = Portal(
        values.get("portal_host", ""), values.get("portal_domain", ""), values.get("status_host", ""),
        values.get("mcp_host", ""),
    )
    return portal if portal.hosts else None


def shared_lines(portal: Portal | None) -> list[str]:
    lines = [
        f"backend {BLOCKED_TABLE}",
        "    stick-table type ipv6 size 100k expire 24d store gpc0",
        "",
    ]
    if portal and portal.host:
        lines += [
            f"backend {REVOKED_TABLE}",
            "    stick-table type string len 40 size 100k expire 24d store gpc0",
            "",
        ]
    if portal:
        host, port = PORTAL_ADDRESS
        lines += [
            f"backend {PORTAL_BACKEND}",
            "    mode http",
            "    http-request set-header X-Real-IP %[src]",
            f"    server portal {host}:{port}",
            "",
        ]
    return lines


def lookalikes(*names: str) -> list[str]:
    """Many applications read "Remote_User" as "Remote-User", so a visitor must not send that either."""
    found = []
    for name in names:
        first, *rest = name.split("-")
        spellings = [first]
        for part in rest:
            spellings = [f"{start}{mark}{part}" for start in spellings for mark in "-_"]
        found += [item for item in spellings if item != name]
    return found


FORWARDED = ("X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto")


# What other sign-in pages tell an application about its visitor. Here only Remote-User is true.
IDENTITY = (
    *(f"Remote-{name}" for name in ("User", "Groups", "Email", "Name")),
    *(f"X-Forwarded-{name}" for name in ("User", "Email", "Groups", "Preferred-Username", "Access-Token")),
    *(f"X-Auth-Request-{name}" for name in ("User", "Email", "Groups", "Preferred-Username", "Access-Token")),
    "X-WebAuth-User", "X-Remote-User",
)
CLAIMS = tuple(dict.fromkeys(name for item in IDENTITY for name in (item, *lookalikes(item))))
CLAIMS_LINE = f"http-request del-header ^({'|'.join(name.lower().replace('-', '[-_]') for name in IDENTITY)})$ -m reg"


def _del_lookalikes(*names: str) -> str:
    return f"    http-request del-header ^({'|'.join(lookalikes(*names)).lower()})$ -m reg"


def _sign_in_lines(backend: models.Backend, portal: Portal) -> list[str]:
    """Check the signed pass inside HAProxy; the manager is not asked per request."""
    cookie, key = passes.COOKIE, passes.public_key_path()
    lines = [
        f"    http-request set-var(txn.rpm_pass) req.cook({cookie})",
        "    http-request set-var(txn.rpm_ok) bool(true) "
        f"if {{ var(txn.rpm_pass),jwt_verify(RS256,{key}) -m int 1 }}",
        "    http-request set-var(txn.rpm_until) var(txn.rpm_pass),jwt_payload_query('$.exp','int')",
        "    http-request set-var(txn.rpm_session) var(txn.rpm_pass),jwt_payload_query('$.sid')",
        "    http-request set-var(txn.rpm_user) var(txn.rpm_pass),jwt_payload_query('$.sub')",
        "    http-request unset-var(txn.rpm_ok) if { date,sub(txn.rpm_until) -m int ge 0 }",
        f"    http-request unset-var(txn.rpm_ok) if {{ var(txn.rpm_session),in_table({REVOKED_TABLE}) }}",
    ]
    signed_in = "{ var(txn.rpm_ok) -m bool }"
    ask = f"!{signed_in}"
    if backend.sso_open_paths:
        # An application may read "/api/../admin" differently, so odd paths stay closed.
        lines += [
            f"    acl rpm_open path_beg {backend.sso_open_paths}",
            r"    acl rpm_odd path_sub -i .. // %2e %2f %5c \\",
            "    http-request set-var(txn.rpm_open) bool(true) if rpm_open !rpm_odd",
        ]
        ask += " !{ var(txn.rpm_open) -m bool }"
    lines += [
        f"    http-request redirect code 302 location https://{portal.host}/?to="
        "https%%3A%%2F%%2F%[req.hdr(host),url_enc]%[pathq,url_enc] "
        f"if {ask} {{ method GET }} {{ req.hdr(accept) -m sub text/html }}",
        f"    http-request deny deny_status 401 if {ask}",
    ]
    if backend.sso_users:
        lines.append(
            f"    http-request deny deny_status 403 if {signed_in} "
            f"!{{ var(txn.rpm_user) -m str {backend.sso_users} }}"
        )
    lines += [
        f"    {CLAIMS_LINE}",
        f"    http-request set-header Remote-User %[var(txn.rpm_user)] if {signed_in}",
    ]
    return lines


def _hide_pass_lines() -> list[str]:
    """Applications must never see the pass that opens all the others."""
    return [
        # HAProxy 3.2 answers 500 when a replacement leaves nothing of the header.
        f"    http-request del-header Cookie if {{ req.fhdr(cookie) -m reg ^\\ *{passes.COOKIE}=[^;]*$ }}",
        f"    http-request replace-header Cookie (^|.*;\\ *){passes.COOKIE}=[^;]*(;\\ *(.*))?$ \\1\\3",
        # An application can add a second one to its own site, honest browsers never send two.
        f"    http-request del-header Cookie if {{ req.fhdr(cookie) -m reg (^|;)\\ *{passes.COOKIE}= }}",
        "    http-request del-header Cookie if { req.hdr(cookie) -m len 0 }",
    ]


def hash_password(password: str) -> str:
    result = subprocess.run(
        ["openssl", "passwd", "-6", "-stdin"],
        input=password, capture_output=True, text=True, timeout=10, check=False,
    )
    value = result.stdout.strip()
    if result.returncode != 0 or not value.startswith("$6$"):
        raise ValueError("Could not hash the password")
    return value


def verify_password(password: str, stored: str) -> bool:
    match = re.fullmatch(r"\$([156])\$([A-Za-z0-9./]{1,16})\$[A-Za-z0-9./]+", stored)
    if not match or "\n" in password or "\0" in password:
        return False
    result = subprocess.run(
        ["openssl", "passwd", f"-{match[1]}", "-salt", match[2], "-stdin"],
        input=password, capture_output=True, text=True, timeout=10, check=False,
    )
    return result.returncode == 0 and hmac.compare_digest(result.stdout.strip(), stored)


def userlist_name(backend: models.Backend) -> str:
    return f"rpm_users_{backend.id}"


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


def argument(value: str) -> str:
    """One word of the configuration, quoted only when it has to be."""
    return _quoted(value) if re.search(r"""[\s"'\\#]""", value) else value


# The path the way applications read it: "%61" is "a", and several slashes are one. A percent
# sign without a number would make url_dec give up, and so would a text that no longer fits its buffer.
CLEAN_PATH = "var(txn.rpm_path)"
LONGEST_PATH = 4096
_ODD_SEGMENT = _quoted(r"(^|[/\\])\.\.?([/\\]|$)")


def path_lines(paths: list[str]) -> list[str]:
    """Another spelling of a path must not lead past its rule."""
    if not paths:
        return []
    # "/open/../admin" may be one page for the rules and another one for the application.
    names = dict.fromkeys(plain_path(path).rstrip("/").rpartition("/")[2] for path in paths)
    parts = " ".join(argument(name) for name in names if name)
    return [
        "    http-request set-var(txn.rpm_path) "
        """path,'regsub("%(?![0-9A-Fa-f]{2})",%25,g)',url_dec,'regsub("//+",/,g)'""",
        # Without a cleaned path no rule would match, and the visitor would end up at a service with fewer checks.
        f"    http-request deny deny_status 414 if {{ path -m len gt {LONGEST_PATH} }}",
        *([f"    http-request deny deny_status 400 if {{ {CLEAN_PATH} -m reg {_ODD_SEGMENT} }} "
           f"{{ {CLEAN_PATH} -m sub -i -- {parts} }}"] if parts else []),
        f"    http-request deny deny_status 400 if {{ path -m found }} !{{ {CLEAN_PATH} -m len gt 0 }}",
    ]


def plain_path(path: str) -> str:
    """The path of a rule as it looks after decoding."""
    try:
        plain = unquote_to_bytes(path).decode()
    except UnicodeDecodeError:
        return path
    return re.sub("//+", "/", plain) if plain.isprintable() else path


def rule_lines(backend: models.Backend, portal: Portal | None = None) -> list[str]:
    """Order matters: network, rate, sign-in, password, maintenance, then headers."""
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
    if backend.sso:
        if not portal or not portal.host:
            raise ValueError(
                f"'{backend.name}' asks visitors to sign in, but the sign-in page has no address yet"
            )
        lines += _sign_in_lines(backend, portal)
    if portal and portal.host:
        lines += _hide_pass_lines()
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
            _del_lookalikes(*FORWARDED),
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
