import re
import ipaddress
from typing import Annotated, Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator
from datetime import datetime


NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
DOMAIN_RE = re.compile(
    r"^(?:\*\.)?(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$"
)
SERVER_NAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
NO_TIMEOUT = "24d"
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}$")
SECTION_HEADERS = {
    "global", "defaults", "frontend", "backend", "listen", "program",
    "resolvers", "peers", "userlist", "mailers", "ring", "cache", "http-errors",
    "crt-store", "acme", "traces", "log-forward", "log-profile", "fcgi-app",
}
# Early feedback only: the privileged helper enforces the complete policy on the
# whole generated configuration.
BLOCKED_DIRECTIVES = {
    "external-check", "setenv", "presetenv", "resetenv", "unsetenv",
    "user", "group", "uid", "gid", "chroot", "pidfile", "module-load",
    "module-path", "server-state-file", "server-state-base",
    "insecure-fork-wanted", "insecure-setuid-wanted",
}
BLOCKED_PREFIXES = ("lua-", "ssl-engine", "ssl-provider", ".")


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def _single_line(value: str, field_name: str, max_length: int = 255) -> str:
    value = value.strip()
    if not value:
        raise ValueError(f"{field_name} must not be empty")
    if len(value) > max_length:
        raise ValueError(f"{field_name} is too long")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"{field_name} contains control characters")
    if "\n" in value or "\r" in value:
        raise ValueError(f"{field_name} must be a single line")
    return value


def _proxy_name(value: str) -> str:
    value = _single_line(value, "name", 100)
    if not NAME_RE.fullmatch(value):
        raise ValueError("name may contain only letters, numbers, '.', '_' and '-'")
    return value


def is_reserved_name(name: str) -> bool:
    """Names of the parts the manager writes into the configuration by itself. Services and
    entries of older releases may have one, so this is asked for new names only."""
    return name.lower() in {"stats", "acme_challenge"} or name.lower().startswith("rpm_")


def _new_name(value: str) -> str:
    value = _proxy_name(value)
    if is_reserved_name(value):
        raise ValueError(f"the name '{value}' is used by the manager itself; choose another one")
    return value


def _address(value: str, field_name: str = "address") -> str:
    """An IP address or a host name, also in the notations of HAProxy such as ipv4@10.0.0.5 or unix@/run/app.sock."""
    value = _single_line(value, field_name, 255)
    if any(char.isspace() for char in value):
        raise ValueError(f"{field_name} must not contain whitespace")
    host = re.sub(r"^[a-z0-9+]+@", "", value)
    if not re.fullmatch(r"/?[A-Za-z0-9_][A-Za-z0-9_.-]*|/[A-Za-z0-9_./-]+", host):
        bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
        if not re.fullmatch(r"[A-Za-z0-9_.:%-]+", bare) or not _is_ip_address(bare):
            raise ValueError(
                f"{field_name} must be an IP address or a host name, without http://, a port or a path"
            )
    return value


def _bind_address(value: str) -> str:
    value = _single_line(value, "bind_address", 255)
    if any(char.isspace() for char in value):
        raise ValueError("bind_address must not contain whitespace")
    # Several addresses are possible: 10.0.0.1:80,10.0.0.2 gets the port of the entry at the end.
    *others, last = value.split(",")
    if re.sub(r"^[a-z0-9+]+@", "", last) not in {"", "*"}:
        _address(last, "bind_address")
    if any(not re.fullmatch(r"[A-Za-z0-9_.:*%@/+\[\]-]+", item) for item in others):
        raise ValueError("bind_address contains characters that no address has")
    return value


def _rule_path(value: str) -> str:
    """A path that a request can have."""
    if not value.startswith("/"):
        raise ValueError(f"'{value}' is not a path: it has to begin with /")
    if any(char in "?#\"\\" for char in value):
        raise ValueError(f"'{value}' cannot be a path: leave out everything from ? or # on, and quotes and backslashes")
    return value


def _domain(value: str, allow_wildcard: bool = True) -> str:
    value = _single_line(value.lower().rstrip("."), "domain", 253)
    if not allow_wildcard and value.startswith("*."):
        raise ValueError("wildcard domains are not supported by the webroot challenge")
    if not DOMAIN_RE.fullmatch(value):
        raise ValueError("invalid DNS domain")
    return value


def _own_directives(value: str) -> str:
    """Directives for nginx and Caddy; the root helper decides what they may do."""
    if len(value) > 20_000:
        raise ValueError("directives are too long")
    if any(ord(char) < 32 and char not in "\t\r\n" for char in value):
        raise ValueError("directives contain control characters")
    if re.search(r"(?m)^\s*import\b|# rpm:", value):
        raise ValueError("'import' and markers of the manager are not allowed")
    return value


def _extra_config(value: str) -> str:
    if len(value) > 16_384:
        raise ValueError("extra_config is too long")
    clean_lines = []
    for raw_line in value.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if any(ord(char) < 32 and char != "\t" for char in line):
            raise ValueError("extra_config contains control characters")
        words = line.lower().split()
        if words[0].startswith("#"):
            clean_lines.append(line)
            continue
        if words[0] in {"no", "default"} and len(words) > 1:
            words = words[1:]
        directive = words[0]
        if any(char in "\\\"'" for char in directive):
            raise ValueError("directive names must not contain quotes or escapes")
        if (
            directive in SECTION_HEADERS
            or directive in BLOCKED_DIRECTIVES
            or directive.startswith(BLOCKED_PREFIXES)
            or words[:2] == ["stats", "socket"]
            or words[:2] == ["option", "external-check"]
        ):
            raise ValueError(f"directive '{directive}' is not allowed in extra_config")
        clean_lines.append(line)
    return "\n".join(clean_lines)


# Compared with what somebody types later, so a space at the end has to stay.
Secret = Annotated[str, StringConstraints(strip_whitespace=False)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ServerFields(StrictModel):
    name: str
    address: str
    port: int = Field(ge=1, le=65535)
    weight: int = Field(default=100, ge=0, le=256)
    max_connections: int = Field(default=0, ge=0, le=10_000_000)
    check: bool = True
    ssl: bool = False
    enabled: bool = True

    _validate_name = field_validator("name")(_proxy_name)


def _container(value: str | None) -> str | None:
    if value and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,140}:\d{1,5}", value):
        raise ValueError("a container is written as name:port")
    return value


class ServerCreate(ServerFields):
    # Left out by programs that do not know it: then it stays as long as the address does.
    container: Optional[str] = None

    _validate_address = field_validator("address")(_address)
    _validate_container = field_validator("container")(_container)


class ServerOut(ServerFields):
    # Older releases accepted more, and what they saved has to stay readable.
    id: int
    backend_id: int
    container: str = ""

    model_config = {"from_attributes": True}


class ServiceUser(StrictModel):
    """Password of a protected service; omitted to keep the stored one."""

    username: str
    password: Optional[Secret] = Field(default=None, max_length=256)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", value):
            raise ValueError("user names may contain letters, digits and _ . @ -")
        return value


class ProtectionFields(StrictModel):
    forward_headers: bool = False
    security_headers: bool = False
    compression: bool = False
    maintenance: bool = False
    maintenance_message: str = Field(default="", max_length=300)
    rate_limit: int = Field(default=0, ge=0, le=1_000_000)
    allow_networks: str = Field(default="", max_length=1200)
    auth_users: list[ServiceUser] = Field(default_factory=list, max_length=50)
    title: str = Field(default="", max_length=80)
    sso: bool = False
    sso_users: str = Field(default="", max_length=2000)
    sso_open_paths: str = Field(default="", max_length=1000)
    status_page: bool = False

    @field_validator("title")
    @classmethod
    def validate_title(cls, value: str) -> str:
        return _single_line(value, "title", 80) if value.strip() else ""

    @field_validator("sso_users")
    @classmethod
    def validate_sso_users(cls, value: str) -> str:
        names = value.lower().replace(",", " ").split()
        for name in names:
            if not re.fullmatch(r"[a-z0-9_.-]{1,64}", name):
                raise ValueError(f"'{name}' is not a valid user name")
        return " ".join(dict.fromkeys(names))

    @field_validator("sso_open_paths")
    @classmethod
    def validate_open_paths(cls, value: str) -> str:
        paths = value.split()
        for path in paths:
            if not re.fullmatch(r"/[A-Za-z0-9._~!&+=:@/-]+", path) or ".." in path or "//" in path:
                raise ValueError(f"'{path}' is not a path such as /api/")
        return " ".join(dict.fromkeys(paths))

    @field_validator("maintenance_message")
    @classmethod
    def validate_message(cls, value: str) -> str:
        if any(ord(char) < 32 and char != "\n" for char in value):
            raise ValueError("maintenance_message contains control characters")
        return value.replace("\r", "")

    @field_validator("allow_networks")
    @classmethod
    def validate_networks(cls, value: str) -> str:
        return _networks(value)

    @field_validator("auth_users")
    @classmethod
    def validate_users(cls, value: list[ServiceUser]) -> list[ServiceUser]:
        if len({item.username for item in value}) != len(value):
            raise ValueError("user names must be unique")
        return value


class BackendCreate(ProtectionFields):
    name: str
    mode: Literal["http", "tcp", "udp"] = "http"
    balance: Literal["roundrobin", "leastconn", "source", "uri", "first", "random"] = "roundrobin"
    health_check: bool = True
    health_check_interval: str = "5s"
    health_check_uri: str = "/"
    ssl_to_backend: bool = False
    ssl_verify: bool = False
    ssl_server_name: str = ""
    sticky_sessions: bool = False
    udp_timeout: int = Field(default=60, ge=1, le=86_400)
    enabled: bool = True
    extra_config: str = ""
    extra_nginx: str = ""
    extra_caddy: str = ""
    servers: list[ServerCreate] = Field(default_factory=list, max_length=500)

    _validate_name = field_validator("name")(_proxy_name)
    _validate_extra = field_validator("extra_config")(_extra_config)
    _validate_own = field_validator("extra_nginx", "extra_caddy")(_own_directives)

    @field_validator("health_check_interval")
    @classmethod
    def validate_interval(cls, value: str) -> str:
        value = _single_line(value, "health_check_interval", 20)
        if not re.fullmatch(r"\d+(?:ms|s|m|h|d)", value):
            raise ValueError("health_check_interval must look like 500ms, 5s, 2m or 1h")
        return value

    @field_validator("ssl_server_name")
    @classmethod
    def validate_ssl_server_name(cls, value: str) -> str:
        value = value.strip().lower().rstrip(".")
        if value and not SERVER_NAME_RE.fullmatch(value):
            raise ValueError("ssl_server_name must be a host name")
        return value

    @model_validator(mode="after")
    def validate_server_names(self):
        names = [server.name for server in self.servers]
        for name in names:
            if names.count(name) > 1:
                raise ValueError(f"two servers are called '{name}'; every server needs a name of its own")
        return self

    @model_validator(mode="after")
    def validate_datagrams(self):
        if self.mode == "udp":
            # HAProxy never sees these packets, and there is no TLS over them to end.
            self.extra_config = ""
            self.ssl_to_backend = self.ssl_verify = self.sticky_sessions = False
            for server in self.servers:
                server.ssl = False
        return self

    @model_validator(mode="after")
    def validate_ssl_verification(self):
        if self.ssl_verify and not self.ssl_server_name:
            for server in self.servers:
                if (self.ssl_to_backend or server.ssl) and _is_ip_address(server.address):
                    raise ValueError(
                        f"server '{server.name}' is an IP address: ssl_server_name is "
                        "required to verify its certificate"
                    )
        return self

    @field_validator("health_check_uri")
    @classmethod
    def validate_health_uri(cls, value: str) -> str:
        value = _single_line(value, "health_check_uri", 255)
        if not value.startswith("/") or any(char.isspace() for char in value):
            raise ValueError("health_check_uri must be a path without whitespace")
        return value.partition("#")[0]  # the rest never reaches a server


class BackendOut(BaseModel):
    id: int
    name: str
    mode: str
    balance: str
    health_check: bool
    health_check_interval: str
    health_check_uri: str
    ssl_to_backend: bool
    ssl_verify: bool
    ssl_server_name: str
    udp_timeout: int = 60
    sticky_sessions: bool
    enabled: bool
    extra_config: str
    extra_nginx: str
    extra_caddy: str
    forward_headers: bool
    security_headers: bool
    compression: bool
    maintenance: bool
    maintenance_message: str
    rate_limit: int
    allow_networks: str
    auth_users: list[dict] = Field(default_factory=list)
    title: str = ""
    sso: bool = False
    sso_users: str = ""
    sso_open_paths: str = ""
    status_page: bool = False
    servers: list[ServerOut] = Field(default_factory=list)
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class RoutingRuleCreate(StrictModel):
    backend_id: int
    rule_type: Literal["sni", "host", "path", "path_prefix"]
    match_value: str
    match_host: str = ""
    priority: int = Field(default=0, ge=0, le=100_000)

    @field_validator("match_value")
    @classmethod
    def validate_match_value(cls, value: str) -> str:
        value = _single_line(value, "match_value", 255)
        if any(char.isspace() for char in value):
            raise ValueError("match_value must not contain whitespace")
        return value

    def refuse_hopeless(self) -> None:
        """Values that no request can ever have. Rules from older releases may contain them,
        so this is asked for new rules only."""
        if self.rule_type in {"path", "path_prefix"}:
            _rule_path(self.match_value)
        elif not SERVER_NAME_RE.fullmatch(self.match_value.lower().removeprefix("*.")):
            raise ValueError(f"'{self.match_value}' is not a host name such as app.example.com")

    @field_validator("match_host")
    @classmethod
    def validate_match_host(cls, value: str) -> str:
        value = value.strip().lower()
        if value and not SERVER_NAME_RE.fullmatch(value):
            raise ValueError("match_host must be a host name")
        return value

    @model_validator(mode="after")
    def validate_host_condition(self):
        if self.rule_type in {"sni", "host"}:
            self.match_host = ""
        return self


class RoutingRuleOut(RoutingRuleCreate):
    id: int
    frontend_id: int

    model_config = {"from_attributes": True}


class FrontendCreate(StrictModel):
    name: str
    bind_address: str = "*"
    bind_port: int = Field(ge=1, le=65535)
    mode: Literal["http", "tcp", "udp"] = "http"
    ssl_enabled: bool = False
    ssl_cert_id: Optional[int] = None
    ssl_crt_list: bool = False
    ssl_certificate_set_id: Optional[int] = Field(default=None, gt=0)
    ssl_certificate_ids: list[int] = Field(default_factory=list, max_length=100)
    ssl_default_certificate_id: Optional[int] = None
    ssl_strict_sni: bool = False
    http_to_https: bool = False
    http3: bool = False
    rdp: bool = False
    default_backend_id: Optional[int] = None
    maxconn: int = Field(default=10000, ge=1, le=10_000_000)
    enabled: bool = True
    extra_config: str = ""
    extra_nginx: str = ""
    extra_caddy: str = ""
    routing_rules: list[RoutingRuleCreate] = Field(default_factory=list, max_length=1000)

    _validate_name = field_validator("name")(_proxy_name)
    _validate_extra = field_validator("extra_config")(_extra_config)
    _validate_own = field_validator("extra_nginx", "extra_caddy")(_own_directives)

    _validate_bind_address = field_validator("bind_address")(_bind_address)

    @model_validator(mode="after")
    def validate_ssl_configuration(self):
        if self.mode == "udp":
            if self.routing_rules:
                raise ValueError("A UDP entry has no names to choose by: it leads to one service")
            self.ssl_enabled = self.ssl_crt_list = self.http_to_https = False
            self.ssl_cert_id = None
            self.extra_config = ""
        self.rdp = self.rdp and self.mode == "tcp"
        if self.rdp:
            # The computers encrypt by themselves, with their own certificates.
            self.ssl_enabled = self.ssl_crt_list = self.http_to_https = False
            self.ssl_cert_id = None
        self.http3 = self.http3 and self.mode == "http" and self.ssl_enabled
        if len(set(self.ssl_certificate_ids)) != len(self.ssl_certificate_ids):
            raise ValueError("ssl_certificate_ids must be unique")
        if any(item <= 0 for item in self.ssl_certificate_ids):
            raise ValueError("ssl_certificate_ids must contain positive integers")
        if self.ssl_enabled:
            if self.ssl_crt_list:
                has_named_set = self.ssl_certificate_set_id is not None
                if has_named_set:
                    # Answers list the members of the set; sending them back is no second choice.
                    self.ssl_certificate_ids = []
                has_inline_set = bool(self.ssl_certificate_ids)
                if has_named_set == has_inline_set:
                    raise ValueError(
                        "Select exactly one named certificate set or one legacy inline set"
                    )
                if has_inline_set:
                    if self.ssl_default_certificate_id is None:
                        self.ssl_default_certificate_id = self.ssl_certificate_ids[0]
                    if self.ssl_default_certificate_id not in self.ssl_certificate_ids:
                        raise ValueError(
                            "ssl_default_certificate_id must be part of ssl_certificate_ids"
                        )
            elif not self.ssl_cert_id:
                raise ValueError("SSL frontend requires a certificate")
        if not self.ssl_enabled:
            # Otherwise the certificate could never be deleted: it would count as used.
            self.ssl_cert_id = None
            self.ssl_crt_list = False
        if not self.ssl_crt_list:
            self.ssl_certificate_set_id = None
            self.ssl_certificate_ids = []
            self.ssl_default_certificate_id = None
            self.ssl_strict_sni = False
        elif self.ssl_certificate_set_id is not None:
            self.ssl_certificate_ids = []
            self.ssl_default_certificate_id = None
        return self


class FrontendOut(BaseModel):
    id: int
    name: str
    bind_address: str
    bind_port: int
    mode: str
    ssl_enabled: bool
    ssl_cert_id: Optional[int] = None
    ssl_crt_list: bool
    ssl_certificate_set_id: Optional[int] = None
    ssl_certificate_ids: list[int] = Field(default_factory=list)
    ssl_default_certificate_id: Optional[int] = None
    ssl_strict_sni: bool = False
    http_to_https: bool
    http3: bool = False
    rdp: bool = False
    default_backend_id: Optional[int] = None
    maxconn: int
    enabled: bool
    extra_config: str
    extra_nginx: str
    extra_caddy: str
    routing_rules: list[RoutingRuleOut] = Field(default_factory=list)
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class FrontendEnabledUpdate(StrictModel):
    enabled: bool


class FrontendImport(StrictModel):
    """Frontend fields accepted by config import.

    Imported configurations carry certificate files that are not registered in
    the database yet, so SSL frontends are accepted without a certificate
    reference. The operator attaches certificates in the UI afterwards.
    """

    name: str
    bind_address: str = "*"
    bind_port: int = Field(ge=1, le=65535)
    mode: Literal["http", "tcp"] = "http"
    ssl_enabled: bool = False
    ssl_crt_list: bool = False
    ssl_strict_sni: bool = False
    http_to_https: bool = False
    http3: bool = False
    rdp: bool = False
    maxconn: int = Field(default=10000, ge=1, le=10_000_000)
    enabled: bool = True
    extra_config: str = ""
    extra_nginx: str = ""
    extra_caddy: str = ""

    _validate_name = field_validator("name")(_proxy_name)
    _validate_extra = field_validator("extra_config")(_extra_config)
    _validate_own = field_validator("extra_nginx", "extra_caddy")(_own_directives)

    _validate_bind_address = field_validator("bind_address")(_bind_address)


def _passthrough_target(value: str, field_name: str = "target_address") -> str:
    value = _single_line(value, field_name, 255)
    if any(char.isspace() for char in value):
        raise ValueError(f"{field_name} must not contain whitespace")
    normalized = value.lower().strip("[]")
    if normalized == "localhost":
        raise ValueError(f"{field_name} must not point back to this server (localhost)")
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", value):
            raise ValueError(f"{field_name} is not a valid IP address or hostname")
    else:
        if address.is_loopback or address.is_unspecified:
            raise ValueError(f"{field_name} must not point back to this server (localhost)")
    return value


class PassthroughRouteCreate(StrictModel):
    name: str
    frontend_id: int = Field(gt=0)
    domains: list[str] = Field(min_length=1, max_length=100)
    target_address: str
    target_port: int = Field(default=443, ge=1, le=65535)
    health_check: bool = True
    forward_acme: bool = False
    acme_address: Optional[str] = None
    acme_port: int = Field(default=80, ge=1, le=65535)
    enabled: bool = True

    _validate_name = field_validator("name")(_proxy_name)
    _validate_target = field_validator("target_address")(_passthrough_target)

    @field_validator("acme_address")
    @classmethod
    def validate_acme_address(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        return _passthrough_target(value, "acme_address")

    @field_validator("domains")
    @classmethod
    def validate_domains(cls, values: list[str]) -> list[str]:
        normalized = []
        seen = set()
        for value in values:
            domain = _domain(value)
            if domain in seen:
                raise ValueError(f"duplicate domain '{domain}'")
            seen.add(domain)
            normalized.append(domain)
        return normalized

    @model_validator(mode="after")
    def validate_acme_domains(self):
        if self.forward_acme and any(domain.startswith("*.") for domain in self.domains):
            raise ValueError("HTTP-01 forwarding cannot be enabled for wildcard domains")
        return self


class PassthroughRouteOut(PassthroughRouteCreate):
    id: int
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class CertificateCreate(StrictModel):
    domain: str
    san_domains: str = ""
    cert_type: Literal["self-signed", "letsencrypt"] = "self-signed"
    auto_renew: bool = False
    email: str = ""
    challenge_type: Literal["http-01", "dns-01"] = "http-01"
    dns_provider_id: Optional[int] = Field(default=None, gt=0)
    propagation_seconds: int = Field(default=30, ge=10, le=300)

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        return _domain(value)

    @field_validator("san_domains")
    @classmethod
    def validate_sans(cls, value: str) -> str:
        if not value:
            return ""
        domains = [_domain(item) for item in value.split(",") if item.strip()]
        if len(domains) > 100:
            raise ValueError("too many SAN domains")
        return ",".join(dict.fromkeys(domains))

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        if not value:
            return ""
        value = _single_line(value, "email", 320)
        if not EMAIL_RE.fullmatch(value):
            raise ValueError("invalid email address")
        return value

    @model_validator(mode="after")
    def validate_letsencrypt(self):
        if self.cert_type == "letsencrypt":
            _domain(self.domain, allow_wildcard=False)
            for item in self.san_domains.split(","):
                if item:
                    _domain(item, allow_wildcard=self.challenge_type == "dns-01")
            if self.challenge_type == "dns-01" and self.dns_provider_id is None:
                raise ValueError("DNS-01 requires a DNS provider")
            if self.challenge_type == "http-01" and self.dns_provider_id is not None:
                raise ValueError("HTTP-01 must not specify a DNS provider")
            self.auto_renew = True
        elif self.dns_provider_id is not None:
            raise ValueError("DNS providers are supported only for Let's Encrypt certificates")
        return self


class CertificateOut(BaseModel):
    id: int
    domain: str
    san_domains: str
    cert_type: str
    cert_path: str
    key_path: str
    combined_path: str
    expires_at: Optional[datetime] = None
    auto_renew: bool
    challenge_type: Optional[str] = None
    dns_provider_id: Optional[int] = None
    lineage_name: Optional[str] = None
    propagation_seconds: int = 30
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class CertificateSetCreate(StrictModel):
    name: str
    description: str = Field(default="", max_length=2000)
    certificate_ids: list[int] = Field(min_length=1, max_length=100)
    default_certificate_id: int = Field(gt=0)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _single_line(value, "name", 100)

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str) -> str:
        if any(ord(char) < 32 and char not in "\n\r\t" for char in value):
            raise ValueError("description contains control characters")
        return value.strip()

    @model_validator(mode="after")
    def validate_certificates(self):
        if len(set(self.certificate_ids)) != len(self.certificate_ids):
            raise ValueError("certificate_ids must be unique")
        if any(item <= 0 for item in self.certificate_ids):
            raise ValueError("certificate_ids must contain positive integers")
        if self.default_certificate_id not in self.certificate_ids:
            raise ValueError("Default certificate must be part of the certificate set")
        return self


class CertificateSetOut(BaseModel):
    id: int
    name: str
    description: str
    certificate_ids: list[int] = Field(default_factory=list)
    default_certificate_id: int
    frontend_names: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class CertUpload(StrictModel):
    domain: str
    cert_pem: str = Field(min_length=1, max_length=1_000_000)
    key_pem: str = Field(min_length=1, max_length=1_000_000)

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        return _domain(value)

    @field_validator("cert_pem")
    @classmethod
    def validate_cert_pem(cls, value: str) -> str:
        if "-----BEGIN CERTIFICATE-----" not in value:
            raise ValueError("cert_pem does not contain a certificate")
        return value

    @field_validator("key_pem")
    @classmethod
    def validate_key_pem(cls, value: str) -> str:
        if "-----BEGIN" not in value or "PRIVATE KEY-----" not in value:
            raise ValueError("key_pem does not contain a private key")
        return value


class DNSProviderCreate(StrictModel):
    name: str
    provider: Literal["cloudflare", "hostinger"] = "cloudflare"
    zones: list[str] = Field(min_length=1, max_length=20)
    api_token: str = Field(min_length=20, max_length=512)

    _validate_name = field_validator("name")(_proxy_name)

    @field_validator("zones")
    @classmethod
    def validate_zones(cls, values: list[str]) -> list[str]:
        normalized = [_domain(value, allow_wildcard=False) for value in values]
        if len(set(normalized)) != len(normalized):
            raise ValueError("zones must be unique")
        return normalized

    @field_validator("api_token")
    @classmethod
    def validate_api_token(cls, value: str) -> str:
        value = _single_line(value, "api_token", 512)
        if any(char.isspace() for char in value):
            raise ValueError("api_token must not contain whitespace")
        return value


class DNSProviderTokenUpdate(StrictModel):
    zones: list[str] = Field(min_length=1, max_length=20)
    api_token: str = Field(min_length=20, max_length=512)

    @field_validator("zones")
    @classmethod
    def validate_zones(cls, values: list[str]) -> list[str]:
        normalized = [_domain(value, allow_wildcard=False) for value in values]
        if len(set(normalized)) != len(normalized):
            raise ValueError("zones must be unique")
        return normalized

    @field_validator("api_token")
    @classmethod
    def validate_api_token(cls, value: str) -> str:
        value = _single_line(value, "api_token", 512)
        if any(char.isspace() for char in value):
            raise ValueError("api_token must not contain whitespace")
        return value


class DNSProviderPreflight(StrictModel):
    domains: list[str] = Field(min_length=1, max_length=100)

    @field_validator("domains")
    @classmethod
    def validate_domains(cls, values: list[str]) -> list[str]:
        normalized = [_domain(value) for value in values]
        if len(set(normalized)) != len(normalized):
            raise ValueError("domains must be unique")
        return normalized


class DnsSettings(StrictModel):
    automatic: bool
    address: str = Field(default="", max_length=45)

    @field_validator("address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value.strip())) if value.strip() else ""
        except ValueError as exc:
            raise ValueError("address must be an IP address") from exc


class DnsName(StrictModel):
    name: str

    _validate_name = field_validator("name")(_domain)


class DNSProviderOut(BaseModel):
    id: int
    name: str
    provider: str
    zones: list[str]
    token_fingerprint: str
    verified_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class SettingsUpdate(StrictModel):
    global_maxconn: int = Field(ge=1, le=10_000_000)
    timeout_connect: str
    timeout_client: str
    timeout_server: str
    timeout_tunnel: str
    stats_enabled: bool
    stats_port: int = Field(ge=1, le=65535)
    stats_user: str
    stats_pass: Optional[str] = Field(default=None, min_length=8, max_length=256)
    config_backup_limit: int = Field(default=50, ge=5, le=500)
    global_extra: str = ""
    defaults_extra: str = ""

    _validate_global_extra = field_validator("global_extra")(_extra_config)
    _validate_defaults_extra = field_validator("defaults_extra")(_extra_config)

    @field_validator("timeout_connect", "timeout_client", "timeout_server", "timeout_tunnel")
    @classmethod
    def validate_timeout(cls, value: str) -> str:
        value = _single_line(value, "timeout", 20)
        if not re.fullmatch(r"\d+(?:ms|s|m|h|d)", value):
            raise ValueError("timeout must look like 500ms, 5s, 2m or 1h")
        # To HAProxy 0 means no limit, to nginx no time at all. This is the longest both can wait.
        return value if int(re.match(r"\d+", value)[0]) else NO_TIMEOUT

    @field_validator("stats_user")
    @classmethod
    def validate_stats_user(cls, value: str) -> str:
        value = _single_line(value, "stats_user", 100)
        if ":" in value or any(char.isspace() for char in value):
            raise ValueError("stats_user must not contain ':' or whitespace")
        return value

    @field_validator("stats_pass")
    @classmethod
    def validate_stats_pass(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        value = _single_line(value, "stats_pass", 256)
        if ":" in value:
            raise ValueError("stats_pass must not contain ':'")
        return value


class ConfigParseRequest(StrictModel):
    config: str = Field(min_length=1, max_length=2_000_000)


class ConfigImportRequest(ConfigParseRequest):
    clear_existing: bool = False


class BulkSelection(StrictModel):
    ids: list[int] = Field(min_length=1, max_length=500)

    @field_validator("ids")
    @classmethod
    def validate_ids(cls, value: list[int]) -> list[int]:
        if any(item <= 0 for item in value):
            raise ValueError("ids must be positive integers")
        if len(set(value)) != len(value):
            raise ValueError("ids must be unique")
        return sorted(value)


class BulkDeleteConfirm(StrictModel):
    token: str = Field(min_length=20, max_length=16_384)
    confirmation: str = Field(min_length=1, max_length=100)


class AuthModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(AuthModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(default="", max_length=20)


class SecondFactorConfirm(AuthModel):
    secret: str = Field(pattern=r"^[A-Z2-7]{32}$")
    code: str = Field(pattern=r"^\s*\d{3}\s?\d{3}\s*$")
    password: str = Field(min_length=1, max_length=128)


class SecondFactorOff(AuthModel):
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(default="", max_length=32)


class AuthState(BaseModel):
    configured: bool


class UserOut(BaseModel):
    id: int
    username: str
    display_name: str
    role: str
    last_login_at: Optional[datetime] = None
    password_changed_at: datetime
    second_factor: bool = False

    model_config = {"from_attributes": True}


class LoginResponse(BaseModel):
    user: UserOut


class ProfileUpdate(AuthModel):
    display_name: str = Field(min_length=1, max_length=100)


class PasswordChange(AuthModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)
    revoke_other_sessions: bool = True


class UserSessionOut(BaseModel):
    id: int
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    ip_address: str
    user_agent: str
    current: bool = False


class RouteCreate(RoutingRuleCreate):
    frontend_id: int = Field(gt=0)
    first: bool = False


class ServicePublish(ProtectionFields):
    """Everything needed to publish an application in one step."""

    hostname: str
    path: str = "/"
    target: str = Field(min_length=3, max_length=300)
    name: str = ""
    frontend_id: int = Field(gt=0)
    ssl_verify: bool = False
    health_check: bool = True
    # Follow this container ("name:port") instead of staying at the address.
    container: str = ""

    _validate_container = field_validator("container")(_container)

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str) -> str:
        value = value.strip().lower().rstrip(".")
        if not SERVER_NAME_RE.fullmatch(value):
            raise ValueError("hostname must be a host name such as app.example.com")
        return value

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _new_name(value) if value.strip() else ""

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        value = value.strip() or "/"
        if not value.startswith("/") or any(char.isspace() for char in value) or len(value) > 255:
            raise ValueError("path must start with / and contain no spaces")
        return _rule_path(value)


class PortPublish(StrictModel):
    """A TCP or UDP port that leads to one server, in one step."""

    name: str
    protocol: Literal["tcp", "udp", "both"] = "udp"
    port: int = Field(ge=1, le=65535)
    address: str
    target_port: int = Field(ge=1, le=65535)
    udp_timeout: int = Field(default=60, ge=1, le=86_400)
    allow_networks: str = Field(default="", max_length=1200)

    _validate_name = field_validator("name")(_new_name)


class ComputerPublish(StrictModel):
    """A computer for Remote Desktop behind a shared port, chosen by its name."""

    hostname: str
    address: str
    target_port: int = Field(default=3389, ge=1, le=65535)
    port: int = Field(default=3389, ge=1, le=65535)
    convert: bool = False  # an ordinary TCP entry on this port starts to choose by name
    allow_networks: str = Field(default="", max_length=1200)

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str) -> str:
        value = _host_or_empty(value)
        if not value:
            raise ValueError("enter a host name such as pc.example.com")
        return value


EngineName = Literal["haproxy", "nginx", "caddy"]


class EngineChoice(StrictModel):
    engine: EngineName


class EngineInstall(StrictModel):
    channel: Literal["distribution", "project"] = "project"


class ApplyRequest(StrictModel):
    confirm_seconds: int = Field(default=0, ge=0, le=900)
    check_sites: bool = True
    take_over: bool = False


class TraceRequest(StrictModel):
    url: str = Field(min_length=1, max_length=2000)
    source: str = Field(default="", max_length=64)


class ProbeRequest(StrictModel):
    target: str = Field(min_length=3, max_length=300)


class MoveRequest(StrictModel):
    id: str = Field(max_length=220)
    agreed: bool = False  # to everything that will not work or stays closed afterwards


class ContainerSettings(StrictModel):
    """Only what is given changes."""

    automatic: Optional[bool] = None
    hide: Optional[str] = Field(default=None, max_length=300)
    show: Optional[str] = Field(default=None, max_length=300)


class ContainerGroup(StrictModel):
    group: str = Field(min_length=1, max_length=620)


class ServerStateRequest(StrictModel):
    backend: str
    server: str
    state: Literal["ready", "drain", "maint"]

    _validate_names = field_validator("backend", "server")(_proxy_name)


def _host_or_empty(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if value and not SERVER_NAME_RE.fullmatch(value):
        raise ValueError("enter a host name such as login.example.com")
    return value


class PortalSettings(StrictModel):
    host: str = Field(default="", max_length=253)
    domain: str = Field(default="", max_length=253)
    status_host: str = Field(default="", max_length=253)

    _validate_hosts = field_validator("host", "domain", "status_host")(_host_or_empty)

    @model_validator(mode="after")
    def validate_domain(self):
        if self.host:
            self.domain = self.domain or self.host.partition(".")[2]
            if "." not in self.domain:
                raise ValueError("the sign-in page needs a domain such as example.com")
            if not self.host.endswith(f".{self.domain}"):
                raise ValueError(f"the sign-in page must be inside {self.domain}")
        else:
            self.domain = ""
        if self.host and self.host == self.status_host:
            raise ValueError("the status page needs its own address")
        return self


class AssistantSettings(StrictModel):
    host: str = Field(default="", max_length=253)
    anywhere: bool = False

    _validate_host = field_validator("host")(_host_or_empty)


class AssistantsMayKeep(StrictModel):
    allowed: bool


class NodeJoin(StrictModel):
    code: str = Field(min_length=10, max_length=4000)
    name: str = Field(default="", max_length=80)
    address: str = Field(default="", max_length=260)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _single_line(value, "name", 80) if value.strip() else ""


class NodeChange(StrictModel):
    name: str
    address: str = Field(min_length=1, max_length=260)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _single_line(value, "name", 80)


class NodePair(StrictModel):
    secret: str = Field(min_length=20, max_length=100)
    name: str

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _single_line(value, "name", 80)


class NodeProof(StrictModel):
    nonce: str = Field(pattern=r"^[0-9a-f]{64}$")


class NodeAssistant(StrictModel):
    """A call of an assistant that is connected to another manager."""

    tool: str = Field(min_length=1, max_length=100)
    arguments: dict[str, Any]
    level: Literal["read", "draft", "apply"]
    name: str

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _single_line(value, "name", 80)


class AccessKeyCreate(StrictModel):
    name: str
    level: Literal["read", "draft", "apply"] = "draft"
    days: int = Field(default=365, ge=0, le=3650)  # 0: until it is deleted

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _single_line(value, "name", 80)


class PortalUserCreate(StrictModel):
    username: str = Field(min_length=1, max_length=64)
    display_name: str = Field(default="", max_length=100)
    password: Secret = Field(min_length=1, max_length=128)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        value = value.strip().lower()
        if not re.fullmatch(r"[a-z0-9_.-]{1,64}", value):
            raise ValueError("user names contain only letters, digits, '.', '_' and '-'")
        return value


class PortalUserUpdate(StrictModel):
    display_name: str = Field(default="", max_length=100)
    password: Secret = Field(default="", max_length=128)
    is_active: bool = True


def _networks(value: str) -> str:
    networks = []
    for item in re.split(r"[\s,;]+", value.strip()):
        if item:
            try:
                networks.append(str(ipaddress.ip_network(item, strict=False)))
            except ValueError as exc:
                raise ValueError(f"'{item}' is not an IP address or network") from exc
    return " ".join(dict.fromkeys(networks))


class GuardSettings(StrictModel):
    enabled: bool = True
    allow: str = Field(default="", max_length=4000)

    _validate_allow = field_validator("allow")(_networks)


class BlockRequest(StrictModel):
    address: str = Field(min_length=2, max_length=64)
    note: str = Field(default="", max_length=300)
    seconds: int = Field(default=0, ge=0, le=365 * 86400)


class DiscoveryRequest(StrictModel):
    network: str = Field(min_length=7, max_length=40)


class PassphraseRequest(StrictModel):
    passphrase: Secret = Field(min_length=10, max_length=200)


class OffsiteSettings(StrictModel):
    kind: Literal["", "webdav", "sftp"] = ""
    url: str = Field(default="", max_length=1000)
    user: str = Field(default="", max_length=100)
    password: Optional[Secret] = Field(default=None, max_length=300)
    passphrase: Secret = Field(default="", max_length=200)
    keep: int = Field(default=14, ge=1, le=365)
    hour: int = Field(default=3, ge=0, le=23)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        value = value.strip()
        if any(ord(char) <= 32 for char in value):
            raise ValueError("the address must not contain spaces")
        return value

    @field_validator("passphrase")
    @classmethod
    def validate_passphrase(cls, value: str) -> str:
        if value and (len(value) < 10 or any(ord(char) < 32 for char in value)):
            raise ValueError("the passphrase needs at least 10 characters")
        return value


class ReleaseSettings(StrictModel):
    watch: bool


class NotificationSettings(StrictModel):
    telegram_token: Optional[str] = Field(default=None, max_length=200)
    telegram_chat: str = Field(default="", max_length=100)
    webhook: str = Field(default="", max_length=1000)
    language: Literal["en", "ru"] = "en"
    bot: bool = False
    weekly: bool = False

    @field_validator("telegram_token")
    @classmethod
    def validate_token(cls, value: Optional[str]) -> Optional[str]:
        if value and not re.fullmatch(r"\d+:[A-Za-z0-9_-]{20,}", value):
            raise ValueError("this does not look like a Telegram bot token")
        return value

    @model_validator(mode="after")
    def validate_chat(self):
        if self.bot and self.telegram_chat and not re.fullmatch(r"-?\d+", self.telegram_chat):
            raise ValueError("buttons and commands need the number of the chat, a name such as @channel only receives messages")
        return self

    @field_validator("webhook")
    @classmethod
    def validate_webhook(cls, value: str) -> str:
        if value and not re.fullmatch(r"https?://[^\s]+", value):
            raise ValueError("webhook must be an http:// or https:// address")
        return value
