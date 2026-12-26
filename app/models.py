import json

from sqlalchemy import Column, Integer, String, Boolean, ForeignKey, Text, DateTime
from sqlalchemy.orm import relationship
from datetime import datetime, timezone

from .database import Base


class Frontend(Base):
    __tablename__ = "frontends"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), unique=True, nullable=False)
    bind_address = Column(String(50), default="*")
    bind_port = Column(Integer, nullable=False)
    mode = Column(String(10), nullable=False)  # http / tcp / udp
    ssl_enabled = Column(Boolean, default=False)
    ssl_cert_id = Column(Integer, ForeignKey("certificates.id"), nullable=True)
    ssl_crt_list = Column(Boolean, default=False)
    certificate_set_id = Column(
        Integer,
        ForeignKey("certificate_sets.id", ondelete="RESTRICT"),
        nullable=True,
    )
    ssl_strict_sni = Column(Boolean, nullable=False, default=False)
    http_to_https = Column(Boolean, default=False)
    http3 = Column(Boolean, nullable=False, default=False, server_default="0")
    # Remote Desktop: computers are told apart by the name inside the protocol, see rdp.py.
    rdp = Column(Boolean, nullable=False, default=False, server_default="0")
    default_backend_id = Column(Integer, ForeignKey("backends.id"), nullable=True)
    maxconn = Column(Integer, default=10000)
    enabled = Column(Boolean, default=True)
    extra_config = Column(Text, default="")
    # Own directives for the other servers; they replace the translation of extra_config.
    extra_nginx = Column(Text, nullable=False, default="", server_default="")
    extra_caddy = Column(Text, nullable=False, default="", server_default="")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    default_backend = relationship("Backend", foreign_keys=[default_backend_id])
    ssl_cert = relationship("Certificate", foreign_keys=[ssl_cert_id])
    certificate_set = relationship("CertificateSet", back_populates="frontends")
    certificate_links = relationship(
        "FrontendCertificate",
        back_populates="frontend",
        cascade="all, delete-orphan",
        order_by="FrontendCertificate.sort_order",
    )
    routing_rules = relationship("RoutingRule", back_populates="frontend", cascade="all, delete-orphan")

    @property
    def ssl_certificate_set_id(self) -> int | None:
        return self.certificate_set_id

    @property
    def ssl_certificate_ids(self) -> list[int]:
        if self.certificate_set:
            return [
                item.certificate_id
                for item in self.certificate_set.certificate_links
            ]
        return [link.certificate_id for link in self.certificate_links]

    @property
    def ssl_default_certificate_id(self) -> int | None:
        if self.certificate_set:
            return self.certificate_set.default_certificate_id
        for link in self.certificate_links:
            if link.is_default:
                return link.certificate_id
        return None


class Backend(Base):
    __tablename__ = "backends"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), unique=True, nullable=False)
    mode = Column(String(10), nullable=False)  # http / tcp / udp
    balance = Column(String(30), default="roundrobin")
    health_check = Column(Boolean, default=True)
    health_check_interval = Column(String(20), default="5s")
    health_check_uri = Column(String(255), default="/")
    ssl_to_backend = Column(Boolean, default=False)
    ssl_verify = Column(Boolean, nullable=False, default=False, server_default="0")
    ssl_server_name = Column(String(253), nullable=False, default="", server_default="")
    sticky_sessions = Column(Boolean, default=False)
    # Seconds of silence after which a UDP client is forgotten.
    udp_timeout = Column(Integer, nullable=False, default=60, server_default="60")
    enabled = Column(Boolean, default=True)
    extra_config = Column(Text, default="")
    # Own directives for the other servers; they replace the translation of extra_config.
    extra_nginx = Column(Text, nullable=False, default="", server_default="")
    extra_caddy = Column(Text, nullable=False, default="", server_default="")
    forward_headers = Column(Boolean, nullable=False, default=False, server_default="0")
    security_headers = Column(Boolean, nullable=False, default=False, server_default="0")
    compression = Column(Boolean, nullable=False, default=False, server_default="0")
    maintenance = Column(Boolean, nullable=False, default=False, server_default="0")
    maintenance_message = Column(Text, nullable=False, default="", server_default="")
    rate_limit = Column(Integer, nullable=False, default=0, server_default="0")
    allow_networks = Column(Text, nullable=False, default="", server_default="")
    auth_users_json = Column("auth_users", Text, nullable=False, default="[]", server_default="[]")
    title = Column(String(80), nullable=False, default="", server_default="")
    sso = Column(Boolean, nullable=False, default=False, server_default="0")
    sso_users = Column(Text, nullable=False, default="", server_default="")
    sso_open_paths = Column(Text, nullable=False, default="", server_default="")
    status_page = Column(Boolean, nullable=False, default=False, server_default="0")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    @property
    def networks(self) -> list[str]:
        return (self.allow_networks or "").split()

    @property
    def auth_credentials(self) -> list[dict]:
        """User names with password hashes; for the generator only."""
        return json.loads(self.auth_users_json or "[]")

    @property
    def auth_users(self) -> list[dict]:
        return [{"username": item["username"]} for item in self.auth_credentials]

    servers = relationship("Server", back_populates="backend", cascade="all, delete-orphan")


class Server(Base):
    __tablename__ = "servers"

    id = Column(Integer, primary_key=True)
    backend_id = Column(Integer, ForeignKey("backends.id"), nullable=False)
    name = Column(String(100), nullable=False)
    address = Column(String(255), nullable=False)
    port = Column(Integer, nullable=False)
    weight = Column(Integer, default=100)
    max_connections = Column(Integer, default=0)
    check = Column(Boolean, default=True)
    ssl = Column(Boolean, default=False)
    enabled = Column(Boolean, default=True)
    # "name:port" of a container whose address this server follows, see containers.py.
    container = Column(String(150), nullable=False, default="", server_default="")

    backend = relationship("Backend", back_populates="servers")


class RoutingRule(Base):
    __tablename__ = "routing_rules"

    id = Column(Integer, primary_key=True)
    frontend_id = Column(Integer, ForeignKey("frontends.id"), nullable=False)
    backend_id = Column(Integer, ForeignKey("backends.id"), nullable=False)
    rule_type = Column(String(20), nullable=False)  # sni / host / path / path_prefix
    match_value = Column(String(255), nullable=False)
    # Optional additional condition for path rules.
    match_host = Column(String(255), nullable=False, default="", server_default="")
    priority = Column(Integer, default=0)

    frontend = relationship("Frontend", back_populates="routing_rules")
    backend = relationship("Backend")


class PassthroughRoute(Base):
    __tablename__ = "passthrough_routes"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), unique=True, nullable=False)
    frontend_id = Column(Integer, ForeignKey("frontends.id"), nullable=False)
    domains_json = Column("domains", Text, nullable=False, default="[]")
    target_address = Column(String(255), nullable=False)
    target_port = Column(Integer, nullable=False, default=443)
    health_check = Column(Boolean, default=True)
    forward_acme = Column(Boolean, default=False)
    acme_address = Column(String(255), nullable=True)
    acme_port = Column(Integer, nullable=False, default=80)
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    frontend = relationship("Frontend")

    @property
    def domains(self) -> list[str]:
        try:
            value = json.loads(self.domains_json or "[]")
        except (TypeError, json.JSONDecodeError):
            return []
        return value if isinstance(value, list) else []

    @domains.setter
    def domains(self, value: list[str]) -> None:
        self.domains_json = json.dumps(value, separators=(",", ":"))


class Certificate(Base):
    __tablename__ = "certificates"

    id = Column(Integer, primary_key=True)
    domain = Column(String(255), nullable=False)
    san_domains = Column(Text, default="")
    cert_type = Column(String(20), nullable=False)  # self-signed / letsencrypt / upload
    cert_path = Column(String(500), nullable=False)
    key_path = Column(String(500), nullable=False)
    combined_path = Column(String(500), default="")
    expires_at = Column(DateTime, nullable=True)
    auto_renew = Column(Boolean, default=False)
    challenge_type = Column(String(20), nullable=True)
    dns_provider_id = Column(
        Integer,
        ForeignKey("dns_providers.id", ondelete="RESTRICT"),
        nullable=True,
    )
    lineage_name = Column(String(255), nullable=True)
    propagation_seconds = Column(Integer, nullable=False, default=30)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    dns_provider = relationship("DNSProvider", back_populates="certificates")
    frontend_links = relationship(
        "FrontendCertificate",
        back_populates="certificate",
        passive_deletes=True,
    )
    certificate_set_links = relationship(
        "CertificateSetCertificate",
        back_populates="certificate",
        passive_deletes=True,
    )


class FrontendCertificate(Base):
    __tablename__ = "frontend_certificates"

    frontend_id = Column(
        Integer,
        ForeignKey("frontends.id", ondelete="CASCADE"),
        primary_key=True,
    )
    certificate_id = Column(
        Integer,
        ForeignKey("certificates.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    is_default = Column(Boolean, nullable=False, default=False)
    sort_order = Column(Integer, nullable=False, default=0)

    frontend = relationship("Frontend", back_populates="certificate_links")
    certificate = relationship("Certificate", back_populates="frontend_links")


class CertificateSet(Base):
    __tablename__ = "certificate_sets"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), unique=True, nullable=False)
    description = Column(Text, nullable=False, default="")
    default_certificate_id = Column(
        Integer,
        ForeignKey("certificates.id", ondelete="RESTRICT"),
        nullable=False,
    )
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    default_certificate = relationship(
        "Certificate",
        foreign_keys=[default_certificate_id],
    )
    certificate_links = relationship(
        "CertificateSetCertificate",
        back_populates="certificate_set",
        cascade="all, delete-orphan",
        order_by="CertificateSetCertificate.sort_order",
    )
    frontends = relationship("Frontend", back_populates="certificate_set")

    @property
    def certificate_ids(self) -> list[int]:
        return [link.certificate_id for link in self.certificate_links]

    @property
    def frontend_names(self) -> list[str]:
        return sorted(frontend.name for frontend in self.frontends)


class CertificateSetCertificate(Base):
    __tablename__ = "certificate_set_certificates"

    certificate_set_id = Column(
        Integer,
        ForeignKey("certificate_sets.id", ondelete="CASCADE"),
        primary_key=True,
    )
    certificate_id = Column(
        Integer,
        ForeignKey("certificates.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    sort_order = Column(Integer, nullable=False, default=0)

    certificate_set = relationship(
        "CertificateSet",
        back_populates="certificate_links",
    )
    certificate = relationship(
        "Certificate",
        back_populates="certificate_set_links",
    )


class DNSProvider(Base):
    __tablename__ = "dns_providers"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), unique=True, nullable=False)
    provider = Column(String(30), nullable=False, default="cloudflare")
    credential_ref = Column(String(32), unique=True, nullable=False)
    zones_json = Column(Text, nullable=False, default="[]")
    token_fingerprint = Column(String(64), nullable=False, default="")
    verified_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    certificates = relationship("Certificate", back_populates="dns_provider")

    @property
    def zones(self) -> list[str]:
        try:
            value = json.loads(self.zones_json or "[]")
        except (TypeError, json.JSONDecodeError):
            return []
        return value if isinstance(value, list) else []

    @zones.setter
    def zones(self, value: list[str]) -> None:
        self.zones_json = json.dumps(value, separators=(",", ":"))


DEFAULT_SETTINGS = {
    "engine": "haproxy",
    "global_maxconn": "50000",
    "timeout_connect": "5s",
    "timeout_client": "50s",
    "timeout_server": "50s",
    "timeout_tunnel": "1h",
    "stats_enabled": "true",
    "stats_port": "8404",
    "stats_user": "admin",
    "stats_pass": "admin",
    "global_extra": "",
    "defaults_extra": "",
    "portal_host": "",
    "portal_domain": "",
    "status_host": "",
    "mcp_host": "",
}


class GlobalConfig(Base):
    __tablename__ = "global_config"

    id = Column(Integer, primary_key=True)
    key = Column(String(100), unique=True, nullable=False)
    value = Column(Text, nullable=False)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, nullable=False)
    display_name = Column(String(100), nullable=False)
    password_hash = Column(String(512), nullable=False)
    role = Column(String(20), nullable=False, default="owner")
    is_active = Column(Boolean, nullable=False, default=True)
    failed_login_attempts = Column(Integer, nullable=False, default=0)
    locked_until = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False)
    updated_at = Column(DateTime, nullable=False)
    last_login_at = Column(DateTime, nullable=True)
    password_changed_at = Column(DateTime, nullable=False)
    totp_secret = Column(String(64), nullable=False, default="", server_default="")
    totp_last_step = Column(Integer, nullable=False, default=0, server_default="0")
    recovery_codes = Column(Text, nullable=False, default="[]", server_default="[]")

    @property
    def second_factor(self) -> bool:
        return bool(self.totp_secret)

    sessions = relationship(
        "UserSession",
        back_populates="user",
        cascade="all, delete-orphan",
    )


class UserSession(Base):
    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    csrf_token_hash = Column(String(64), nullable=False)
    created_at = Column(DateTime, nullable=False)
    last_seen_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    revoked_at = Column(DateTime, nullable=True)
    ip_address = Column(String(64), nullable=False, default="")
    user_agent = Column(String(512), nullable=False, default="")

    user = relationship("User", back_populates="sessions")


class LoginThrottle(Base):
    """Failed logins per client network; wrong codes after a right password also per account."""

    __tablename__ = "login_throttles"

    client = Column(String(64), primary_key=True)
    failures = Column(Integer, nullable=False, default=0)
    locked_until = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, nullable=False)


class AppSetting(Base):
    """Preferences of the manager itself; never part of a restore point."""

    __tablename__ = "app_settings"

    key = Column(String(100), primary_key=True)
    value = Column(Text, nullable=False, default="")


class BlockedClient(Base):
    """A client turned away by the web server; kept after expiry to lengthen repeats."""

    __tablename__ = "blocked_clients"

    address = Column(String(64), primary_key=True)
    reason = Column(String(40), nullable=False)
    detail = Column(Text, nullable=False, default="")
    automatic = Column(Boolean, nullable=False, default=True)
    times = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, nullable=False)
    until = Column(DateTime, nullable=True)  # empty: until somebody unblocks it


class PortalUser(Base):
    """Somebody who signs in to published services, not to this manager."""

    __tablename__ = "portal_users"

    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, nullable=False)
    display_name = Column(String(100), nullable=False)
    password_hash = Column(String(512), nullable=False)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False)
    last_login_at = Column(DateTime, nullable=True)

    sessions = relationship("PortalSession", back_populates="user", cascade="all, delete-orphan")


class PortalSession(Base):
    __tablename__ = "portal_sessions"

    id = Column(String(40), primary_key=True)
    user_id = Column(Integer, ForeignKey("portal_users.id", ondelete="CASCADE"), nullable=False)
    created_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    ip_address = Column(String(64), nullable=False, default="")
    user_agent = Column(String(512), nullable=False, default="")

    user = relationship("PortalUser", back_populates="sessions")


class RevokedPortalSession(Base):
    """Passes that must be refused although their signature is still valid."""

    __tablename__ = "revoked_portal_sessions"

    id = Column(String(40), primary_key=True)
    expires_at = Column(DateTime, nullable=False)


class Node(Base):
    """Another server whose manager is used from here."""

    __tablename__ = "nodes"
    __table_args__ = {"sqlite_autoincrement": True}  # an open page must never mean a later server

    id = Column(Integer, primary_key=True)
    name = Column(String(80), nullable=False)
    address = Column(String(255), nullable=False)
    port = Column(Integer, nullable=False)
    fingerprint = Column(String(64), nullable=False)
    token = Column(String(100), nullable=False)
    created_at = Column(DateTime, nullable=False)
    last_event = Column(Integer, nullable=True)


class Controller(Base):
    """Another manager that may use this one. Only a digest of its key is stored."""

    __tablename__ = "controllers"
    __table_args__ = {"sqlite_autoincrement": True}

    id = Column(Integer, primary_key=True)
    name = Column(String(80), nullable=False)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    created_at = Column(DateTime, nullable=False)
    last_used_at = Column(DateTime, nullable=True)
    last_ip = Column(String(64), nullable=False, default="")


class AccessKey(Base):
    """Lets an AI assistant in. Only a digest is stored, so a key is shown once."""

    __tablename__ = "access_keys"

    id = Column(Integer, primary_key=True)
    name = Column(String(80), nullable=False)
    level = Column(String(10), nullable=False)  # read / draft / apply
    hint = Column(String(16), nullable=False)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    created_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, nullable=True)
    last_used_at = Column(DateTime, nullable=True)
    last_ip = Column(String(64), nullable=False, default="")
    last_client = Column(String(100), nullable=False, default="")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    username = Column(String(64), nullable=False, default="")
    event_type = Column(String(50), nullable=False)
    ip_address = Column(String(64), nullable=False, default="")
    user_agent = Column(String(512), nullable=False, default="")
    details = Column(Text, nullable=False, default="")
    created_at = Column(DateTime, nullable=False)
