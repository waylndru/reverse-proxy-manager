"""Spots scanners in the access log and turns them away for a while."""

import ipaddress
import re
import threading
import time
from collections import deque
from datetime import timedelta

from sqlalchemy.orm import Session

from . import auth, journal, mcp, models, nodes, protection, runtime
from .accesslog import access_log
from .database import SessionLocal

WINDOW = 600
MAX_CLIENTS = 4000
MAX_EVENTS = 200
MAX_GUESSES, SENT_GUESSES = 400, 120
# Things only asked for by somebody looking for a way in.
PROBE_RE = re.compile(
    r"(?i)(^/\.(env|git|aws|ssh|svn|vscode|DS_Store)|/wp-(login|admin|config|includes)|/xmlrpc\.php"
    r"|/(phpmyadmin|pma|adminer|phpinfo|cgi-bin|vendor/phpunit|boaform|HNAP1|actuator|solr/admin"
    r"|owa/auth|autodiscover\.json|_ignition|telescope/requests|manager/html|hudson|etc/passwd)"
    r"|\.(env|sql|bak|old|swp)$|/(shell|eval-stdin|config|setup|install)\.php|\.\./|<BADREQ>)"
)
LENGTHS = (timedelta(hours=1), timedelta(days=1), timedelta(days=7))
SIGN_IN_COUNTS = timedelta(days=60)  # longer than a pass is valid
SETTINGS = {"guard_enabled": "true", "guard_allow": ""}


def client_key(address: str) -> str:
    """IPv6 clients own a /64, so the whole network is one client."""
    value = ipaddress.ip_address(address.strip())
    if value.version == 6:
        if value.ipv4_mapped:
            return str(value.ipv4_mapped)
        return str(ipaddress.ip_network((value, 64), strict=False).network_address)
    return str(value)


def load_settings(db: Session) -> dict[str, str]:
    rows = db.query(models.AppSetting).filter(models.AppSetting.key.in_(SETTINGS)).all()
    return SETTINGS | {row.key: row.value for row in rows}


def _in_networks(address: str, networks: str) -> bool:
    value = ipaddress.ip_address(address)
    return any(value in ipaddress.ip_network(network) for network in networks.split())


def exempt_reason(db: Session, address: str) -> str | None:
    """Why this client must not be blocked by the machine."""
    if not ipaddress.ip_address(address).is_global:
        return "local"
    if _in_networks(address, load_settings(db)["guard_allow"]):
        return "allowed"
    if mcp.is_cloud(address) and mcp.public_host(db):
        return "allowed"  # shared by everybody who uses Claude, the owner of this server included
    now = auth.utcnow()
    recent = now - timedelta(days=30)
    signed_in = [
        row.ip_address for row in db.query(models.UserSession).filter(
            models.UserSession.last_seen_at > recent
        )
    ] + [
        row.ip_address for row in db.query(models.PortalSession).filter(
            models.PortalSession.created_at > recent
        )
    ] + [
        # Signing out or a pass that ends removes the session, while open pages go on asking.
        address for address, in db.query(models.SecurityEvent.ip_address).filter(
            models.SecurityEvent.event_type.in_(("login_success", "portal_login")),
            models.SecurityEvent.created_at > now - SIGN_IN_COUNTS,
        ).distinct()
    ]
    for value in signed_in:
        try:
            if value and client_key(value) == address:
                return "signed_in"
        except ValueError:
            continue
    return "signed_in" if nodes.is_person(db, address, client_key) else None


class Guard:
    def __init__(self) -> None:
        self._clients: dict[str, deque] = {}
        self._lock = threading.Lock()
        self._handled: dict[str, float] = {}
        self._denied: dict[str, deque] = {}  # paths that never opened for this client

    def start(self) -> None:
        access_log.subscribe(self.observe)

    def observe(self, entry: dict) -> None:
        if entry["type"] != "http":
            return
        try:
            key = client_key(entry["ip"])
        except ValueError:
            return
        status = entry["status"]
        # Errors of an application say nothing about its visitor.
        unrouted = entry["srv"] == "<NOSRV>" and status == 503
        refused = status in {400, 401, 403, 404, 405} or unrouted
        with self._lock:
            events = self._clients.get(key)
            if events is None:
                if len(self._clients) >= MAX_CLIENTS:
                    self._forget(entry["ts"])
                events = self._clients.setdefault(key, deque(maxlen=MAX_EVENTS))
            probe = refused and bool(PROBE_RE.search(entry["path"]))
            place = f"{entry['host']}{entry['path']}"[:200] if refused or key in self._denied else ""
            events.append((entry["ts"], refused, status, place, probe))
            verdict = self._judge(events, entry["ts"]) if refused else None
            verdict = verdict or self._guesses(key, f"{entry['method']} {entry['fe']} {place}", status, entry["ts"])
            if verdict is None or self._handled.get(key, 0) > entry["ts"] - 60:
                return
            self._handled[key] = entry["ts"]
        threading.Thread(target=self._act, args=(key, *verdict), daemon=True).start()

    def _guesses(self, key: str, place: str, status: int, now: float) -> tuple[str, str] | None:
        """Wrong passwords among good requests elsewhere. Programs that are asked first and then get in do not count."""
        denied = self._denied.get(key)
        if status != 401:
            # An odd request, or one that is only led to HTTPS, is no sign that somebody got in.
            opened = 200 <= status < 300 or status == 101 or status in {304, 404, 409, 412}
            if opened and denied and any(path == place for _ts, path in denied):
                self._denied[key] = deque((item for item in denied if item[1] != place), maxlen=MAX_GUESSES)
            return None
        if denied is None:
            denied = self._denied[key] = deque(maxlen=MAX_GUESSES)
        denied.append((now, place))
        recent = [path for ts, path in denied if ts > now - WINDOW]
        # An open page whose session has ended asks again and again, but it only looks.
        sent = sum(not path.startswith(("GET ", "HEAD ")) for path in recent)
        return ("passwords", place.split(" ", 2)[2]) if sent >= SENT_GUESSES or len(recent) >= MAX_GUESSES else None

    def _forget(self, now: float) -> None:
        stale = [key for key, events in self._clients.items() if events[-1][0] < now - WINDOW]
        for key in stale or list(self._clients)[: MAX_CLIENTS // 10]:
            del self._clients[key]
        self._denied = {key: denied for key, denied in self._denied.items() if key in self._clients}
        self._handled = {key: ts for key, ts in self._handled.items() if ts > now - WINDOW}

    @staticmethod
    def _judge(events: deque, now: float) -> tuple[str, str] | None:
        recent = [event for event in events if event[0] > now - WINDOW]
        refused = [event for event in recent if event[1]]
        share = len(refused) / len(recent)
        probes = {event[3] for event in refused if event[4]}
        if len(probes) >= 3 and share >= 0.6:
            return "scanner", "\n".join(sorted(probes)[:5])
        paths = {event[3] for event in refused if event[2] != 401}
        if len(paths) >= 25 and share >= 0.8:
            return "guessing", "\n".join(sorted(paths)[:5])
        denied = [event for event in refused if event[2] == 401]
        if len(denied) >= 60 and share >= 0.9:
            return "passwords", denied[-1][3]
        return None

    def _act(self, address: str, reason: str, detail: str) -> None:
        try:
            with SessionLocal() as db:
                if load_settings(db)["guard_enabled"] != "true" or exempt_reason(db, address):
                    return
                block(db, address, reason=reason, detail=detail)
        except Exception as exc:  # the log reader must survive a bad entry
            print(f"guard: {type(exc).__name__}: {exc}", flush=True)
        with self._lock:
            self._clients.pop(address, None)
            self._denied.pop(address, None)

    def suspects(self) -> list[dict]:
        """Clients with many refused requests that are not blocked yet."""
        now = time.time()
        with self._lock:
            snapshot = {key: list(events) for key, events in self._clients.items()}
        found = []
        for key, events in snapshot.items():
            recent = [event for event in events if event[0] > now - WINDOW]
            refused = [event for event in recent if event[1]]
            probes = [event[3] for event in refused if event[4]]
            if probes or len(refused) >= 10 and len(refused) / len(recent) >= 0.7:
                found.append({
                    "address": key, "requests": len(recent), "refused": len(refused),
                    "example": (probes or [refused[-1][3]])[0], "last": recent[-1][0],
                })
        return sorted(found, key=lambda item: -item["refused"])[:20]


def block(
    db: Session, address: str, *, reason: str, detail: str = "",
    automatic: bool = True, seconds: int | None = None,
) -> models.BlockedClient:
    """Without ``seconds`` an automatic block grows with every repetition and a
    manual one lasts until it is lifted."""
    now = auth.utcnow()
    row = db.get(models.BlockedClient, address)
    if row is None:
        row = models.BlockedClient(address=address, times=0)
        db.add(row)
    row.times += 1
    row.reason, row.detail, row.automatic, row.created_at = reason, detail[:2000], automatic, now
    if seconds:
        row.until = now + timedelta(seconds=seconds)
    else:
        row.until = now + LENGTHS[min(row.times, len(LENGTHS)) - 1] if automatic else None
    db.commit()
    runtime.update(protection.BLOCKED_TABLE, add=[runtime.table_key(address)])
    journal.add_event(
        "client_blocked", "info", address, reason=reason, automatic=automatic,
        until=row.until.isoformat() if row.until else "",
    )
    return row


def unblock(db: Session, address: str) -> bool:
    row = db.get(models.BlockedClient, address)
    if row is None:
        return False
    db.delete(row)
    db.commit()
    runtime.update(protection.BLOCKED_TABLE, remove=[runtime.table_key(address)])
    journal.add_event("client_unblocked", "info", address)
    return True


guard = Guard()
