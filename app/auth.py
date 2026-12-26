import collections
import contextlib
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone

from pwdlib import PasswordHash
from sqlalchemy.orm import Session

from . import models, totp


SESSION_COOKIE = "rpm_session"
CSRF_COOKIE = "rpm_csrf"
SESSION_LIFETIME = timedelta(days=7)
SESSION_IDLE_TIMEOUT = timedelta(hours=12)
SESSION_TOUCH_INTERVAL = timedelta(minutes=5)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
PASSWORD_HASHER = PasswordHash.recommended()
COMMON_PASSWORDS = {
    "admin123!",
    "administrator1!",
    "changeme1!",
    "password1!",
    "qwerty123!",
    "welcome123!",
}
THROTTLE_RESET_AFTER = timedelta(hours=24)
# Argon2 is deliberately expensive: verifying one password at a time bounds the
# memory an unauthenticated client can use and keeps the failure count exact.
class Turn:
    """One at a time, and a short queue: whoever waits holds a thread everybody else needs."""

    def __init__(self, waiting: int = 10) -> None:
        self._lock, self._count = threading.Lock(), threading.Lock()
        self._free, self._clients = waiting, collections.Counter()

    @contextlib.contextmanager
    def of(self, address: str):
        """One client gets only some of the places, or it could keep all others out."""
        client = client_key(address)
        with self._count:
            if not self._free or self._clients[client] >= PLACES_PER_CLIENT:
                raise Busy
            self._free -= 1
            self._clients[client] += 1
        try:
            with self._lock:
                yield
        finally:
            with self._count:
                self._free += 1
                self._clients[client] -= 1
                if not self._clients[client]:
                    del self._clients[client]


class Busy(Exception):
    """Too many sign-ins at once; nothing was checked."""


class Locked(Exception):
    """Too many wrong answers; nothing was checked."""


PLACES_PER_CLIENT = 3
# The page for visitors is public, the manager is not: a flood there must not keep the owner out.
MANAGER_TURN, PORTAL_TURN = Turn(), Turn()
ASKED_AGAIN_AFTER = timedelta(minutes=10)
_DUMMY_HASH = PASSWORD_HASHER.hash("NotARealPassword-4!eQv7")


class PasswordPolicyError(ValueError):
    pass


class SecondFactorRequired(Exception):
    """The password was right; ``args`` is non-empty when the code was wrong."""


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def normalize_username(username: str) -> str:
    value = username.strip().lower()
    if not USERNAME_RE.fullmatch(value):
        raise ValueError(
            "Username must be 3-64 characters and contain only letters, "
            "numbers, '.', '_' or '-'"
        )
    return value


def validate_display_name(display_name: str) -> str:
    value = display_name.strip()
    if not value or len(value) > 100:
        raise ValueError("Display name must be 1-100 characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("Display name contains control characters")
    return value


def validate_password(password: str) -> None:
    errors = []
    if len(password) < 10:
        errors.append("at least 10 characters")
    if len(password) > 128:
        errors.append("no more than 128 characters")
    if any(char.isspace() for char in password):
        errors.append("no spaces or whitespace")
    if not any(char.isupper() for char in password):
        errors.append("an uppercase letter")
    if not any(char.islower() for char in password):
        errors.append("a lowercase letter")
    if not any(char.isdigit() for char in password):
        errors.append("a digit")
    if not any(not char.isalnum() and not char.isspace() for char in password):
        errors.append("a special character")
    if password.casefold() in COMMON_PASSWORDS:
        errors.append("a less common password")
    if errors:
        raise PasswordPolicyError("Password requires " + ", ".join(errors))


def hash_password(password: str) -> str:
    validate_password(password)
    return PASSWORD_HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return PASSWORD_HASHER.verify(password, password_hash)
    except Exception:
        return False


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _client_value(value: str | None, max_length: int) -> str:
    return (value or "")[:max_length]


def add_security_event(
    db: Session,
    event_type: str,
    user: models.User | None = None,
    username: str = "",
    ip_address: str = "",
    user_agent: str = "",
    details: dict | None = None,
) -> None:
    db.add(
        models.SecurityEvent(
            user_id=user.id if user else None,
            username=(user.username if user else username)[:64],
            event_type=event_type[:50],
            ip_address=_client_value(ip_address, 64),
            user_agent=_client_value(user_agent, 512),
            details=json.dumps(details or {}, separators=(",", ":"), sort_keys=True),
            created_at=utcnow(),
        )
    )


def lock_duration_for_attempt(attempt: int) -> timedelta | None:
    if attempt <= 0 or attempt % 5:
        return None
    stage = attempt // 5
    minutes = {1: 5, 2: 10, 3: 30}.get(stage, 60)
    return timedelta(minutes=minutes)


def client_key(ip_address: str) -> str:
    """Address to throttle; an IPv6 client controls its whole /64."""
    try:
        address = ipaddress.ip_address(ip_address)
    except ValueError:
        return (ip_address or "unknown")[:64]
    if address.version == 6:
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network((address, 64), strict=False))
    return str(address)


def active_lock_until(db: Session, ip_address: str, scope: str = "") -> datetime | None:
    throttle = db.get(models.LoginThrottle, scope + client_key(ip_address))
    if throttle and throttle.locked_until and throttle.locked_until > utcnow():
        return throttle.locked_until
    return None


def _record_failure(db: Session, ip_address: str, scope: str = "") -> tuple[int, int]:
    """Count a failed attempt; returns the attempt number and lock minutes."""
    now = utcnow()
    db.query(models.LoginThrottle).filter(
        models.LoginThrottle.updated_at < now - THROTTLE_RESET_AFTER
    ).delete(synchronize_session="fetch")
    key = scope + client_key(ip_address)
    throttle = db.get(models.LoginThrottle, key)
    if throttle is None:
        throttle = models.LoginThrottle(client=key, failures=0)
        db.add(throttle)
    throttle.failures += 1
    throttle.updated_at = now
    duration = lock_duration_for_attempt(throttle.failures)
    if duration:
        throttle.locked_until = now + duration
    return throttle.failures, int(duration.total_seconds() // 60) if duration else 0


def authenticate_password(
    db: Session,
    username: str,
    password: str,
    ip_address: str = "",
    user_agent: str = "",
    code: str = "",
) -> models.User | None:
    """Check credentials, including the one-time code of accounts that use one.

    Failures are counted per client address, not per account: otherwise anyone
    able to reach the login form could keep the owner locked out.
    """
    try:
        normalized = normalize_username(username)
    except ValueError:
        normalized = username.strip().lower()[:64]

    if active_lock_until(db, ip_address):
        return None  # without taking a place in the queue
    with MANAGER_TURN.of(ip_address):
        if active_lock_until(db, ip_address):
            return None
        user = db.query(models.User).filter(models.User.username == normalized).first()
        usable = user is not None and user.is_active
        verified = verify_password(password, user.password_hash if usable else _DUMMY_HASH)
        if not (usable and verified):
            attempt, locked_minutes = _record_failure(db, ip_address)
            details = {"attempt": attempt, "locked_minutes": locked_minutes}
            if user and not user.is_active:
                details["inactive"] = True
            add_security_event(
                db,
                "login_failed",
                user=user,
                username=normalized,
                ip_address=ip_address,
                user_agent=user_agent,
                details=details,
            )
            db.commit()
            return None

        if user.totp_secret:
            if not code:
                # Somebody knows the password. The owner should be able to see who.
                if not db.query(models.SecurityEvent.id).filter(
                    models.SecurityEvent.event_type == "second_factor_asked",
                    models.SecurityEvent.ip_address == _client_value(ip_address, 64),
                    models.SecurityEvent.created_at > utcnow() - ASKED_AGAIN_AFTER,
                ).first():
                    add_security_event(db, "second_factor_asked", user=user, ip_address=ip_address, user_agent=user_agent)
                    db.commit()
                raise SecondFactorRequired
            # Also per account: this far come only those who know the password, so no stranger can lock the owner out.
            if codes_locked(db, user, ip_address):
                raise SecondFactorRequired(True, "locked")
            if totp.verify(user, code) is None:
                _record_failure(db, "", f"code {user.id} ")
                attempt, locked_minutes = _record_failure(db, ip_address)
                add_security_event(
                    db, "second_factor_failed", user=user, ip_address=ip_address,
                    user_agent=user_agent, details={"attempt": attempt, "locked_minutes": locked_minutes},
                )
                db.commit()
                raise SecondFactorRequired(True)

        now = utcnow()
        for key in (client_key(ip_address), f"code {user.id} {client_key('')}"):
            throttle = db.get(models.LoginThrottle, key)
            if throttle:
                db.delete(throttle)
        user.last_login_at = now
        user.updated_at = now
        add_security_event(
            db,
            "login_success",
            user=user,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        db.commit()
        db.refresh(user)
        return user


def codes_locked(db: Session, user: models.User, ip_address: str) -> bool:
    """Later than the limit per address, which stops everybody who has only one. Known addresses of the owner stay free."""
    if db.query(models.SecurityEvent.id).filter_by(
        event_type="login_success", user_id=user.id, ip_address=_client_value(ip_address, 64) or None,
    ).first():
        return False
    counted = db.get(models.LoginThrottle, f"code {user.id} " + client_key(""))
    return bool(counted and counted.failures >= 20 and active_lock_until(db, "", f"code {user.id} "))


def count_wrong_code(db: Session, user: models.User) -> None:
    _record_failure(db, "", f"code {user.id} ")
    db.commit()


def own_password_matches(db: Session, user: models.User, password: str) -> bool:
    """Asked again before something important. A borrowed session must not be a way to guess it."""
    scope = f"own {user.id} "
    with MANAGER_TURN.of(scope):
        if active_lock_until(db, "", scope):
            raise Locked
        if verify_password(password, user.password_hash):
            throttle = db.get(models.LoginThrottle, scope + client_key(""))
            if throttle:
                db.delete(throttle)
            return True
        _record_failure(db, "", scope)
        db.commit()
        return False


def authenticate_portal_user(
    db: Session, username: str, password: str, ip_address: str, user_agent: str
) -> models.PortalUser | None:
    """Sign-in to published services, throttled apart from the manager."""
    scope = "portal "
    if active_lock_until(db, ip_address, scope):
        return None
    with PORTAL_TURN.of(ip_address):
        if active_lock_until(db, ip_address, scope):
            return None
        user = db.query(models.PortalUser).filter_by(username=username).first()
        usable = user is not None and user.is_active
        verified = verify_password(password, user.password_hash if usable else _DUMMY_HASH)
        if not (usable and verified):
            attempt, locked_minutes = _record_failure(db, ip_address, scope)
            add_security_event(
                db, "portal_login_failed", username=username, ip_address=ip_address,
                user_agent=user_agent, details={"attempt": attempt, "locked_minutes": locked_minutes},
            )
            db.commit()
            return None
        throttle = db.get(models.LoginThrottle, scope + client_key(ip_address))
        if throttle:
            db.delete(throttle)
        user.last_login_at = utcnow()
        add_security_event(
            db, "portal_login", username=username, ip_address=ip_address, user_agent=user_agent
        )
        db.commit()
        return user


def create_session(
    db: Session,
    user: models.User,
    ip_address: str = "",
    user_agent: str = "",
) -> tuple[models.UserSession, str, str]:
    now = utcnow()
    token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    session = models.UserSession(
        user_id=user.id,
        token_hash=_hash_token(token),
        csrf_token_hash=_hash_token(csrf_token),
        created_at=now,
        last_seen_at=now,
        expires_at=now + SESSION_LIFETIME,
        ip_address=_client_value(ip_address, 64),
        user_agent=_client_value(user_agent, 512),
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return session, token, csrf_token


def get_valid_session(db: Session, token: str | None) -> models.UserSession | None:
    if not token:
        return None
    session = (
        db.query(models.UserSession)
        .filter(models.UserSession.token_hash == _hash_token(token))
        .first()
    )
    if not session or session.revoked_at or not session.user or not session.user.is_active:
        return None
    now = utcnow()
    if session.expires_at <= now or session.last_seen_at + SESSION_IDLE_TIMEOUT <= now:
        session.revoked_at = now
        db.commit()
        return None
    if session.last_seen_at + SESSION_TOUCH_INTERVAL <= now:
        session.last_seen_at = now
        db.commit()
    return session


def validate_csrf(session: models.UserSession, token: str | None) -> bool:
    if not token:
        return False
    return hmac.compare_digest(session.csrf_token_hash, _hash_token(token))


def revoke_sessions(
    db: Session,
    user_id: int,
    except_session_id: int | None = None,
) -> int:
    query = db.query(models.UserSession).filter(
        models.UserSession.user_id == user_id,
        models.UserSession.revoked_at.is_(None),
    )
    if except_session_id is not None:
        query = query.filter(models.UserSession.id != except_session_id)
    now = utcnow()
    rows = query.all()
    for session in rows:
        session.revoked_at = now
    return len(rows)


def clear_login_throttles(db: Session) -> int:
    return db.query(models.LoginThrottle).delete()


def still_valid() -> tuple:
    """Conditions for sessions that would still be accepted."""
    now = utcnow()
    return (models.UserSession.expires_at > now, models.UserSession.last_seen_at > now - SESSION_IDLE_TIMEOUT)
