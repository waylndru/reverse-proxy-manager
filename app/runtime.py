"""Keeps the runtime tables of HAProxy equal to what the database says.

HAProxy forgets its tables on every reload. The monitoring socket only reveals
how many entries a table holds, which is enough to notice that and refill it.
"""

import re
import threading
from datetime import timedelta

from sqlalchemy.orm import Session

from . import auth, metrics, models, protection
from .database import SessionLocal
from .privileged import PrivilegedOperationError, run_helper

_lock = threading.Lock()
# None until known: the running configuration may predate the tables.
enforced: bool | None = None


def table_key(address: str) -> str:
    return address if ":" in address else f"::ffff:{address}"


def blocked_addresses(db: Session) -> list[str]:
    now = auth.utcnow()
    return [
        row.address for row in db.query(models.BlockedClient)
        if row.until is None or row.until > now
    ]


def _expected(db: Session) -> dict[str, set[str]]:
    now = auth.utcnow()
    return {
        protection.BLOCKED_TABLE: {table_key(address) for address in blocked_addresses(db)},
        protection.REVOKED_TABLE: {
            row.id for row in db.query(models.RevokedPortalSession)
            if row.expires_at > now
        },
    }


def table_sizes() -> dict[str, int]:
    text = metrics._socket_command("show table")
    return {name: int(used) for name, used in re.findall(r"# table: (\S+?),.*?used:(\d+)", text)}


def update(table: str, *, add: list[str] = (), remove: list[str] = ()) -> bool:
    """Change single entries at once; False if HAProxy has no such table yet."""
    try:
        run_helper("runtime-table", json_input={
            "table": table, "set": list(add), "clear": list(remove), "reset": False,
        }, timeout=15)
        return True
    except PrivilegedOperationError as exc:
        print(f"runtime table {table}: {exc}", flush=True)
        return False


def sync(force: bool = False) -> bool:
    """Refill every table whose size differs; returns whether blocking works."""
    global enforced
    with _lock, SessionLocal() as db:
        now = auth.utcnow()
        db.query(models.RevokedPortalSession).filter(
            models.RevokedPortalSession.expires_at < now
        ).delete()
        db.query(models.PortalSession).filter(models.PortalSession.expires_at < now).delete()
        db.query(models.BlockedClient).filter(
            models.BlockedClient.until < now - timedelta(days=30)
        ).delete()
        db.commit()
        try:
            sizes = table_sizes()
        except (OSError, ValueError):
            enforced = False
            return False
        for table, entries in _expected(db).items():
            if table in sizes and (force or sizes[table] != len(entries)):
                try:
                    run_helper("runtime-table", json_input={
                        "table": table, "set": sorted(entries), "clear": [], "reset": True,
                    }, timeout=30)
                except PrivilegedOperationError as exc:
                    print(f"runtime table {table}: {exc}", flush=True)
        enforced = protection.BLOCKED_TABLE in sizes
        return enforced
