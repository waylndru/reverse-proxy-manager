"""Certificates that moved in: whoever renewed them before does not work any more.

Those of Let's Encrypt are issued anew by the manager when a month is left. The record stays the
same one, so every entry point goes on using it; from then on Certbot renews it like all the others.
"""

import json
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from .. import changes, containers, journal, models, ssl_manager
from ..certificate_sets import certificate_names
from ..locks import FRONTEND_WRITE_LOCK

MINE = "moving_certificates"
EARLY = timedelta(days=30)
PAUSE = 86_400  # after a refusal, Let's Encrypt counts them

_failed: dict[int, float] = {}


def remember(db: Session, rows: list[models.Certificate]) -> None:
    ids = [row.id for row in rows if ssl_manager.is_lets_encrypt(row.cert_path)]
    if ids:
        containers.remember(db, MINE, json.dumps(sorted({*_mine(db), *ids})))


def _mine(db: Session) -> list[int]:
    return json.loads(containers.setting(db, MINE) or "[]")


def _account(db: Session, names: list[str]) -> models.DNSProvider | None:
    """Names with an asterisk can only be proven in the DNS."""
    return next((
        item for item in db.query(models.DNSProvider)
        if all(any(name.removeprefix("*.") == zone or name.endswith(f".{zone}") for zone in item.zones) for name in names)
    ), None)


def due(db: Session) -> list[models.Certificate]:
    soon = datetime.now(timezone.utc).replace(tzinfo=None) + EARLY
    rows = [db.get(models.Certificate, identifier) for identifier in _mine(db)]
    return [
        row for row in rows
        if row and row.cert_type == "upload" and row.expires_at and row.expires_at < soon
        and time.monotonic() - _failed.get(row.id, -PAUSE) >= PAUSE
    ]


def renew(db: Session) -> None:
    from ..container_labels import _not_now
    from ..routes.config import _finalize_storage

    for row in due(db):
        if _not_now(db):
            return  # nobody else's unfinished work is applied along with it
        names, old = certificate_names(row), (row.cert_path, row.key_path, row.combined_path)
        provider = _account(db, names)
        if provider is None and any(name.startswith("*.") for name in names):
            continue  # the owner hears about it like about any certificate that ends
        plain = next((name for name in names if not name.startswith("*.")), names[0].removeprefix("*."))
        try:
            fresh = ssl_manager.request_letsencrypt(
                plain, ",".join(name for name in names if name != plain), challenge_type="dns-01" if provider else "http-01",
                credential_ref=provider.credential_ref if provider else None, dns_provider=provider.provider if provider else "",
            )
        except (RuntimeError, ValueError) as exc:
            _failed[row.id] = time.monotonic()
            print(f"moving: the certificate for {row.domain} was not renewed: {str(exc)[:300]}", flush=True)
            continue
        with FRONTEND_WRITE_LOCK:
            row.domain, row.san_domains = plain, ",".join(name for name in names if name != plain)
            row.cert_type, row.auto_renew = "letsencrypt", True
            row.challenge_type, row.dns_provider_id = ("dns-01", provider.id) if provider else ("http-01", None)
            for key in ("cert_path", "key_path", "combined_path", "expires_at", "lineage_name"):
                setattr(row, key, fresh[key])
            db.commit()
            changes.apply(db, check_sites=True, finalize=_finalize_storage)
            ssl_manager.delete_cert_files(*old)
        journal.add_event("certificate_renewed", "good", row.domain)
