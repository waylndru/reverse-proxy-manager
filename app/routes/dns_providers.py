import hashlib
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .. import auth, dns, models, schemas, ssl_manager
from ..database import get_db
from .certificates import CERTIFICATE_JOBS

router = APIRouter()


@router.get("/api/dns-providers", response_model=list[schemas.DNSProviderOut])
def list_dns_providers(db: Session = Depends(get_db)):
    return db.query(models.DNSProvider).order_by(models.DNSProvider.name).all()


def _refuse_taken(db: Session, zones: list[str], own: models.DNSProvider | None = None) -> None:
    """With a zone in two accounts, records could go to the one that no longer serves it."""
    for other in db.query(models.DNSProvider):
        taken = set(zones).intersection(other.zones).difference(own.zones if own else ())
        if other is not own and taken:
            raise HTTPException(409, f"The zone '{sorted(taken)[0]}' belongs to the account '{other.name}'. Remove it there first")


@router.post("/api/dns-providers", response_model=schemas.DNSProviderOut)
def create_dns_provider(
    data: schemas.DNSProviderCreate,
    request: Request,
    db: Session = Depends(get_db),
):
    if db.query(models.DNSProvider).filter(models.DNSProvider.name == data.name).first():
        raise HTTPException(409, "A DNS provider with this name already exists")
    _refuse_taken(db, data.zones)
    credential_ref = secrets.token_hex(16)
    try:
        result = ssl_manager.store_dns_credentials(
            data.provider,
            credential_ref,
            data.zones,
            data.api_token,
        )
    except RuntimeError as exc:
        raise HTTPException(400, str(exc)) from exc
    now = datetime.now(timezone.utc)
    provider = models.DNSProvider(
        name=data.name,
        provider=data.provider,
        credential_ref=credential_ref,
        token_fingerprint=f"sha256:{hashlib.sha256(data.api_token.encode()).hexdigest()[:12]}",
        verified_at=now,
        created_at=now,
        updated_at=now,
    )
    provider.zones = result["zones"]
    db.add(provider)
    user = db.get(models.User, request.state.user_id)
    auth.add_security_event(
        db,
        "dns_provider_created",
        user=user,
        details={"name": provider.name, "provider": provider.provider, "zones": provider.zones},
    )
    try:
        db.commit()
    except Exception:
        db.rollback()
        ssl_manager.delete_dns_credentials(data.provider, credential_ref)
        raise
    db.refresh(provider)
    return provider


@router.put("/api/dns-providers/{provider_id}/token", response_model=schemas.DNSProviderOut)
def rotate_dns_provider_token(
    provider_id: int,
    data: schemas.DNSProviderTokenUpdate,
    request: Request,
    db: Session = Depends(get_db),
):
    provider = db.get(models.DNSProvider, provider_id)
    if not provider:
        raise HTTPException(404, "DNS provider not found")
    _refuse_taken(db, data.zones, provider)
    if provider.provider == "hostinger":  # the zones decide what its token may be used for, also when a certificate renews
        for certificate in db.query(models.Certificate).filter_by(dns_provider_id=provider.id):
            for name in (certificate.domain, *filter(None, certificate.san_domains.split(","))):
                if not any(f".{name}".endswith(f".{zone}") for zone in data.zones):
                    raise HTTPException(409, f"The certificate for '{name}' needs its zone here to renew")
    try:
        result = ssl_manager.store_dns_credentials(
            provider.provider,
            provider.credential_ref,
            data.zones,
            data.api_token,
        )
    except RuntimeError as exc:
        raise HTTPException(400, str(exc)) from exc
    provider.zones = result["zones"]
    provider.token_fingerprint = (
        f"sha256:{hashlib.sha256(data.api_token.encode()).hexdigest()[:12]}"
    )
    provider.verified_at = datetime.now(timezone.utc)
    provider.updated_at = provider.verified_at
    user = db.get(models.User, request.state.user_id)
    auth.add_security_event(
        db,
        "dns_provider_token_rotated",
        user=user,
        details={"name": provider.name, "zones": provider.zones},
    )
    db.commit()
    db.refresh(provider)
    return provider


@router.post("/api/dns-providers/{provider_id}/preflight")
def preflight_dns_provider(
    provider_id: int,
    data: schemas.DNSProviderPreflight,
    db: Session = Depends(get_db),
):
    provider = db.get(models.DNSProvider, provider_id)
    if not provider:
        raise HTTPException(404, "DNS provider not found")
    try:
        return ssl_manager.test_dns_credentials(
            provider.provider,
            provider.credential_ref,
            provider.zones,
            data.domains,
        )
    except RuntimeError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.delete("/api/dns-providers/{provider_id}")
def delete_dns_provider(
    provider_id: int,
    request: Request,
    db: Session = Depends(get_db),
):
    provider = db.get(models.DNSProvider, provider_id)
    if not provider:
        raise HTTPException(404, "DNS provider not found")
    if db.query(models.Certificate).filter(
        models.Certificate.dns_provider_id == provider_id
    ).count():
        raise HTTPException(409, "DNS provider is used by one or more certificates")
    if any(job["status"] in {"queued", "running"} for job in list(CERTIFICATE_JOBS.values())):
        raise HTTPException(409, "A certificate is being issued right now; try again when that is done")
    try:
        ssl_manager.delete_dns_credentials(provider.provider, provider.credential_ref)
    except RuntimeError as exc:
        raise HTTPException(500, str(exc)) from exc
    user = db.get(models.User, request.state.user_id)
    auth.add_security_event(
        db,
        "dns_provider_deleted",
        user=user,
        details={"name": provider.name, "zones": provider.zones},
    )
    db.delete(provider)
    db.commit()
    return {"ok": True}


@router.get("/api/dns")
def dns_settings(db: Session = Depends(get_db)):
    row = db.get(models.AppSetting, dns.ADDRESS)
    return {"automatic": dns.automatic(db), "address": row.value if row else ""}


@router.put("/api/dns")
def update_dns_settings(body: schemas.DnsSettings, db: Session = Depends(get_db)):
    db.merge(models.AppSetting(key=dns.AUTO, value=str(body.automatic).lower()))
    db.merge(models.AppSetting(key=dns.ADDRESS, value=body.address))
    db.commit()
    return dns_settings(db)


@router.get("/api/dns/names")
def dns_names(name: str = "", db: Session = Depends(get_db)):
    """The state of all published names, or of one that may not be published yet."""
    return [dns.look(db, name)] if name else dns.names(db)


@router.post("/api/dns/names")
def create_dns_record(body: schemas.DnsName, db: Session = Depends(get_db)):
    try:
        return dns.create(db, body.name)
    except dns.DnsProblem as exc:
        raise HTTPException(400, str(exc)) from exc
