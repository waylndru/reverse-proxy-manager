import contextlib
import secrets
import threading
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import changes, engines, models, restore, schemas, ssl_manager
from ..database import SessionLocal, get_db
from ..locks import FRONTEND_WRITE_LOCK

router = APIRouter()
CERTIFICATE_JOB_LOCK = threading.RLock()
CERTIFICATE_JOBS: dict[str, dict] = {}


@router.get("/api/certificates", response_model=list[schemas.CertificateOut])
def list_certificates(db: Session = Depends(get_db)):
    certificates = db.query(models.Certificate).all()
    changed = False
    for cert in certificates:
        expiry = ssl_manager.get_cert_expiry(cert.cert_path)
        if expiry is not None and expiry != cert.expires_at:
            cert.expires_at = expiry
            changed = True
    if changed:
        db.commit()
    return certificates


def _update_certificate_job(job_id: str | None, **changes) -> None:
    if not job_id:
        return
    with CERTIFICATE_JOB_LOCK:
        job = CERTIFICATE_JOBS.get(job_id)
        if job:
            job.update(changes)
            job["updated_at"] = datetime.now(timezone.utc).isoformat()


def _save_certificate(db: Session, cert: models.Certificate) -> models.Certificate:
    """Without a record nobody could see or delete the certificate, so it goes again if that fails."""
    lineage = cert.lineage_name if cert.cert_type == "letsencrypt" else None
    paths = cert.cert_path, cert.key_path, cert.combined_path
    try:
        with FRONTEND_WRITE_LOCK:
            db.add(cert)
            db.commit()
    except Exception as exc:
        db.rollback()
        if lineage:
            with contextlib.suppress(RuntimeError):
                ssl_manager.delete_letsencrypt_lineage(lineage)
        ssl_manager.delete_cert_files(*paths)
        if isinstance(exc, IntegrityError):
            raise HTTPException(
                409, "The certificate could not be saved and was removed again: its DNS account was deleted meanwhile",
            ) from exc
        raise
    db.refresh(cert)
    return cert


def _create_certificate_record(
    data: schemas.CertificateCreate,
    db: Session,
    job_id: str | None = None,
) -> models.Certificate:
    provider = None
    try:
        if data.cert_type == "self-signed":
            _update_certificate_job(
                job_id,
                status="running",
                stage="Generating a self-signed certificate",
                progress=35,
            )
            result = ssl_manager.generate_self_signed(data.domain, data.san_domains)
        elif data.cert_type == "letsencrypt":
            credential_ref = None
            if data.challenge_type == "dns-01":
                _update_certificate_job(
                    job_id,
                    status="running",
                    stage="Checking the DNS zone and ACME challenge records",
                    progress=20,
                )
                provider = db.get(models.DNSProvider, data.dns_provider_id)
                if not provider:
                    raise ValueError("DNS provider not found")
                domains = [data.domain]
                domains.extend(item for item in data.san_domains.split(",") if item)
                ssl_manager.test_dns_credentials(
                    provider.provider,
                    provider.credential_ref,
                    provider.zones,
                    domains,
                )
                credential_ref = provider.credential_ref
                _update_certificate_job(
                    job_id,
                    status="running",
                    stage=(
                        "Certbot is creating DNS TXT records and waiting until they are visible"
                    ),
                    detail=(
                        "This normally takes 30–90 seconds. Keep this window open; "
                        "the operation is still running."
                    ),
                    progress=45,
                )
            else:
                _update_certificate_job(
                    job_id,
                    status="running",
                    stage="Certbot is validating the HTTP-01 challenge",
                    detail=(
                        "Let's Encrypt is checking the webroot challenge through "
                        "the HTTP frontend."
                    ),
                    progress=45,
                )
            result = ssl_manager.request_letsencrypt(
                data.domain,
                data.san_domains,
                data.email,
                data.challenge_type,
                credential_ref,
                data.propagation_seconds,
                provider.provider if provider else "",
            )
        else:
            raise HTTPException(400, "Invalid cert_type. Use 'self-signed' or 'letsencrypt'")
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(400, str(exc)) from exc

    _update_certificate_job(
        job_id,
        status="running",
        stage="Certificate received; saving metadata",
        detail="The web server configuration is not being applied.",
        progress=90,
    )
    cert = models.Certificate(
        domain=data.domain, san_domains=data.san_domains, cert_type=data.cert_type,
        cert_path=result["cert_path"], key_path=result["key_path"],
        combined_path=result["combined_path"], expires_at=result["expires_at"],
        auto_renew=data.auto_renew,
        challenge_type=data.challenge_type if data.cert_type == "letsencrypt" else None,
        dns_provider_id=provider.id if provider else None,
        lineage_name=result.get("lineage_name"),
        propagation_seconds=data.propagation_seconds,
    )
    return _save_certificate(db, cert)


@router.post("/api/certificates", response_model=schemas.CertificateOut)
def create_certificate(data: schemas.CertificateCreate, db: Session = Depends(get_db)):
    return _create_certificate_record(data, db)


def _run_certificate_job(job_id: str, data: schemas.CertificateCreate) -> None:
    with SessionLocal() as db:
        try:
            cert = _create_certificate_record(data, db, job_id)
        except Exception as exc:
            db.rollback()
            detail = exc.detail if isinstance(exc, HTTPException) else str(exc)
            if isinstance(detail, dict):
                detail = detail.get("message") or str(detail)
            _update_certificate_job(
                job_id,
                status="failed",
                stage="Certificate issuance failed",
                detail=str(detail) or "Unknown certificate issuance error",
                progress=100,
                finished_at=datetime.now(timezone.utc).isoformat(),
            )
            return
    _update_certificate_job(
        job_id,
        status="completed",
        stage="Certificate issued successfully",
        detail=(
            "The certificate is stored in Reverse Proxy Manager. Attach it to a frontend "
            "and apply the configuration manually when ready."
        ),
        progress=100,
        certificate_id=cert.id,
        finished_at=datetime.now(timezone.utc).isoformat(),
    )


def _prune_certificate_jobs() -> None:
    cutoff = datetime.now(timezone.utc).timestamp() - 3600
    with CERTIFICATE_JOB_LOCK:
        expired = [
            job_id
            for job_id, job in CERTIFICATE_JOBS.items()
            if datetime.fromisoformat(job["created_at"]).timestamp() < cutoff
            and job["status"] in {"completed", "failed"}
        ]
        for job_id in expired:
            CERTIFICATE_JOBS.pop(job_id, None)


@router.post("/api/certificates/jobs", status_code=202)
def start_certificate_job(data: schemas.CertificateCreate, request: Request):
    _prune_certificate_jobs()
    with CERTIFICATE_JOB_LOCK:
        active = next(
            (
                job
                for job in CERTIFICATE_JOBS.values()
                if job["status"] in {"queued", "running"}
            ),
            None,
        )
        if active:
            raise HTTPException(
                409,
                f"Certificate issuance is already running for {active['domain']}",
            )
        job_id = secrets.token_urlsafe(24)
        now = datetime.now(timezone.utc).isoformat()
        CERTIFICATE_JOBS[job_id] = {
            "id": job_id,
            "user_id": request.state.user_id,
            "domain": data.domain,
            "challenge_type": data.challenge_type,
            "status": "queued",
            "stage": "Preparing certificate request",
            "detail": "The request has been queued on the server.",
            "progress": 5,
            "created_at": now,
            "updated_at": now,
            "finished_at": None,
            "certificate_id": None,
        }
    thread = threading.Thread(
        target=_run_certificate_job,
        args=(job_id, data),
        name=f"certificate-{job_id[:8]}",
        daemon=True,
    )
    thread.start()
    return {"job_id": job_id}


@router.get("/api/certificates/jobs/{job_id}")
def get_certificate_job(job_id: str, request: Request):
    with CERTIFICATE_JOB_LOCK:
        job = CERTIFICATE_JOBS.get(job_id)
        if not job or job["user_id"] != request.state.user_id:
            raise HTTPException(404, "Certificate job not found")
        # The same name as in the answer to the start, so nobody loses the thread.
        return {"job_id": job_id, **{key: value for key, value in job.items() if key != "user_id"}}


@router.post("/api/certificates/upload", response_model=schemas.CertificateOut)
def upload_certificate(data: schemas.CertUpload, db: Session = Depends(get_db)):
    try:
        result = ssl_manager.save_uploaded_cert(data.domain, data.cert_pem, data.key_pem)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(400, str(exc)) from exc
    cert = models.Certificate(
        domain=data.domain, cert_type="upload",
        san_domains=",".join(name for name in ssl_manager.certificate_hosts(result["cert_path"]) if name != data.domain),
        cert_path=result["cert_path"], key_path=result["key_path"],
        combined_path=result["combined_path"], expires_at=result["expires_at"],
    )
    return _save_certificate(db, cert)


@router.post("/api/certificates/renew")
def renew_certificates():
    ok, msg = ssl_manager.renew_certificates()
    if not ok:
        raise HTTPException(500, msg)
    return {"ok": True, "message": msg}


@router.delete("/api/certificates/{cert_id}")
def delete_certificate(cert_id: int, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        cert = db.get(models.Certificate, cert_id)
        if not cert:
            raise HTTPException(404, "Certificate not found")

        direct_refs = db.query(models.Frontend).filter(
            models.Frontend.ssl_cert_id == cert_id
        ).count()
        set_refs = db.query(models.FrontendCertificate).join(
            models.Frontend,
            models.Frontend.id == models.FrontendCertificate.frontend_id,
        ).filter(
            models.FrontendCertificate.certificate_id == cert_id,
            models.Frontend.certificate_set_id.is_(None),
        ).count()
        named_set_refs = db.query(models.CertificateSetCertificate).filter(
            models.CertificateSetCertificate.certificate_id == cert_id
        ).count()
        if direct_refs + set_refs + named_set_refs > 0:
            raise HTTPException(
                400,
                "Certificate is used by a frontend or certificate set",
            )

        if changes.pending() is not None or restore.APPLYING_PATH.exists():
            raise HTTPException(409, "The previous configuration may still need it: keep or undo the last change first")
        if cert.combined_path and engines.uses_file(cert.combined_path):
            raise HTTPException(
                409,
                "Certificate is still used by the running web server configuration; "
                "apply the configuration first",
            )

        # Migration v4 intentionally keeps the old frontend-owned links so a
        # database backup can still be opened by the previous release. Once a
        # named set no longer contains this certificate, those shadow links are
        # no longer effective and must not prevent the certificate row from being
        # removed.
        for link in list(cert.frontend_links):
            if link.frontend.certificate_set_id is not None:
                db.delete(link)
        db.flush()
        db.expire(cert, ["frontend_links"])
        values = {column.key: getattr(cert, column.key) for column in models.Certificate.__table__.columns if column.key != "id"}
        db.delete(cert)
        # From here on nobody can choose it any more, while Certbot takes its time.
        db.commit()
        # Records of old releases may share the certificate at Certbot and the files.
        lineage = values["lineage_name"] if values["cert_type"] == "letsencrypt" else None
        if lineage and db.query(models.Certificate).filter_by(lineage_name=lineage).count():
            lineage = None

    if lineage:
        try:
            ssl_manager.delete_letsencrypt_lineage(lineage)
        except RuntimeError as exc:
            with FRONTEND_WRITE_LOCK:
                db.add(models.Certificate(**values))
                db.commit()
            raise HTTPException(500, str(exc)) from exc
    with FRONTEND_WRITE_LOCK:
        if not db.query(models.Certificate).filter_by(cert_path=values["cert_path"]).count():
            ssl_manager.delete_cert_files(values["cert_path"], values["key_path"], values["combined_path"])
    return {"ok": True}
