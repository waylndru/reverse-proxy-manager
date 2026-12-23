from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import certificate_sets, models, schemas
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK

router = APIRouter()


def _certificate_set_certificates(
    db: Session,
    data: schemas.CertificateSetCreate,
) -> list[models.Certificate]:
    certificates = db.query(models.Certificate).filter(
        models.Certificate.id.in_(data.certificate_ids)
    ).all()
    if len(certificates) != len(data.certificate_ids):
        found = {certificate.id for certificate in certificates}
        missing = sorted(set(data.certificate_ids) - found)
        raise HTTPException(400, f"Certificate IDs not found: {missing}")
    try:
        certificate_sets.validate_certificate_set(
            certificates,
            data.default_certificate_id,
            [],
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return certificates


def _replace_certificate_set_links(
    certificate_set: models.CertificateSet,
    data: schemas.CertificateSetCreate,
) -> None:
    certificate_set.certificate_links.clear()
    for position, certificate_id in enumerate(data.certificate_ids):
        certificate_set.certificate_links.append(
            models.CertificateSetCertificate(
                certificate_id=certificate_id,
                sort_order=position,
            )
        )


def _validate_certificate_set_consumers(
    certificate_set: models.CertificateSet,
    certificates: list[models.Certificate],
    default_certificate_id: int,
) -> None:
    for frontend in certificate_set.frontends:
        try:
            certificate_sets.validate_certificate_set(
                certificates,
                default_certificate_id,
                [
                    rule.match_value
                    for rule in frontend.routing_rules
                    if rule.rule_type == "host"
                ],
            )
        except ValueError as exc:
            raise HTTPException(
                400,
                f"Frontend '{frontend.name}' would become invalid: {exc}",
            ) from exc


@router.get(
    "/api/certificate-sets",
    response_model=list[schemas.CertificateSetOut],
)
def list_certificate_sets(db: Session = Depends(get_db)):
    return db.query(models.CertificateSet).order_by(
        models.CertificateSet.name
    ).all()


@router.post(
    "/api/certificate-sets",
    response_model=schemas.CertificateSetOut,
)
def create_certificate_set(
    data: schemas.CertificateSetCreate,
    db: Session = Depends(get_db),
):
    with FRONTEND_WRITE_LOCK:
        if db.query(models.CertificateSet).filter(
            models.CertificateSet.name == data.name
        ).first():
            raise HTTPException(
                400,
                f"Certificate set '{data.name}' already exists",
            )
        _certificate_set_certificates(db, data)
        certificate_set = models.CertificateSet(
            name=data.name,
            description=data.description,
            default_certificate_id=data.default_certificate_id,
        )
        db.add(certificate_set)
        db.flush()
        _replace_certificate_set_links(certificate_set, data)
        db.commit()
        db.refresh(certificate_set)
        return certificate_set


@router.put(
    "/api/certificate-sets/{certificate_set_id}",
    response_model=schemas.CertificateSetOut,
)
def update_certificate_set(
    certificate_set_id: int,
    data: schemas.CertificateSetCreate,
    db: Session = Depends(get_db),
):
    with FRONTEND_WRITE_LOCK:
        certificate_set = db.get(models.CertificateSet, certificate_set_id)
        if not certificate_set:
            raise HTTPException(404, "Certificate set not found")
        duplicate = db.query(models.CertificateSet).filter(
            models.CertificateSet.name == data.name,
            models.CertificateSet.id != certificate_set_id,
        ).first()
        if duplicate:
            raise HTTPException(
                400,
                f"Certificate set '{data.name}' already exists",
            )
        certificates = _certificate_set_certificates(db, data)
        _validate_certificate_set_consumers(
            certificate_set,
            certificates,
            data.default_certificate_id,
        )
        certificate_set.name = data.name
        certificate_set.description = data.description
        certificate_set.default_certificate_id = data.default_certificate_id
        certificate_set.updated_at = datetime.now(timezone.utc)
        _replace_certificate_set_links(certificate_set, data)
        db.commit()
        db.refresh(certificate_set)
        return certificate_set


@router.delete("/api/certificate-sets/{certificate_set_id}")
def delete_certificate_set(
    certificate_set_id: int,
    db: Session = Depends(get_db),
):
    with FRONTEND_WRITE_LOCK:
        certificate_set = db.get(models.CertificateSet, certificate_set_id)
        if not certificate_set:
            raise HTTPException(404, "Certificate set not found")
        consumers = sorted(
            frontend.name
            for frontend in certificate_set.frontends
        )
        if consumers:
            raise HTTPException(
                409,
                {
                    "message": "Certificate set is used by frontends",
                    "frontends": consumers,
                },
            )
        db.delete(certificate_set)
        db.commit()
        return {"ok": True}
