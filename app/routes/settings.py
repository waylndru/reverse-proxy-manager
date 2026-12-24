from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import changes, models, schemas, storage, topology
from ..engines import haproxy
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK

router = APIRouter()


@router.get("/api/settings")
def get_settings(db: Session = Depends(get_db)):
    configs = db.query(models.GlobalConfig).all()
    result = {c.key: c.value for c in configs}
    result["stats_pass_set"] = bool(result.get("stats_pass"))
    result.pop("stats_pass", None)
    result["storage"] = storage.storage_summary()
    return result


@router.put("/api/settings")
def update_settings(data: schemas.SettingsUpdate, db: Session = Depends(get_db)):
    with FRONTEND_WRITE_LOCK:
        return _update(data, db)


def _update(data: schemas.SettingsUpdate, db: Session) -> dict:
    before = topology.statistics_port(db)
    if data.stats_enabled and data.stats_port != before:
        taken = db.query(models.Frontend).filter(
            models.Frontend.enabled.is_(True), models.Frontend.mode != "udp", models.Frontend.bind_port == data.stats_port,
        ).first()
        if taken:
            raise HTTPException(409, f"Port {data.stats_port} already belongs to '{taken.name}'")
    request_body = data.model_dump(exclude_none=True)
    for key, value in request_body.items():
        if isinstance(value, bool):
            value = str(value).lower()
        existing = db.query(models.GlobalConfig).filter(models.GlobalConfig.key == key).first()
        if existing:
            existing.value = str(value)
        else:
            db.add(models.GlobalConfig(key=key, value=str(value)))
    db.commit()
    removed_backups = changes.prune_backups(data.config_backup_limit)
    removed_lists = haproxy.cleanup_crt_lists()
    return {
        "ok": True,
        "removed_backups": removed_backups,
        "removed_crt_lists": removed_lists,
        "storage": storage.storage_summary(),
    }
