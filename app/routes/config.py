from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import changes, engines, journal, models, restore, storage
from ..engines import applied, haproxy
from ..database import get_db
from ..locks import FRONTEND_WRITE_LOCK

router = APIRouter()


def _config_backup_limit(db: Session) -> int:
    value = db.query(models.GlobalConfig).filter(
        models.GlobalConfig.key == "config_backup_limit"
    ).first()
    try:
        limit = int(value.value) if value else 50
    except (TypeError, ValueError):
        limit = 50
    return max(5, min(500, limit))


def _generate(db: Session) -> tuple[str, dict]:
    try:
        return restore.generate_consistent(db)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


def _finalize_storage(db: Session, config: str) -> str:
    try:
        removed_backups = changes.prune_backups(_config_backup_limit(db))
        removed_lists = haproxy.cleanup_crt_lists(config)
    except (OSError, ValueError) as exc:
        return f" Storage cleanup warning: {exc}"
    details = []
    if removed_backups:
        details.append(f"removed {removed_backups} expired backup(s)")
    if removed_lists:
        details.append(f"removed {removed_lists} unreferenced crt-list file(s)")
    return f" Storage cleanup: {', '.join(details)}." if details else ""


@router.get("/api/config/generate")
def generate_config(db: Session = Depends(get_db)):
    config, _state = _generate(db)
    return {"config": changes._mask(config)}


@router.post("/api/config/validate")
def validate_config(db: Session = Depends(get_db)):
    config, _state = _generate(db)
    name = engines.selected(db)
    valid, message = engines.validate(name, config)
    if valid:
        valid, policy_message = engines.check_policy(name, config)
        if not valid:
            message = policy_message
    return {"valid": valid, "message": message, "config": changes._mask(config)}


def _refuse_during_trial() -> None:
    """The end of the trial would silently replace whatever is installed meanwhile."""
    try:
        changes.finish_interrupted()
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    if changes.pending() is not None:
        raise HTTPException(409, "The last change still waits for your decision: keep it or undo it first")


@router.post("/api/config/apply")
@router.post("/api/config/apply-and-reload")
def apply_and_reload(db: Session = Depends(get_db)):
    """For scripts: applies like the page Changes does, without a trial."""
    _refuse_during_trial()
    try:
        result = changes.apply(db, finalize=_finalize_storage)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not result["ok"]:
        raise HTTPException(400, f"Sites stopped answering, the previous configuration is back: {', '.join(result['broken'])}")
    return {"ok": True, "message": result["message"]}


def _install(action):
    """Put a backup to work: like a change, but without a trial."""
    before = restore._backup_names()
    try:
        result = action()
    except Exception as exc:
        problem = changes.put_back()
        if isinstance(exc, restore.RestoreError):
            raise HTTPException(400, f"{exc}{problem}") from exc
        raise
    changes.installed()
    replaced = sorted(restore._backup_names() - before, key=restore.made_at)
    journal.add_event(
        "applied", "good", "configuration", sites=0, backup=replaced[0] if replaced else "", confirm_seconds=0,
    )
    return result


@router.get("/api/backups")
def list_backups():
    return storage.get_backups()


@router.post("/api/backups/{filename}/restore")
def restore_backup(
    filename: str,
    allow_config_only: bool = False,
    db: Session = Depends(get_db),
):
    if filename != Path(filename).name or not storage.BACKUP_RE.fullmatch(filename):
        raise HTTPException(400, "Invalid backup filename")
    backup_dir = storage.BACKUP_DIR.resolve()
    backup_path = (backup_dir / filename).resolve()
    if backup_path.parent != backup_dir or not backup_path.is_file():
        raise HTTPException(404, "Backup not found")
    if backup_path.stat().st_size > 2_000_000:
        raise HTTPException(400, "Backup is too large")

    with FRONTEND_WRITE_LOCK:
        _refuse_during_trial()
        if not storage.backup_has_state(backup_path):
            if not allow_config_only:
                raise HTTPException(
                    409,
                    {
                        "code": "config_only_restore",
                        "message": (
                            "This backup has no usable desired-state snapshot (it was "
                            "created by an older release, or the live file had been "
                            "changed outside the manager). Restoring it would only "
                            "replace the live config file; the next Apply would overwrite "
                            "it again. Repeat the request with allow_config_only=true to "
                            "confirm a temporary config-only restore."
                        ),
                    },
                )
            config = engines.read_config(backup_path)
            engine = engines.of_backup(filename)
            valid, msg = engines.validate(engine, config)
            if not valid:
                raise HTTPException(400, f"Backup config is invalid: {msg}")

            def install() -> None:
                ok, message = restore.apply_generated(config, None, True, engine=engine)
                if not ok:
                    raise HTTPException(500, message)

            _install(install)
            return {
                "ok": True,
                "mode": "config_only",
                "message": (
                    f"Restored config file from {filename}. Desired state in the "
                    "database was NOT restored; the next Apply will overwrite this "
                    "configuration."
                    + _finalize_storage(db, config)
                ),
            }

        running = applied.tables()
        generated = _install(lambda: restore.apply_restore_point(db, backup_path))
        message = f"State and configuration restored from {filename}." + _finalize_storage(db, generated)
        restored = applied.tables()
    changes.follow_names(db, running, restored)
    return {"ok": True, "mode": "full", "message": message}
