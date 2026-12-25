"""Search for services in the network and copies on another machine."""

import json
import time

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from .. import container_labels, containers, discovery, models, moving, offsite, schemas
from ..database import get_db
from ..privileged import PrivilegedOperationError

router = APIRouter()


@router.get("/api/discovery")
def discovery_state():
    return {**discovery.state, "networks": discovery.local_networks()}


@router.post("/api/discovery")
def start_discovery(body: schemas.DiscoveryRequest, db: Session = Depends(get_db)):
    try:
        discovery.start(db, body.network)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return discovery_state()


@router.get("/api/containers")
def container_list(db: Session = Depends(get_db)):
    result, raw = containers.look(db), {item["name"]: item for item in containers.listed() or []}
    for item in result["containers"]:
        item["wish"] = container_labels.state(db, raw[item["name"]]) if item["name"] in raw else None
        del item["labels"]
    return result


@router.put("/api/containers")
def update_containers(body: schemas.ContainerSettings, db: Session = Depends(get_db)):
    if body.automatic is not None:
        containers.remember(db, containers.AUTOMATIC, str(body.automatic).lower())
        containers.watch.wake.set()
    if body.hide or body.show:
        there = {item["name"] for item in containers.listed() or []}
        hidden = set(json.loads(containers.setting(db, containers.HIDDEN) or "[]")) & there
        hidden = (hidden | {body.hide} - {None}) - {body.show}
        containers.remember(db, containers.HIDDEN, json.dumps(sorted(hidden)))
    return container_list(db)


@router.post("/api/containers/again")
def publish_container_again(body: schemas.ContainerGroup, db: Session = Depends(get_db)):
    container_labels.again(db, body.group)
    return {"ok": True}


@router.get("/api/moving")
def web_servers_here(again: bool = False):
    """Web servers of others that work on this machine, installed or in a container, with their sites."""
    try:
        return {"servers": moving.look(0 if again else moving.FRESH)}
    except PrivilegedOperationError as exc:
        raise HTTPException(503, str(exc)) from exc


@router.post("/api/moving")
def move_in(body: schemas.MoveRequest, db: Session = Depends(get_db)):
    try:
        return moving.move(db, body.id, body.agreed)
    except PrivilegedOperationError as exc:
        raise HTTPException(503, str(exc)) from exc
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(409, str(exc)) from exc


@router.get("/api/offsite")
def offsite_state(db: Session = Depends(get_db)):
    settings = offsite.load_settings(db)
    return {
        "kind": settings["offsite_kind"], "url": settings["offsite_url"], "user": settings["offsite_user"],
        "keep": int(settings["offsite_keep"]), "hour": int(settings["offsite_hour"]),
        "password_set": bool(settings["offsite_password"]),
        "passphrase_set": bool(settings["offsite_passphrase"]),
        "last": json.loads(settings["offsite_last"]),
        "ssh_key": offsite.ssh_key() if settings["offsite_kind"] == "sftp" else "",
    }


@router.get("/api/offsite/key")
def offsite_key():
    return {"ssh_key": offsite.ssh_key()}


@router.put("/api/offsite")
def update_offsite(body: schemas.OffsiteSettings, db: Session = Depends(get_db)):
    values = {
        "offsite_kind": body.kind, "offsite_url": body.url, "offsite_user": body.user,
        "offsite_keep": str(body.keep), "offsite_hour": str(body.hour),
    }
    if body.password is not None:
        values["offsite_password"] = body.password
    if body.passphrase:
        values["offsite_passphrase"] = body.passphrase
    settings = offsite.load_settings(db) | values
    if body.kind:
        if not settings["offsite_passphrase"]:
            raise HTTPException(400, "Set a passphrase: copies are always encrypted")
        try:
            offsite.destination(settings)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    for key, value in values.items():
        db.merge(models.AppSetting(key=key, value=value))
    db.commit()
    return offsite_state(db)


@router.post("/api/offsite/run")
def run_offsite():
    result = offsite.run()
    if not result["ok"]:
        raise HTTPException(400, result["error"])
    return result


@router.post("/api/offsite/download")
def download_copy(body: schemas.PassphraseRequest):
    try:
        content = offsite.create(body.passphrase)
    except (OSError, ValueError) as exc:
        raise HTTPException(400, str(exc)) from exc
    name = time.strftime("reverse-proxy-manager-%Y%m%d-%H%M%S.tar.gz.enc", time.gmtime())
    return Response(content, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{name}"',
    })
