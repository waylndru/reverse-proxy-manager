"""Access keys for AI assistants and the address they come to."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import assistant, auth, journal, mcp, models, schemas, trace
from ..database import get_db
from ..safety import names_match

router = APIRouter()


def _key_out(key: models.AccessKey) -> dict:
    return {
        "id": key.id, "name": key.name, "level": key.level, "hint": key.hint,
        "created_at": key.created_at.isoformat(),
        "expires_at": key.expires_at.isoformat() if key.expires_at else None,
        "expired": bool(key.expires_at and key.expires_at <= auth.utcnow()),
        "last_used_at": key.last_used_at.isoformat() if key.last_used_at else None,
        "last_ip": key.last_ip, "last_client": key.last_client, "from_cloud": mcp.is_cloud(key.last_ip),
    }


@router.get("/api/assistants")
def assistants_state(db: Session = Depends(get_db)):
    host = mcp.public_host(db)
    entries = db.query(models.Frontend).filter_by(mode="http", enabled=True, ssl_enabled=True, bind_port=443).all()
    return {
        "host": host, "anywhere": mcp.allows(db, mcp.ANYWHERE), "may_keep": mcp.allows(db, mcp.MAY_KEEP),
        "entry": bool(entries),
        "covered": bool(host) and any(trace.covering_certificate(entry, host) for entry in entries),
        "keys": [_key_out(key) for key in db.query(models.AccessKey).order_by(models.AccessKey.id)],
        "tools": [
            {"name": tool.name, "title": tool.title, "level": tool.level} for tool in assistant.TOOLS.values()
        ],
        "actions": journal.list_events(12, kind="assistant"),
    }


@router.put("/api/assistants")
def update_assistants(body: schemas.AssistantSettings, db: Session = Depends(get_db)):
    if body.host:
        values = {row.key: row.value for row in db.query(models.GlobalConfig)}
        rules = db.query(models.RoutingRule).filter(models.RoutingRule.rule_type.in_(("host", "path", "path_prefix")))
        names = {
            (rule.match_value if rule.rule_type == "host" else rule.match_host or "").lower() for rule in rules
        }
        # Names that are passed on encrypted never get as far as the manager.
        passed = any(
            names_match(name.lower(), body.host) for route in db.query(models.PassthroughRoute).join(models.Frontend)
            .filter(models.Frontend.bind_port == 443) for name in route.domains
        )
        if passed or body.host in names or body.host in {values.get("portal_host"), values.get("status_host")}:
            raise HTTPException(400, f"'{body.host}' is already in use; assistants need an address of their own")
    row = db.query(models.GlobalConfig).filter_by(key="mcp_host").first()
    if row:
        row.value = body.host
    else:
        db.add(models.GlobalConfig(key="mcp_host", value=body.host))
    db.merge(models.AppSetting(key=mcp.ANYWHERE, value=str(body.anywhere).lower()))
    db.commit()
    return assistants_state(db)


@router.put("/api/assistants/keep")
def let_assistants_keep(body: schemas.AssistantsMayKeep, db: Session = Depends(get_db)):
    """Whether an assistant may end the trial of a configuration in place of the owner."""
    db.merge(models.AppSetting(key=mcp.MAY_KEEP, value=str(body.allowed).lower()))
    db.commit()
    return assistants_state(db)


@router.post("/api/assistants/keys")
def create_key(body: schemas.AccessKeyCreate, db: Session = Depends(get_db)):
    if db.query(models.AccessKey).count() >= 50:
        raise HTTPException(400, "There are 50 keys already; delete those you do not need")
    key, token = mcp.create_key(db, body.name, body.level, body.days)
    journal.add_event("key_created", "info", key.name, level=key.level)
    return {**_key_out(key), "token": token}


@router.delete("/api/assistants/keys/{key_id}")
def delete_key(key_id: int, db: Session = Depends(get_db)):
    key = db.get(models.AccessKey, key_id)
    if not key:
        raise HTTPException(404, "There is no such key")
    name = key.name
    db.delete(key)
    db.commit()
    journal.add_event("key_deleted", "info", name)
    return {"ok": True}
