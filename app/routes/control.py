from fastapi import APIRouter, HTTPException

from .. import engines, runtime

router = APIRouter()


@router.get("/api/status")
def get_status():
    return engines.status()


@router.post("/api/server/{action}")
def control(action: str):
    """Start, stop, reload or restart the web server that is in use."""
    if action not in {"start", "stop", "reload", "restart"}:
        raise HTTPException(404, "Unknown action")
    ok, message = engines.control(action)
    if not ok:
        raise HTTPException(500, message)
    if action != "stop":
        # HAProxy starts with empty tables of blocked clients and revoked passes.
        runtime.sync(force=True)
    return {"ok": True, "message": message}
