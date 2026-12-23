from fastapi import APIRouter, HTTPException

from .. import engines

router = APIRouter()


@router.get("/api/status")
def get_status():
    return engines.status()


@router.post("/api/server/{action}")
@router.post("/api/haproxy/{action}", include_in_schema=False)
def control(action: str):
    """Start, stop, reload or restart the web server that is in use."""
    if action not in {"start", "stop", "reload", "restart"}:
        raise HTTPException(404, "Unknown action")
    ok, message = engines.control(action)
    if not ok:
        raise HTTPException(500, message)
    return {"ok": True, "message": message}
