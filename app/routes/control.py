from fastapi import APIRouter, HTTPException

from .. import haproxy

router = APIRouter()


@router.get("/api/status")
def get_status():
    return haproxy.get_haproxy_status()


@router.post("/api/haproxy/start")
def start():
    ok, msg = haproxy.start_haproxy()
    if not ok:
        raise HTTPException(500, msg)
    return {"ok": True, "message": msg}


@router.post("/api/haproxy/stop")
def stop():
    ok, msg = haproxy.stop_haproxy()
    if not ok:
        raise HTTPException(500, msg)
    return {"ok": True, "message": msg}


@router.post("/api/haproxy/reload")
def reload():
    ok, msg = haproxy.reload_haproxy()
    if not ok:
        raise HTTPException(500, msg)
    return {"ok": True, "message": msg}


@router.post("/api/haproxy/restart")
def restart():
    ok, msg = haproxy.restart_haproxy()
    if not ok:
        raise HTTPException(500, msg)
    return {"ok": True, "message": msg}
