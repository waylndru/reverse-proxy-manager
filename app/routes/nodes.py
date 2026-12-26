"""Other servers: connecting them, using them, and being one of them."""

import asyncio
import re
import socket
import time
from email.utils import parsedate_to_datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from .. import journal, link, models, nodes, schemas
from ..database import SessionLocal, get_db
from ..release import COMMAND

router = APIRouter()
MAX_BODY = 32 * 1024 * 1024
# Applying, installing a web server or making a copy may take minutes.
ANSWER_SECONDS, LOOK_SECONDS = 900, 90
# The page of this manager must never take a script or a document from another server.
TYPES = {"application/json", "text/event-stream"}


def _state(db: Session, own: bool = False) -> dict:
    return {
        **({"own": {"name": socket.gethostname(), "summary": nodes.summary(db, None)}} if own else {}),
        "nodes": [nodes.describe(row) for row in db.query(models.Node).order_by(models.Node.name)],
        "controllers": [{
            "id": row.id, "name": row.name, "created_at": row.created_at.isoformat(), "last_ip": row.last_ip,
            "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None,
        } for row in db.query(models.Controller).order_by(models.Controller.id)],
        "version": nodes.version, "command": f"{COMMAND} -s -- --managed",
    }


# --- for the person at the managing side -------------------------------------


@router.get("/api/nodes")
def list_nodes(own: bool = False, db: Session = Depends(get_db)):
    return _state(db, own)


@router.post("/api/nodes")
def add_node(body: schemas.NodeJoin, db: Session = Depends(get_db)):
    try:
        node = nodes.join(db, body.code, body.name, body.address)
    except nodes.NodeError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {**_state(db), "added": node.id}


@router.put("/api/nodes/{node_id}")
def change_node(node_id: int, body: schemas.NodeChange, db: Session = Depends(get_db)):
    node = db.get(models.Node, node_id)
    if not node:
        raise HTTPException(404, "There is no such server")
    try:
        node.address, node.port = nodes.split_address(body.address, node.port)
    except nodes.NodeError as exc:
        raise HTTPException(400, str(exc)) from exc
    node.name = nodes.free_name(db, body.name, node.id)
    db.commit()
    nodes.node_watch.wake()
    return _state(db)


@router.delete("/api/nodes/{node_id}")
def remove_node(node_id: int, db: Session = Depends(get_db)):
    node = db.get(models.Node, node_id)
    if not node:
        raise HTTPException(404, "There is no such server")
    told = nodes.leave(db, node)
    return {**_state(db), "told": told}


def _date(value: str):
    try:
        return parsedate_to_datetime(value) if value.isascii() and value.isprintable() else None
    except ValueError:
        return None


def _peer(node_id: int) -> tuple[str, link.Peer] | None:
    with SessionLocal() as db:
        node = db.get(models.Node, node_id)
        return (node.name, nodes.peer_of(node)) if node else None


@router.api_route("/api/at/{node_id}/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
async def use_node(node_id: int, request: Request):
    """The interface of another manager. The person has been checked here, the other side checks the key."""
    found = await run_in_threadpool(_peer, node_id)
    if not found:
        raise HTTPException(404, "There is no such server")
    name, peer = found
    raw = request.scope["raw_path"].decode("latin-1").partition("?")[0]
    inner = raw.removeprefix(f"/api/at/{node_id}/")
    query = request.scope["query_string"].decode("latin-1")
    if inner == raw or not re.fullmatch(r"[A-Za-z0-9._~!$&'()*+,;=:@%/-]+", inner) or {".", ".."} & set(inner.split("/")):
        raise HTTPException(400, "This is not an address of the manager")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise HTTPException(413, "The request is too large")
    headers = {"Content-Type": "application/json"} if body else {}
    if request.client:
        headers["X-RPM-Person"] = request.client.host
    lasting = inner == "live/stream"
    until = time.monotonic() + (LOOK_SECONDS if request.method == "GET" else ANSWER_SECONDS)
    try:
        async with asyncio.timeout(until - time.monotonic()):
            answer = await link.send(peer, request.method, f"/api/{inner}" + (f"?{query}" if query else ""), body, headers, LOOK_SECONDS if lasting else ANSWER_SECONDS)
    except (OSError, link.h11.LocalProtocolError) as exc:
        exc = "no answer in time" if type(exc) is TimeoutError else exc
        raise HTTPException(502, {"code": "node_unreachable", "message": f"{name} does not answer: {exc}"}) from exc
    if answer.status == 401 or answer.status < 200 or 300 <= answer.status < 400:
        # For the browser 401 means that the person is signed out here.
        answer.close()
        raise HTTPException(502, {
            "code": "node_refused", "message": f"{name} does not let this manager in any longer. Connect it anew",
        })
    kind = answer.headers.get("content-type", "").partition(";")[0].strip().lower()
    result = {"Cache-Control": "no-store"}
    if _date(answer.headers.get("date", "")):
        result["X-Server-Date"] = answer.headers["date"]  # deadlines are told by that clock
    if kind not in TYPES:
        kind = "application/octet-stream"
        given = re.search(r'filename="([A-Za-z0-9._-]{1,120})"', answer.headers.get("content-disposition", ""))
        result["Content-Disposition"] = f'attachment; filename="{given[1] if given else "download"}"'
    elif kind == "text/event-stream":
        result["X-Accel-Buffering"] = "no"

    async def content():
        try:
            async for chunk in answer.body:
                yield chunk
        except link.LinkError:
            pass  # the browser notices the end and asks again
        finally:
            answer.close()

    if kind != "application/json":
        return StreamingResponse(content(), answer.status, result, kind)
    # A cut answer must not look like a whole one.
    try:
        async with asyncio.timeout(max(1, until - time.monotonic())):
            return Response(await link._read(answer), answer.status, result, kind)
    except OSError as exc:
        raise HTTPException(502, {"code": "node_unreachable", "message": f"{name}: {exc or 'no answer in time'}"}) from exc


# --- for the person at the managed side --------------------------------------


@router.post("/api/controllers/code")
def make_code(db: Session = Depends(get_db)):
    try:
        return nodes.invite(db)
    except nodes.NodeError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.delete("/api/controllers/{controller_id}")
def remove_controller(controller_id: int, db: Session = Depends(get_db)):
    row = db.get(models.Controller, controller_id)
    if not row:
        raise HTTPException(404, "There is no such manager")
    name = row.name
    db.delete(row)
    db.commit()
    journal.add_event("controller_removed", "info", name)
    return _state(db)


# --- between the managers ----------------------------------------------------


@router.post("/api/node/pair", include_in_schema=False)
def pair(body: schemas.NodePair, request: Request, db: Session = Depends(get_db)):
    """Open to everybody: only a fresh joining code gets anything out of it."""
    try:
        return {"token": nodes.accept(db, body.secret, body.name, request.client.host if request.client else "")}
    except nodes.NodeError as exc:
        raise HTTPException(403, str(exc)) from exc


@router.post("/api/node/proof", include_in_schema=False)
def prove(body: schemas.NodeProof, db: Session = Depends(get_db)):
    """Open to everybody: without the key the answer cannot be told from noise."""
    return {"proofs": nodes.proofs(db, body.nonce)}


def _controller(request: Request) -> int:
    number = getattr(request.state, "controller_id", None)
    if number is None:
        raise HTTPException(403, "Only another manager can ask for this")
    return number


@router.get("/api/node/summary", include_in_schema=False)
def summary(request: Request, after: int | None = None, db: Session = Depends(get_db)):
    _controller(request)
    return nodes.summary(db, after)


@router.post("/api/node/leave", include_in_schema=False)
def leave(request: Request, db: Session = Depends(get_db)):
    row = db.get(models.Controller, _controller(request))
    if row:
        name = row.name
        db.delete(row)
        db.commit()
        journal.add_event("controller_removed", "info", name)
    return JSONResponse({"ok": True})
