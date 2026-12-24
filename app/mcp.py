"""The Model Context Protocol, by which AI assistants use this manager.

One address answers one JSON message with another and keeps nothing between them.
Both the current protocol (2026-07-28) and the ones that begin with a handshake are
spoken. What an assistant can do is in ``assistant``; here is only who may ask and how.
"""

import base64
import binascii
import hashlib
import ipaddress
import json
import secrets
import threading
import time
from collections import deque
from datetime import timedelta
from urllib.parse import urlsplit

from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from . import auth, models
from .database import SessionLocal

MODERN = ("2026-07-28",)
HANDSHAKE = ("2025-11-25", "2025-06-18", "2025-03-26")
META = "io.modelcontextprotocol/"
SERVER = {"name": "reverse-proxy-manager", "title": "Reverse Proxy Manager", "version": ""}  # the version is set by app/main.py
LEVELS = ("read", "draft", "apply")
PREFIX = "rpm_"
MAX_BODY = 256 * 1024
CALLS_PER_MINUTE = 120
# Where Claude connects from: platform.claude.com/docs/en/api/ip-addresses. Everybody
# who uses Claude shares them, so they narrow the door but never replace the key.
CLOUD = tuple(map(ipaddress.ip_network, ("160.79.104.0/21", "153.61.208.0/20")))
ANYWHERE, MAY_KEEP = "mcp_anywhere", "mcp_may_keep"

PARSE_ERROR, INVALID_REQUEST, NO_METHOD, INVALID_PARAMS = -32700, -32600, -32601, -32602
HEADER_MISMATCH, UNSUPPORTED_VERSION = -32020, -32022


# --- who may ask -------------------------------------------------------------


def _address(value: str):
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def is_cloud(value: str) -> bool:
    address = _address(value)
    return address is not None and any(address in network for network in CLOUD)


def public_host(db: Session) -> str:
    row = db.query(models.GlobalConfig).filter_by(key="mcp_host").first()
    return row.value if row else ""


def allows(db: Session, setting: str) -> bool:
    """A switch of the owner; everything is off until it is switched on."""
    row = db.get(models.AppSetting, setting)
    return bool(row and row.value == "true")


def may_connect(db: Session, client: str) -> bool:
    """At the public address: the cloud of Claude, the own network, or everybody if wanted."""
    address = _address(client)
    if address is None:
        return False
    return allows(db, ANYWHERE) or not address.is_global or is_cloud(client)


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


def create_key(db: Session, name: str, level: str, days: int) -> tuple[models.AccessKey, str]:
    token = PREFIX + secrets.token_urlsafe(32)
    now = auth.utcnow()
    key = models.AccessKey(
        name=name, level=level, hint=f"{token[:8]}…{token[-4:]}", token_hash=_digest(token),
        created_at=now, expires_at=now + timedelta(days=days) if days else None,
    )
    db.add(key)
    db.commit()
    return key, token


def _find_key(db: Session, request: Request) -> models.AccessKey | None:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        token = request.headers.get("x-api-key", "")
    token = token.strip()
    if not token.startswith(PREFIX) or len(token) > 100:
        return None
    key = db.query(models.AccessKey).filter_by(token_hash=_digest(token)).first()
    return key if key and (key.expires_at is None or key.expires_at > auth.utcnow()) else None


_calls: dict[int, deque] = {}
_calls_lock = threading.Lock()


def _too_many(key_id: int) -> bool:
    """An assistant that runs in circles must not take the server with it."""
    now = time.monotonic()
    with _calls_lock:
        calls = _calls.setdefault(key_id, deque(maxlen=CALLS_PER_MINUTE))
        if len(calls) == CALLS_PER_MINUTE and calls[0] > now - 60:
            return True
        calls.append(now)
        return False


# --- the protocol ------------------------------------------------------------


class Refused(Exception):
    def __init__(self, code: int, message: str, status: int = 400, data: dict | None = None) -> None:
        super().__init__(message)
        self.error = {"code": code, "message": message, **({"data": data} if data else {})}
        self.status = status


def _reply(identifier, status: int = 200, **content) -> JSONResponse:
    message = {"jsonrpc": "2.0", **({} if identifier is None else {"id": identifier}), **content}
    return JSONResponse(message, status, headers={"Cache-Control": "no-store"})


def _header_value(value: str) -> str:
    if value.startswith("=?base64?") and value.endswith("?="):
        try:
            return base64.b64decode(value[9:-2], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError) as exc:
            raise Refused(HEADER_MISMATCH, "Header mismatch: Mcp-Name is not valid Base64") from exc
    return value


def _is_modern(headers, method: str, params: dict) -> bool:
    """Which kind of protocol the message speaks; refuses what contradicts itself."""
    stated = headers.get("mcp-protocol-version", "")
    meta = params.get("_meta")
    meta = meta if isinstance(meta, dict) else {}
    version = meta.get(f"{META}protocolVersion")
    if version is None and (method == "initialize" or stated in ("", *HANDSHAKE)):
        return False
    if version is not None and version != stated:
        raise Refused(HEADER_MISMATCH, "Header mismatch: MCP-Protocol-Version does not match the body")
    if stated not in MODERN:
        raise Refused(UNSUPPORTED_VERSION, "Unsupported protocol version", data={
            "supported": [*MODERN, *HANDSHAKE], "requested": stated[:40],
        })
    if version is None or not isinstance(meta.get(f"{META}clientCapabilities"), dict):
        raise Refused(INVALID_PARAMS, "Invalid params: _meta must name the protocol version and the capabilities")
    if headers.get("mcp-method") != method:
        raise Refused(HEADER_MISMATCH, "Header mismatch: Mcp-Method does not match the body")
    if method == "tools/call" and _header_value(headers.get("mcp-name", "")) != params.get("name"):
        raise Refused(HEADER_MISMATCH, "Header mismatch: Mcp-Name does not match the body")
    return True


def _client_name(params: dict, headers) -> str:
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    info = params.get("clientInfo") or meta.get(f"{META}clientInfo")
    name = info.get("name") if isinstance(info, dict) else None
    name = name if isinstance(name, str) else headers.get("user-agent", "")
    return "".join(char for char in name if char.isprintable())[:100]


def _answer(method: str, params: dict, modern: bool, key: models.AccessKey, client: str) -> dict:
    from . import assistant

    if method == "initialize" and not modern:
        wanted = params.get("protocolVersion")
        return {
            "protocolVersion": wanted if wanted in HANDSHAKE else HANDSHAKE[0],
            "capabilities": {"tools": {}}, "serverInfo": SERVER,
            "instructions": assistant.instructions(key.level),
        }
    if method == "ping" and not modern:
        return {}
    # The answers depend on the key, so nobody may keep them for others.
    cache = {"ttlMs": 60_000, "cacheScope": "private"} if modern else {}
    if method == "server/discover" and modern:
        return {
            "supportedVersions": [*MODERN, *HANDSHAKE], "capabilities": {"tools": {}},
            "instructions": assistant.instructions(key.level), **cache,
        }
    if method == "tools/list":
        return {"tools": assistant.listing(key.level), **cache}
    if method == "tools/call":
        arguments = params.get("arguments")
        if arguments is not None and not isinstance(arguments, dict):
            raise Refused(INVALID_PARAMS, "Invalid params: arguments must be an object")
        tool = assistant.TOOLS.get(params.get("name")) if isinstance(params.get("name"), str) else None
        if tool is None:
            raise Refused(INVALID_PARAMS, f"Unknown tool: {str(params.get('name'))[:80]}", 400 if modern else 200)
        text, failed = assistant.call(tool, arguments or {}, assistant.Caller(key.id, key.name, key.level, client))
        return {"content": [{"type": "text", "text": text}], "isError": failed}
    raise Refused(NO_METHOD, "Method not found", 404 if modern else 200)


def _handle(message: dict, headers, client: str, key_id: int) -> Response:
    identifier, method = message.get("id"), message["method"]
    params = message.get("params")
    try:
        if not isinstance(params, dict | None):
            raise Refused(INVALID_PARAMS, "Invalid params: an object is expected")
        params = params or {}
        modern = _is_modern(headers, method, params)
        with SessionLocal() as db:
            key = db.get(models.AccessKey, key_id)
            if key is None:
                return _unauthorised()
            name = _client_name(params, headers)
            now = auth.utcnow()
            # Later messages of the older protocol do not say whose they are.
            named = method == "initialize" or modern
            if (
                key.last_used_at is None or key.last_used_at < now - timedelta(seconds=30)
                or key.last_ip != client or named and key.last_client != name
            ):
                key.last_used_at, key.last_ip = now, client[:64]
                if named or not key.last_client:
                    key.last_client = name
                db.commit()
                db.refresh(key)
            db.expunge(key)
        result = _answer(method, params, modern, key, client)
    except Refused as refused:
        return _reply(identifier, refused.status, error=refused.error)
    if modern:
        result = {"resultType": "complete", **result, "_meta": {f"{META}serverInfo": SERVER}}
    return _reply(identifier, result=result)


def _unauthorised() -> Response:
    return JSONResponse(
        {"error": "invalid_token", "error_description": "A valid access key is needed"}, 401,
        headers={"WWW-Authenticate": 'Bearer realm="Reverse Proxy Manager"', "Cache-Control": "no-store"},
    )


def _authorise(request: Request) -> int | None:
    with SessionLocal() as db:
        key = _find_key(db, request)
        return key.id if key else None


async def endpoint(request: Request, client: str) -> Response:
    """``client`` is the address the caller of this function vouches for."""
    origin = request.headers.get("origin")
    if origin is not None and urlsplit(origin).netloc.lower() != request.headers.get("host", "").lower():
        return _reply(None, 403, error={"code": INVALID_REQUEST, "message": "This origin may not connect"})
    key_id = await run_in_threadpool(_authorise, request)
    if key_id is None:
        return _unauthorised()
    if request.method != "POST":
        return Response(status_code=405, headers={"Allow": "POST"})
    if _too_many(key_id):
        return Response("Too many requests", 429, headers={"Retry-After": "30"})
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            return _reply(None, 413, error={"code": INVALID_REQUEST, "message": "The message is too large"})
    try:
        message = json.loads(body)
    except (ValueError, RecursionError):
        return _reply(None, 400, error={"code": PARSE_ERROR, "message": "Parse error"})
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _reply(None, 400, error={"code": INVALID_REQUEST, "message": "One JSON-RPC 2.0 message is expected"})
    if not isinstance(message.get("method"), str):
        # An answer to a question that was never asked.
        known = "result" in message or "error" in message
        return Response(status_code=202) if known else _reply(
            None, 400, error={"code": INVALID_REQUEST, "message": "The method is missing"})
    if "id" not in message:
        return Response(status_code=202)
    if isinstance(message["id"], bool) or not isinstance(message["id"], str | int):
        return _reply(None, 400, error={"code": INVALID_REQUEST, "message": "The id must be text or a number"})
    return await run_in_threadpool(_handle, message, request.headers, client, key_id)
