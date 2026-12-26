import errno
import os
import sqlite3
import threading

from fastapi import FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import OperationalError
from starlette.concurrency import run_in_threadpool
from starlette.middleware.gzip import GZipMiddleware

from . import acme_server, auth, auth_routes, changes, mcp, models, moving, nodes, notify, offsite, portal, release, restore, ssl_manager
from .accesslog import access_log
from .bot import bot
from .database import SessionLocal, get_db, init_db
from .engines.health import prober
from .engines.stats import traffic
from .guard import guard
from .metrics import collector
from .routes import (
    access,
    assistants,
    backends,
    bulk_delete,
    certificate_sets,
    certificates,
    config,
    control,
    dns_providers,
    engines,
    frontends,
    imports,
    node_assistant,
    observability,
    passthrough,
    review,
    services,
    settings,
    tools,
)
from .routes import nodes as node_routes
from .routes import release as release_routes
from .containers import watch as container_watch
from .watch import site_watch

app = FastAPI(title="Reverse Proxy Manager", version="4.11.1")
mcp.SERVER["version"] = release.installed = nodes.version = app.version

app.mount("/static", StaticFiles(directory="static"), name="static")
app.include_router(auth_routes.router)
for module in (
    access,
    assistants,
    backends,
    bulk_delete,
    certificate_sets,
    certificates,
    config,
    control,
    dns_providers,
    engines,
    frontends,
    imports,
    node_assistant,
    observability,
    passthrough,
    node_routes,
    release_routes,
    review,
    services,
    settings,
    tools,
):
    app.include_router(module.router)

PUBLIC_API_PATHS = {
    "/api/auth/login",
    "/api/auth/state",
    # These two take a joining code or tell nothing without a key.
    "/api/node/pair",
    "/api/node/proof",
}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _security_headers(response, path: str) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'; "
        "script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'"
    )
    if path == "/" or path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    elif path.startswith("/static/"):
        # Revalidate, so an update never mixes old scripts with a new page.
        response.headers["Cache-Control"] = "no-cache"
    if os.environ.get("RPM_HSTS", "").lower() in {"1", "true", "yes"}:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"


def _storage_problem(exc: Exception) -> JSONResponse:
    text = str(getattr(exc, "orig", None) or exc)
    print(f"storage: {type(exc).__name__}: {text}", flush=True)
    full = "full" in text or getattr(exc, "errno", None) == errno.ENOSPC
    reason = "The disk of the server is full. The sites keep working; free some space and try again." if full else (
        f"The server could not read or write its data: {text}"
    )
    return JSONResponse({"detail": reason}, status_code=507 if full else 500)


@app.exception_handler(OperationalError)
@app.exception_handler(sqlite3.Error)
@app.exception_handler(OSError)
async def storage_problem(_request: Request, exc: Exception):
    return _storage_problem(exc)


@app.middleware("http")
async def authentication_and_security(request: Request, call_next):
    try:
        response = await _authenticated(request, call_next)
    except OperationalError as exc:
        response = _storage_problem(exc)
    _security_headers(response, request.scope["path"])
    return response


def _refused(request: Request) -> JSONResponse | None:
    """Looks at the session, which may have to wait for the database."""
    with SessionLocal() as db:
        if request.headers.get("authorization", "").lower().startswith(f"bearer {nodes.PREFIX}"):
            return _another_manager(db, request)
        session = auth.get_valid_session(db, request.cookies.get(auth.SESSION_COOKIE))
        if not session:
            return JSONResponse({"detail": "Authentication required"}, status_code=401)
        if request.method not in SAFE_METHODS and not auth.validate_csrf(
            session, request.headers.get("x-csrf-token"),
        ):
            return JSONResponse({"detail": "CSRF validation failed"}, status_code=403)
        request.state.user_id = session.user_id
        request.state.session_id = session.id
    return None


def _another_manager(db, request: Request) -> JSONResponse | None:
    """A key instead of a session. Browsers do not add it by themselves, so no CSRF token is needed."""
    controller = nodes.controller_of(db, request.headers["authorization"])
    if not controller:
        return JSONResponse({"detail": "Authentication required"}, status_code=401)
    if not nodes.may_use(request.scope["path"], request.method):
        return JSONResponse({"detail": "Another manager may not do this"}, status_code=403)
    client, now = request.client.host if request.client else "", auth.utcnow()
    if controller.last_ip != client or not controller.last_used_at or (now - controller.last_used_at).total_seconds() > 60:
        controller.last_ip, controller.last_used_at = client[:64], now
        db.commit()
    request.state.user_id = 0  # nobody of the accounts here
    request.state.controller_id = controller.id
    request.state.person = nodes.person_at(db, request.headers.get("x-rpm-person", ""), controller.id)
    return None


async def _authenticated(request: Request, call_next):
    path = request.scope["path"]
    protected = (
        (path.startswith("/api/") and path not in PUBLIC_API_PATHS)
        or path.startswith("/docs")
        or path.startswith("/redoc")
        or path == "/openapi.json"
    )
    response = await run_in_threadpool(_refused, request) if protected else None
    return response or await call_next(request)


class BodyLimit:
    """Python needs many times the size of a JSON text to take it apart, and three paths are open to everybody."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        answered = False
        limit, seen = 16 * 1024 if scope["path"] in PUBLIC_API_PATHS else node_routes.MAX_BODY, 0

        async def counted():
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > limit:
                raise HTTPException(413)
            return message

        async def corrected(message):
            """Whoever reads the body turns the exception into an answer of its own."""
            nonlocal answered
            if seen <= limit:
                await send(message)
            elif not answered:
                answered = True
                await JSONResponse({"detail": "The request is too large"}, 413, {"Connection": "close"})(scope, receive, send)
        await self.app(scope, counted, corrected)


@app.exception_handler(auth.Busy)
async def too_many_sign_ins(_request: Request, _exc: Exception):
    return JSONResponse({"detail": "Too many sign-ins at this moment. Try again in a few seconds"}, 503, {"Retry-After": "5"})


@app.exception_handler(auth.Locked)
async def too_many_guesses(_request: Request, _exc: Exception):
    return JSONResponse({"detail": "Too many wrong passwords. Try again later"}, 429, {"Retry-After": "300"})


@app.exception_handler(RequestValidationError)
async def not_valid(_request: Request, exc: RequestValidationError):
    """Without what was sent: it may hold a password, and it may be long."""
    return JSONResponse({"detail": jsonable_encoder([
        {key: value for key, value in error.items() if key != "input"} for error in exc.errors()[:50]
    ])}, 422)


class Compression(GZipMiddleware):
    """Fonts are compressed already; everything else shrinks three to ten times."""

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].endswith(".woff2"):
            await self.app(scope, receive, send)
        else:
            await super().__call__(scope, receive, send)


app.add_middleware(Compression, minimum_size=1000, compresslevel=5)
app.add_middleware(BodyLimit)


@app.on_event("startup")
def startup():
    init_db()
    ssl_manager.remove_leftovers()
    if os.environ.get("RPM_DISABLE_ACME_SERVER", "").lower() not in {"1", "true", "yes"}:
        threading.Thread(target=acme_server.start_acme_server, daemon=True).start()
    db = next(get_db())
    for key, value in models.DEFAULT_SETTINGS.items():
        existing = db.query(models.GlobalConfig).filter(models.GlobalConfig.key == key).first()
        if not existing:
            db.add(models.GlobalConfig(key=key, value=value))
    db.commit()
    restore.record_live_state_if_unchanged(db)
    db.close()
    changes.start_guard()
    if os.environ.get("RPM_DISABLE_COLLECTORS", "").lower() not in {"1", "true", "yes"}:
        notify.start()
        guard.start()
        access_log.start()
        access_log.subscribe(traffic.observe)
        prober.start()
        collector.start()
        site_watch.start()
        portal.start()
        offsite.start()
        bot.start()
        container_watch.start()
        moving.start()
        release.release_watch.start()
        nodes.node_watch.start()


@app.get("/")
async def index():
    return FileResponse("static/index.html")


@app.api_route("/mcp", methods=["GET", "POST", "DELETE"], include_in_schema=False)
async def assistants_endpoint(request: Request):
    return await mcp.endpoint(request, request.client.host if request.client else "")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
