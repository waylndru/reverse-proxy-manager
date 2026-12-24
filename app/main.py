import os
import threading

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.gzip import GZipMiddleware

from . import acme_server, auth, auth_routes, changes, mcp, models, notify, offsite, portal, restore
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
    observability,
    passthrough,
    review,
    services,
    settings,
    tools,
)
from .watch import site_watch

app = FastAPI(title="Reverse Proxy Manager", version="4.4.1")
mcp.SERVER["version"] = app.version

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
    observability,
    passthrough,
    review,
    services,
    settings,
    tools,
):
    app.include_router(module.router)

PUBLIC_API_PATHS = {
    "/api/auth/login",
    "/api/auth/state",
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


@app.middleware("http")
async def authentication_and_security(request: Request, call_next):
    path = request.url.path
    protected = (
        (path.startswith("/api/") and path not in PUBLIC_API_PATHS)
        or path.startswith("/docs")
        or path.startswith("/redoc")
        or path == "/openapi.json"
    )
    response = None
    if protected:
        with SessionLocal() as db:
            session = auth.get_valid_session(
                db,
                request.cookies.get(auth.SESSION_COOKIE),
            )
            if not session:
                response = JSONResponse(
                    {"detail": "Authentication required"},
                    status_code=401,
                )
            elif request.method not in SAFE_METHODS and not auth.validate_csrf(
                session,
                request.headers.get("x-csrf-token"),
            ):
                response = JSONResponse(
                    {"detail": "CSRF validation failed"},
                    status_code=403,
                )
            else:
                request.state.user_id = session.user_id
                request.state.session_id = session.id
    if response is None:
        response = await call_next(request)
    _security_headers(response, path)
    return response


class Compression(GZipMiddleware):
    """Fonts are compressed already; everything else shrinks three to ten times."""

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].endswith(".woff2"):
            await self.app(scope, receive, send)
        else:
            await super().__call__(scope, receive, send)


app.add_middleware(Compression, minimum_size=1000, compresslevel=5)


@app.on_event("startup")
def startup():
    init_db()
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


@app.get("/")
async def index():
    return FileResponse("static/index.html")


@app.api_route("/mcp", methods=["GET", "POST", "DELETE"], include_in_schema=False)
async def assistants_endpoint(request: Request):
    return await mcp.endpoint(request, request.client.host if request.client else "")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
