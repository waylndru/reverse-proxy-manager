import os
import threading

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import acme_server, auth, auth_routes, models, restore
from .database import SessionLocal, get_db, init_db
from .routes import (
    backends,
    bulk_delete,
    certificate_sets,
    certificates,
    config,
    control,
    dns_providers,
    frontends,
    imports,
    passthrough,
    settings,
)

app = FastAPI(title="HAProxy Manager", version="1.2.5")

app.mount("/static", StaticFiles(directory="static"), name="static")
app.include_router(auth_routes.router)
for module in (
    backends,
    bulk_delete,
    certificate_sets,
    certificates,
    config,
    control,
    dns_providers,
    frontends,
    imports,
    passthrough,
    settings,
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
        "script-src 'self'; script-src-attr 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'"
    )
    if path == "/" or path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    elif path.startswith("/static/"):
        # Revalidate, so an update never mixes old scripts with a new page.
        response.headers["Cache-Control"] = "no-cache"
    if os.environ.get("HPM_HSTS", "").lower() in {"1", "true", "yes"}:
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


@app.on_event("startup")
def startup():
    init_db()
    if os.environ.get("HPM_DISABLE_ACME_SERVER", "").lower() not in {"1", "true", "yes"}:
        threading.Thread(target=acme_server.start_acme_server, daemon=True).start()
    db = next(get_db())
    defaults = {
        "global_maxconn": "50000",
        "timeout_connect": "5s",
        "timeout_client": "50s",
        "timeout_server": "50s",
        "timeout_tunnel": "1h",
        "stats_enabled": "true",
        "stats_port": "8404",
        "stats_user": "admin",
        "stats_pass": "admin",
    }
    for key, value in defaults.items():
        existing = db.query(models.GlobalConfig).filter(models.GlobalConfig.key == key).first()
        if not existing:
            db.add(models.GlobalConfig(key=key, value=value))
    db.commit()
    restore.record_live_state_if_unchanged(db)
    db.close()


@app.get("/")
async def index():
    return FileResponse("static/index.html")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
