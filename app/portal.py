"""Public pages behind the web server: signing in to services and the status page.

They run as a separate application on a loopback port, so nothing of the
manager itself becomes reachable from outside.
"""

import base64
import hashlib
import html
import json
import secrets
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

import uvicorn
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from . import auth, journal, mcp, models, passes, protection, restore, runtime
from .database import SessionLocal
from .engines import applied
from .watch import site_watch

# The license lets everyone who uses the program over a network have its source.
SOURCE = "https://github.com/waylndru/reverse-proxy-manager"
LIFETIME = timedelta(days=30)
STATIC = Path(__file__).resolve().parent.parent / "static"
FILES = {
    "portal.css": (STATIC / "css" / "portal.css", "text/css"),
    "onest-latin.woff2": (STATIC / "fonts" / "onest-latin.woff2", "font/woff2"),
    "onest-cyrillic.woff2": (STATIC / "fonts" / "onest-cyrillic.woff2", "font/woff2"),
}
LINES = 12
TEXT = {
    "en": {
        "sign_in": "Sign in", "sign_out": "Sign out", "user": "User name", "password": "Password",
        "to": "to open {host}", "wrong": "Wrong user name or password.",
        "locked": "Too many attempts. Try again in {minutes} min.",
        "busy": "Too many people are signing in at this moment. Try again in a few seconds.",
        "hello": "Hello, {name}", "services": "Your services",
        "nothing": "No service is open to you yet. Ask the owner of this server.",
        "loop": "The service did not accept your sign-in. Open it again or sign out and back in.",
        "status": "Service status", "all_good": "Everything works", "some_bad": "Not everything works", "some_paused": "Maintenance is under way",
        "ok": "works", "bad": "does not work", "paused": "closed for maintenance", "unknown": "not checked yet",
        "days": "{n} days ago", "today": "today", "no_data": "no data",
        "empty": "No services are shown here yet.", "updated": "Updated at {time}",
        "source": "Source code",
    },
    "ru": {
        "sign_in": "Войти", "sign_out": "Выйти", "user": "Имя пользователя", "password": "Пароль",
        "to": "чтобы открыть {host}", "wrong": "Неверное имя или пароль.",
        "locked": "Слишком много попыток. Попробуйте через {minutes} мин.",
        "busy": "Сейчас входит слишком много людей. Попробуйте через несколько секунд.",
        "hello": "Здравствуйте, {name}", "services": "Ваши сервисы",
        "nothing": "Вам пока не открыт ни один сервис. Обратитесь к владельцу сервера.",
        "loop": "Сервис не принял ваш вход. Откройте его ещё раз или выйдите и войдите заново.",
        "status": "Состояние сервисов", "all_good": "Всё работает", "some_bad": "Работает не всё", "some_paused": "Идёт обслуживание",
        "ok": "работает", "bad": "не работает", "paused": "закрыт на обслуживание", "unknown": "ещё не проверялся",
        "days": "{n} дней назад", "today": "сегодня", "no_data": "нет данных",
        "empty": "Здесь пока нет ни одного сервиса.", "updated": "Обновлено в {time}",
        "source": "Исходный код",
    },
}


def _texts(request: Request) -> tuple[str, dict]:
    preferred = request.headers.get("accept-language", "").lower()
    language = "ru" if preferred.startswith(("ru", "be", "uk", "kk")) else "en"
    return language, TEXT[language]


def _page(language: str, title: str, body: str, status: int = 200, head: str = "") -> HTMLResponse:
    page = (
        f'<!doctype html><html lang="{language}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="color-scheme" content="light dark"><meta name="robots" content="noindex">'
        f'<title>{html.escape(title)}</title><link rel="stylesheet" href="/_portal/portal.css">{head}'
        f'</head><body>{body}<a class="source" href="{SOURCE}" rel="noreferrer">{TEXT[language]["source"]}</a></body></html>'
    )
    return HTMLResponse(page, status, headers={
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        # "no-referrer" would turn the Origin of our own forms into "null".
        "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
        "Content-Security-Policy": "default-src 'none'; style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; form-action 'self' https:; base-uri 'none'; frame-ancestors 'none'",
    })


def load_portal(db) -> protection.Portal | None:
    values = {row.key: row.value for row in db.query(models.GlobalConfig)}
    return protection.portal_settings(values)


def _target(portal: protection.Portal, value: str) -> str:
    """Only addresses inside the protected domain; anything else is dropped."""
    try:
        parts = urlsplit(value)
        host = (parts.hostname or "").lower()
        _ = parts.port
    except ValueError:
        return ""
    inside = host == portal.domain or host.endswith(f".{portal.domain}")
    odd = any(ord(char) <= 32 or char in "\\\"<>" for char in value) or "@" in parts.netloc
    return value if parts.scheme == "https" and inside and not odd and host != portal.host else ""


def _session(db, cookie: str | None) -> models.PortalSession | None:
    """The random session id inside the pass is what proves the session here."""
    try:
        claims = (cookie or "").split(".")[1]
        session_id = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))["sid"]
    except (IndexError, KeyError, TypeError, ValueError):
        return None
    row = db.get(models.PortalSession, session_id) if isinstance(session_id, str) else None
    if row is None or row.expires_at <= auth.utcnow() or not row.user.is_active:
        return None
    return row


def running_row(backend: models.Backend) -> dict | None:
    """What the web server was told about a service; None if it was not applied yet."""
    row = applied.backend(backend.id)
    made = row and row.get("created_at")
    # The number of a deleted service goes to the next new one.
    return row if row and (datetime.fromisoformat(made) if made else None) == backend.created_at else None


def in_force(db) -> dict[str, list[dict]]:
    """The tables behind the running configuration: what is only prepared concerns no visitor yet."""
    tables = applied.tables() or restore.export_state(db)["tables"]
    # These two never reach the web server and act as soon as they are saved.
    now = {
        row.id: {"title": row.title, "status_page": row.status_page}
        for row in db.query(models.Backend) if not applied.tables() or running_row(row)
    }
    return {**tables, "backends": [{**row, **now.get(row["id"], {})} for row in tables.get("backends", [])]}


def allowed_services(db, user: models.PortalUser) -> list[dict]:
    tables = in_force(db)
    colours = line_numbers(row["id"] for row in tables["backends"])
    entries = {row["id"]: row for row in tables.get("frontends", []) if row["enabled"] and row["ssl_enabled"]}
    rules = sorted(tables.get("routing_rules", []), key=lambda row: row["priority"])
    services = []
    for backend in tables["backends"]:
        if not backend["enabled"] or not backend.get("sso") or backend["mode"] != "http":
            continue
        if backend.get("sso_users") and user.username not in backend["sso_users"].split():
            continue
        rule = next((row for row in rules if row["backend_id"] == backend["id"] and row["frontend_id"] in entries), None)
        if not rule:
            continue
        path = "" if rule["rule_type"] == "host" else rule["match_value"]
        host = rule["match_value"] if rule["rule_type"] == "host" else rule["match_host"]
        if host:
            number = entries[rule["frontend_id"]]["bind_port"]
            port = "" if number == 443 else f":{number}"
            services.append({
                "name": backend.get("title") or backend["name"], "host": f"{host}{path}",
                "url": f"https://{host}{port}{path or '/'}", "line": colours.get(backend["id"], 0),
                "open": not backend.get("maintenance"),
            })
    return sorted(services, key=lambda item: item["name"].lower())


def line_numbers(identifiers) -> dict[int, int]:
    """The same colour for a service here and on the map of the manager."""
    taken: dict[int, int] = {}
    used: set[int] = set()
    for backend_id in sorted(identifiers):
        number = backend_id % LINES
        if len(used) < LINES:
            while number in used:
                number = (number + 1) % LINES
            used.add(number)
        taken[backend_id] = number
    return taken


def _client(request: Request) -> str:
    return request.headers.get("x-real-ip", "")[:64]


def _login_page(request: Request, portal, target: str, error: str = "", username: str = "", status: int = 200):
    language, text = _texts(request)
    host = urlsplit(target).hostname if target else ""
    note = f"<p>{html.escape(text['to'].format(host=host))}</p>" if host else ""
    problem = f'<p class="error" role="alert">{html.escape(error)}</p>' if error else ""
    return _page(language, text["sign_in"], (
        f'<main class="gate"><form method="post" action="/login"><h1>{text["sign_in"]}</h1>{note}'
        f'<input type="hidden" name="to" value="{html.escape(target)}">'
        f'<label>{text["user"]}<input name="username" autocomplete="username" autocapitalize="none" '
        f'value="{html.escape(username)}" required {"" if username else "autofocus"}></label>'
        f'<label>{text["password"]}<input name="password" type="password" autocomplete="current-password" '
        f'required {"autofocus" if username else ""}></label>'
        f'{problem}<button>{text["sign_in"]}</button></form></main>'
    ), status)


def _send_pass(response: Response, portal: protection.Portal, session: models.PortalSession) -> None:
    seconds = int((session.expires_at - auth.utcnow()).total_seconds())
    response.set_cookie(
        passes.COOKIE, passes.issue(session.user.username, session.id, seconds), max_age=seconds,
        domain=portal.domain, secure=True, httponly=True, samesite="lax", path="/",
    )


def _home(request: Request) -> Response:
    language, text = _texts(request)
    with SessionLocal() as db:
        portal = load_portal(db)
        host = request.headers.get("host", "").partition(":")[0].lower()
        if portal and host == portal.status_host:
            return _status_page(db, language, text)
        if not portal or host != portal.host:
            return PlainTextResponse("Not found", 404)
        target = _target(portal, request.query_params.get("to", ""))
        session = _session(db, request.cookies.get(passes.COOKIE))
        if session is None:
            return _login_page(request, portal, target)
        tries = int(request.cookies.get("rpm_tries", "0")) if request.cookies.get("rpm_tries", "0").isdigit() else 0
        if target and tries < 2:
            response = RedirectResponse(target, 303)
            _send_pass(response, portal, session)
            response.set_cookie("rpm_tries", str(tries + 1), max_age=20, secure=True, httponly=True, samesite="lax")
            return response
        services = allowed_services(db, session.user)
        rows = "".join(
            f'<li style="--line: var(--line-{item["line"]})"><a href="{html.escape(item["url"])}">'
            f'<b>{html.escape(item["name"])}</b><span>{html.escape(item["host"])}</span></a></li>'
            for item in services
        )
        problem = f'<p class="error">{text["loop"]}</p>' if target else ""
        listing = f'<ul class="stops">{rows}</ul>' if rows else f'<p>{text["nothing"]}</p>'
        return _page(language, text["services"], (
            f'<main class="home"><header><h1>{html.escape(text["hello"].format(name=session.user.display_name))}</h1>'
            f'<form method="post" action="/logout"><button class="quiet">{text["sign_out"]}</button></form></header>'
            f"{problem}{listing}</main>"
        ))


def _same_origin(request: Request, portal: protection.Portal) -> bool:
    origin = request.headers.get("origin")
    return origin is None or urlsplit(origin).hostname == portal.host


def _login(request: Request, form: dict[str, str]) -> Response:
    _language, text = _texts(request)
    with SessionLocal() as db:
        portal = load_portal(db)
        host = request.headers.get("host", "").partition(":")[0].lower()
        if not portal or host != portal.host or not _same_origin(request, portal):
            return PlainTextResponse("Forbidden", 403)
        target = _target(portal, form.get("to", ""))
        username, address = form.get("username", "").strip().lower()[:64], _client(request)
        agent = request.headers.get("user-agent", "")
        try:
            user = auth.authenticate_portal_user(db, username, form.get("password", "")[:128], address, agent)
        except auth.Busy:
            return _login_page(request, portal, target, text["busy"], username, 503)
        if user is None:
            until = auth.active_lock_until(db, address, "portal ")
            if until:
                minutes = max(1, int((until - auth.utcnow()).total_seconds() + 59) // 60)
                return _login_page(request, portal, target, text["locked"].format(minutes=minutes), username, 429)
            return _login_page(request, portal, target, text["wrong"], username, 401)
        now = auth.utcnow()
        session = models.PortalSession(
            id=secrets.token_urlsafe(24), user=user, created_at=now, expires_at=now + LIFETIME,
            ip_address=address, user_agent=agent[:512],
        )
        db.add(session)
        db.commit()
        response = RedirectResponse(target or "/", 303)
        _send_pass(response, portal, session)
        response.delete_cookie("rpm_tries")
        return response


def end_sessions(db, sessions: list[models.PortalSession]) -> int:
    """Forget sessions and have their passes refused at once."""
    identifiers = [session.id for session in sessions]
    for session in sessions:
        db.merge(models.RevokedPortalSession(id=session.id, expires_at=session.expires_at))
        db.delete(session)
    db.commit()
    if identifiers:
        runtime.update(protection.REVOKED_TABLE, add=identifiers)
    return len(identifiers)


def _logout(request: Request) -> Response:
    with SessionLocal() as db:
        portal = load_portal(db)
        if not portal or not _same_origin(request, portal):
            return PlainTextResponse("Forbidden", 403)
        session = _session(db, request.cookies.get(passes.COOKIE))
        if session:
            end_sessions(db, [session])
        response = RedirectResponse("/", 303)
        response.delete_cookie(passes.COOKIE, domain=portal.domain, path="/")
        return response


_passwords: dict[bytes, float] = {}
_password_turn = auth.Turn(waiting=16)
_NOBODY = {"username": "", "hash": "$6$nobody$" + "." * 86}


def _password_matches(credentials: list[dict], header: str, client: str = "") -> bool:
    """HTTP Basic. Hashing is slow on purpose, so a correct answer is remembered."""
    try:
        scheme, _, value = header.partition(" ")
        username, separator, password = base64.b64decode(value, validate=True).decode("utf-8").partition(":")
    except ValueError:
        return False
    item = next((entry for entry in credentials if entry["username"] == username), _NOBODY)
    if scheme.lower() != "basic" or not separator:
        return False
    key = hashlib.sha256(f"{item['hash']}\0{username}\0{password}".encode()).digest()
    if _passwords.get(key, 0) > time.monotonic():  # must not wait for the wrong ones of strangers
        return True
    with _password_turn.of(client):
        if _passwords.get(key, 0) > time.monotonic():
            return True
        # A name nobody has takes as long as one that exists.
        if not protection.verify_password(password, item["hash"]) or item is _NOBODY:
            return False
        if len(_passwords) > 1000:
            _passwords.clear()
        _passwords[key] = time.monotonic() + 600
        return True


def _check(request: Request) -> Response:
    """nginx and Caddy ask here about every request to a protected service."""
    headers = request.headers
    if headers.get("host") != protection.CHECK_HOST:
        return PlainTextResponse("Not found", 404)
    backend = applied.backend(int(headers.get("x-rpm-service") or 0))
    if backend is None:
        return Response(status_code=403)
    answer: dict[str, str] = {}
    if backend["sso"]:
        uri, host = headers.get("x-rpm-uri", ""), headers.get("x-rpm-host", "")
        path = uri.partition("?")[0]
        with SessionLocal() as db:
            session = _session(db, request.cookies.get(passes.COOKIE))
            username = session.user.username if session else ""
            portal = load_portal(db)
        # An application may read "/api/../admin" differently, so odd paths stay closed.
        odd = any(part in path.lower() for part in ("..", "//", "%2e", "%2f", "%5c", "\\"))
        is_open = not odd and path.startswith(tuple(backend["sso_open_paths"].split()))
        if not username and not is_open:
            wants_page = headers.get("x-rpm-method") == "GET" and "text/html" in headers.get("accept", "")
            if not wants_page or portal is None:
                return Response(status_code=401)
            location = f"https://{portal.host}/?to={quote(f'https://{host}{uri}', safe='')}"
            if headers.get("x-rpm-redirect"):
                return Response(status_code=302, headers={"Location": location})
            return Response(status_code=401, headers={"X-Rpm-Location": location})
        if username and backend["sso_users"] and username not in backend["sso_users"].split():
            return Response(status_code=403)
        if username:
            answer["Remote-User"] = username
    credentials = json.loads(backend.get("auth_users") or "[]")
    try:
        entered = not credentials or _password_matches(credentials, headers.get("authorization", ""), _client(request))
    except auth.Busy:  # "wrong" would make programs forget a good password
        return Response(status_code=503, headers={"Retry-After": "2"})
    if not entered:
        return Response(status_code=401, headers={"WWW-Authenticate": f'Basic realm="{backend["name"]}"'})
    return Response(status_code=204, headers=answer)


_status_cache: dict = {"until": 0.0, "rows": []}


def status_rows(db) -> list[dict]:
    if _status_cache["until"] > time.time():
        return _status_cache["rows"]
    days = journal.availability(60)
    services = in_force(db)["backends"]
    colours = line_numbers(row["id"] for row in services)
    rows = []
    for backend in services:
        if not backend["enabled"] or not backend.get("status_page"):
            continue
        sites = [site for site in site_watch.sites.values() if site["backend"] == backend["name"]]
        if backend.get("maintenance"):
            state = "paused"
        elif not sites:
            state = "unknown"
        else:
            state = "ok" if all(site["failures"] < 2 for site in sites) else "bad"
        history = next((days[f"site:{site['host']}"] for site in sites if f"site:{site['host']}" in days), [None] * 60)
        rows.append({
            "name": backend.get("title") or backend["name"], "state": state, "days": history,
            "line": colours.get(backend["id"], 0),
        })
    rows.sort(key=lambda item: item["name"].lower())
    _status_cache.update(until=time.time() + 20, rows=rows)
    return rows


def _status_page(db, language: str, text: dict) -> Response:
    rows = status_rows(db)
    bad = any(row["state"] == "bad" for row in rows)
    items = ""
    for row in rows:
        known = [value for value in row["days"] if value is not None]
        share = f"{sum(known) / len(known) * 100:.2f}".rstrip("0").rstrip(".") + "%" if known else "–"
        if language == "ru":
            share = share.replace(".", ",")
        bars = "".join(
            f'<i class="{"none" if value is None else "ok" if value >= 0.995 else "warn" if value >= 0.95 else "bad"}"'
            f' title="{text["no_data"] if value is None else f"{value * 100:.1f}%"}"></i>'
            for value in row["days"]
        )
        items += (
            f'<li class="{row["state"]}"><h2>{html.escape(row["name"])}</h2><strong>{text[row["state"]]}</strong>'
            f'<div class="bars">{bars}</div><small><span>{text["days"].format(n=len(row["days"]))}</span>'
            f'<span>{share}</span><span>{text["today"]}</span></small></li>'
        )
    paused = any(row["state"] == "paused" for row in rows)
    tone, words = ("bad", "some_bad") if bad else ("paused", "some_paused") if paused else ("ok", "all_good")
    title = text[words] if rows else text["status"]
    body = f'<ul class="states">{items}</ul>' if rows else f'<p>{text["empty"]}</p>'
    stamp = time.strftime("%H:%M")
    return _page(language, text["status"], (
        f'<main class="status {tone}"><h1>{title}</h1>{body}'
        f'<footer>{text["updated"].format(time=stamp)}</footer></main>'
    ), head='<meta http-equiv="refresh" content="60">')


async def home(request: Request) -> Response:
    return await run_in_threadpool(_home, request)


def _only_assistants(request: Request) -> bool:
    with SessionLocal() as db:
        portal = load_portal(db)
    return bool(portal and portal.mcp_host) and request.headers.get("host", "").partition(":")[0].lower() == portal.mcp_host


def not_for_assistants(page):
    """The address of the assistants has no sign-in page and nothing that belongs to one."""
    async def guarded(request: Request) -> Response:
        if await run_in_threadpool(_only_assistants, request):
            return PlainTextResponse("Not found", 404)
        return await page(request)
    return guarded


@not_for_assistants
async def login(request: Request) -> Response:
    if request.headers.get("content-type", "").partition(";")[0] != "application/x-www-form-urlencoded":
        return PlainTextResponse("Unsupported", 415)
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > 10_000:
            return PlainTextResponse("Too large", 413)
    form = {key: values[0] for key, values in parse_qs(body.decode("utf-8", "replace")).items()}
    return await run_in_threadpool(_login, request, form)


async def check(request: Request) -> Response:
    return await run_in_threadpool(_check, request)


@not_for_assistants
async def login_again(_request: Request) -> Response:
    return RedirectResponse("/", 303)


@not_for_assistants
async def logout(request: Request) -> Response:
    return await run_in_threadpool(_logout, request)


@not_for_assistants
async def asset(request: Request) -> Response:
    found = FILES.get(request.path_params["name"])
    if not found:
        return PlainTextResponse("Not found", 404)
    return FileResponse(found[0], media_type=found[1], headers={"Cache-Control": "max-age=3600"})


def _mcp_problem(request: Request) -> Response | None:
    """The address of the assistants serves nothing else, and only those allowed to come."""
    with SessionLocal() as db:
        portal = load_portal(db)
        host = request.headers.get("host", "").partition(":")[0].lower()
        if not portal or not portal.mcp_host or host != portal.mcp_host:
            return PlainTextResponse("Not found", 404)
        if not mcp.may_connect(db, _client(request)):
            return PlainTextResponse("This network may not connect", 403)
    return None


async def assistants(request: Request) -> Response:
    return await run_in_threadpool(_mcp_problem, request) or await mcp.endpoint(request, _client(request))


app = Starlette(routes=[
    Route("/mcp", assistants, methods=["GET", "POST", "DELETE"]),
    Route("/", home), Route("/login", login, methods=["POST"]), Route("/login", login_again),
    Route("/logout", logout, methods=["POST"]), Route("/_portal/{name}", asset),
    Route("/check", check),
])


def start() -> None:
    host, port = protection.PORTAL_ADDRESS
    server = uvicorn.Server(uvicorn.Config(
        app, host=host, port=port, log_level="warning", proxy_headers=False, server_header=False,
    ))

    def run() -> None:
        try:
            server.run()
        except SystemExit:
            print(f"The sign-in page could not listen on {host}:{port}", flush=True)

    threading.Thread(target=run, name="portal", daemon=True).start()
