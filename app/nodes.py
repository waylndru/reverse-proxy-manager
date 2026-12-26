"""Several servers, managed from one place.

Every server runs a manager of its own and works without the others. A manager that
was given a joining code keeps a key for the other one (``Node``) and uses its
interface; the other one keeps a digest of that key (``Controller``) and can take it
back at any time. A controller sees and changes what the owner can, except for the
accounts and the list of servers.
"""

import asyncio
import base64
import binascii
import collections
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time

from sqlalchemy.orm import Session

from . import auth, engines, journal, link, models, notify
from .database import SessionLocal

PREFIX = "rpmn_"
CODE = "rpm1."
INVITE, INVITE_SECONDS = "node_invite", 3600
MAX_NODES = 100
MAX_CONTROLLERS = 50
INTERVAL = 30
FAILURES_BEFORE_EVENT = 3
FORWARDED_PER_HOUR = 40
# Accounts and other servers stay the business of the person who signed in here.
CLOSED = ("/api/auth", "/api/account", "/api/nodes", "/api/controllers", "/api/at",
    # A copy holds the accounts and the keys of other servers; an access key would outlive its maker.
    "/api/offsite", "/api/assistants/keys",
    # The bot obeys whoever writes in its chat, and a webhook address is often a secret itself.
    "/api/notifications", "/docs", "/redoc", "/openapi.json")
# What is worth a message although it happened somewhere else.
FORWARDED = notify.EVENTS - {"applied"}

version = ""  # set by main
own_fingerprint = ""  # set by the launcher; empty over plain HTTP
_pairing = threading.Lock()


class NodeError(ValueError):
    """Something the owner can read and correct."""


# --- the managed side --------------------------------------------------------


def own_addresses() -> list[str]:
    """Where this server may be reached, public addresses first."""
    result = subprocess.run(["hostname", "-I"], capture_output=True, text=True, check=False, timeout=10)
    found = []
    for value in result.stdout.split():
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if not address.is_loopback and not address.is_link_local:
            found.append(address)
    found.sort(key=lambda address: (not address.is_global, address.version))
    return [str(address) for address in found[:8]]


def _resolved(host: str) -> list[str]:
    """The addresses behind RPM_HOST that others can use."""
    try:
        found = {ipaddress.ip_address(item[4][0].partition("%")[0]) for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except (OSError, ValueError):
        return []
    return [str(address) for address in sorted(found, key=str) if not address.is_loopback][:8]


def running_fingerprint() -> str:
    """The certificate in use, also when asked from the command line."""
    if own_fingerprint:
        return own_fingerprint
    try:
        return _fingerprint_at("127.0.0.1", int(os.environ.get("PORT", "8888")))
    except (OSError, ValueError):
        return ""


def _fingerprint_at(address: str, port: int) -> str:
    with socket.create_connection((address, port), timeout=5) as raw, link.CONTEXT.wrap_socket(raw) as secure:
        return link.hashlib.sha256(secure.getpeercert(True)).hexdigest()


def invite(db: Session) -> dict:
    """A code that lets one other manager in, once and within an hour."""
    fingerprint = running_fingerprint()
    if not fingerprint:
        raise NodeError(
            "This manager is served over plain HTTP, and the key would travel readable. Switch to HTTPS first: "
            "run the installation command again with --tls"
        )
    host = os.environ.get("RPM_HOST", "").strip()
    addresses = own_addresses() if host in {"", "0.0.0.0", "::"} else _resolved(host)
    if not addresses:
        raise NodeError("This manager listens on this machine only (RPM_HOST), so no other one can reach it")
    secret = secrets.token_urlsafe(32)
    until = time.time() + INVITE_SECONDS
    db.merge(models.AppSetting(key=INVITE, value=json.dumps({"hash": link.digest(secret), "until": until})))
    db.commit()
    content = json.dumps({
        "n": socket.gethostname()[:80], "a": addresses, "p": int(os.environ.get("PORT", "8888")),
        "f": fingerprint, "s": secret,
    }, separators=(",", ":"))
    return {"code": CODE + base64.urlsafe_b64encode(content.encode()).decode().rstrip("="), "until": until}


def accept(db: Session, secret: str, name: str, client: str) -> str:
    """Trade the secret of a joining code for a lasting key."""
    with _pairing:
        db.expire_all()
        if db.query(models.Controller).count() >= MAX_CONTROLLERS:
            raise NodeError("Too many managers may use that server already. Delete those it does not need")
        row = db.get(models.AppSetting, INVITE)
        try:
            known = json.loads(row.value) if row else {}
        except ValueError:
            known = {}
        if not known or known["until"] < time.time() or not hmac.compare_digest(known["hash"], link.digest(secret)):
            raise NodeError("This code has been used already or is older than an hour. Make a new one on that server")
        db.delete(row)
        token = PREFIX + secrets.token_urlsafe(32)
        db.add(models.Controller(
            name=name, token_hash=link.digest(token), created_at=auth.utcnow(), last_ip=client[:64],
        ))
        db.commit()
    journal.add_event("controller_added", "warning", name, client=client[:64])
    return token


def controller_of(db: Session, authorization: str) -> models.Controller | None:
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.startswith(PREFIX) or len(token) > 100:
        return None
    return db.query(models.Controller).filter_by(token_hash=link.digest(token.strip())).first()


PEOPLE, MAX_PEOPLE, PERSON_COUNTS = "controller_people", 20, 60 * 86400
_visitors: dict[tuple[int, str], float] = {}


def people(db: Session) -> dict[str, dict[str, float]]:
    """Who works here through which other manager, and when last. It ends with that manager."""
    row = db.get(models.AppSetting, PEOPLE)
    known = {str(number) for number, in db.query(models.Controller.id)}
    return {number: seen for number, seen in json.loads(row.value if row else "{}").items() if number in known}


def is_person(db: Session, key: str, client_key) -> bool:
    return any(
        client_key(address) == key for seen in people(db).values()
        for address, when in seen.items() if when > time.time() - PERSON_COUNTS
    )


def person_at(db: Session, value: str, controller: int = 0) -> str:
    """The address of the person at the other manager. The guard here must not turn them away."""
    try:
        address = str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""
    now = time.monotonic()
    if now - _visitors.get((controller, address), -1e9) > 6 * 3600:
        if len(_visitors) > 1000:
            _visitors.clear()
        _visitors[controller, address] = now
        known = people(db)
        seen = {**known.get(str(controller), {}), address: time.time()}
        known[str(controller)] = dict(sorted(seen.items(), key=lambda item: item[1])[-MAX_PEOPLE:])
        db.merge(models.AppSetting(key=PEOPLE, value=json.dumps(known)))
        db.commit()
    return address


def may_use(path: str, method: str = "GET") -> bool:
    closed = CLOSED if method in {"GET", "HEAD"} else (*CLOSED, "/api/assistants")
    return not any(path == item or path.startswith(f"{item}/") for item in closed)


def proofs(db: Session, nonce: str) -> list[str]:
    fingerprint = own_fingerprint
    if not fingerprint:
        return []
    return [link.proof(row.token_hash, nonce, fingerprint) for row in db.query(models.Controller).order_by(models.Controller.id)]


def summary(db: Session, after: int | None) -> dict:
    """What another manager shows in its list, and what happened since it asked last."""
    from . import changes, insights, release  # they reach far, and only this answer needs them
    from .metrics import collector
    from .watch import site_watch

    review, told = changes.review(db), release.describe(db)
    snapshot = collector.snapshot
    sites = list(site_watch.sites.values())
    services = db.query(models.Backend).filter_by(enabled=True).all()
    known = {row.name: row.title or row.name for row in services}
    proxies = snapshot.get("proxies") or {}
    down = {
        name for name in known if (servers := proxies.get(name, {}).get("servers"))
        and all(server["up"] is False for server in servers.values())
    }
    down |= {name for name, trouble in site_watch.trouble.items() if name in known and trouble["kind"] != "slow"}
    closed = {row.name for row in services if row.maintenance}
    newest = journal.newest_id()
    fresh = insights._never_applied()  # the web server cannot answer the manager before the first configuration
    return {
        "version": version, "newer": told["latest"] if told["available"] else "",
        "engine": engines.live(), "engine_ok": bool(snapshot.get("ok")) or fresh, "fresh": fresh,
        "services": len(known), "sites": len(sites), "down": sorted(known[name] for name in down - closed),
        "requests": (snapshot.get("total") or {}).get("rps"),
        "dirty": bool(review["dirty"]), "pending": bool(review.get("pending")),
        "event": newest, "notifies": bool(notify.channels_of(notify.load_settings())),
        "events": [] if after is None or after >= newest else journal.events_after(after, sorted(FORWARDED)),
    }


# --- the managing side -------------------------------------------------------


def read_code(code: str) -> dict:
    text = "".join(code.split())
    if not text.startswith(CODE):
        raise NodeError("This is not a joining code. It begins with 'rpm1.'")
    try:
        text = text.removeprefix(CODE)
        data = json.loads(base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True))
        result = {
            "name": "".join(char for char in str(data["n"]) if char.isprintable())[:80].strip(),
            "addresses": [str(ipaddress.ip_address(value)) for value in data["a"]][:8],
            "port": int(data["p"]), "fingerprint": str(data["f"]), "secret": str(data["s"]),
        }
    except (ValueError, KeyError, TypeError, binascii.Error, RecursionError, OverflowError) as exc:
        raise NodeError("The code is not complete. Copy all of it") from exc
    if not 0 < result["port"] < 65536 or not re.fullmatch(r"[0-9a-f]{64}", result["fingerprint"]) or not result["secret"]:
        raise NodeError("The code is not complete. Copy all of it")
    return result


def peer_of(node: models.Node) -> link.Peer:
    number = node.id

    def renewed(fingerprint: str) -> None:
        with SessionLocal() as db:
            row = db.get(models.Node, number)
            if row:
                row.fingerprint = fingerprint
                db.commit()

    return link.Peer(node.address, node.port, node.fingerprint, node.token, renewed)


async def _first_reachable(code: dict, address: str) -> link.Peer:
    """All addresses are tried at once: some of them usually lead nowhere from here."""
    candidates = [link.Peer(value, code["port"], code["fingerprint"]) for value in ([address] if address else code["addresses"])]
    if not candidates:
        raise NodeError("The code names no address. Enter the address of that server")

    async def attempt(peer: link.Peer) -> link.Peer:
        status, _data = await link.ask(peer, "GET", "/healthz", wait=8)
        if status != 200:
            raise link.LinkError(f"{peer.address}:{peer.port} answered with {status}")
        return peer

    results = await asyncio.gather(*map(attempt, candidates), return_exceptions=True)
    for result in results:
        if isinstance(result, link.Peer):
            return result
    raise NodeError(
        "That server cannot be reached: " + "; ".join(dict.fromkeys(str(item) for item in results))
        + f". Open port {code['port']} there for this server, or enter another address"
    )


def join(db: Session, code: str, name: str, address: str) -> models.Node:
    data = read_code(code)
    # Copied machines and a shared certificate have one fingerprint, so the address decides.
    if data["fingerprint"] == own_fingerprint and data["port"] == int(os.environ.get("PORT", "8888")) and set(data["addresses"]) & set(own_addresses()):
        raise NodeError("This code is of this very server. Make one on the other server")
    if db.query(models.Node).count() >= MAX_NODES:
        raise NodeError(f"There are {MAX_NODES} servers already")
    name = name or data["name"] or "Server"
    port = data["port"]
    if address:
        address, port = split_address(address, port)
        data["port"] = port

    async def pair() -> tuple[link.Peer, int, object]:
        peer = await _first_reachable(data, address)
        return peer, *await link.ask(peer, "POST", "/api/node/pair", {"secret": data["secret"], "name": socket.gethostname()[:80]})

    try:
        peer, status, answer = asyncio.run(pair())
    except link.LinkError as exc:
        raise NodeError(str(exc)) from exc
    if status != 200 or not isinstance(answer, dict) or not str(answer.get("token", "")).startswith(PREFIX):
        detail = answer.get("detail") if isinstance(answer, dict) else None
        raise NodeError(detail if isinstance(detail, str) else f"That manager refused with {status}")
    node = db.query(models.Node).filter_by(fingerprint=peer.fingerprint, address=peer.address, port=port).first()
    if node:  # the same server once more: the old key goes back
        try:
            call(node, "POST", "/api/node/leave", wait=8)
        except NodeError:
            pass
    else:
        node = models.Node(name=free_name(db, name), created_at=auth.utcnow())
    node.address, node.port, node.fingerprint, node.token = peer.address, port, peer.fingerprint, answer["token"]
    node.last_event = None
    db.add(node)
    db.commit()
    journal.add_event("node_added", "info", node.name, address=node.address)
    node_watch.wake()
    return node


def split_address(value: str, port: int) -> tuple[str, int]:
    """``host``, ``host:port``, an IPv6 address with or without brackets, or a whole URL."""
    text = value.strip().removeprefix("https://").split("/")[0]
    try:
        return str(ipaddress.ip_address(text.strip("[]"))), port
    except ValueError:
        pass
    host, colon, number = text.rpartition(":")
    if colon:
        if not re.fullmatch(r"[0-9]{1,5}", number) or not 0 < int(number) < 65536:
            raise NodeError("The port is not a number from 1 to 65535")
        text, port = host.strip("[]"), int(number)
    if not text or len(text) > 253 or not all(char.isalnum() or char in ".-:" for char in text) or not text.isascii():
        raise NodeError("This is not an address")
    return text.lower(), port


def free_name(db: Session, name: str, own: int | None = None) -> str:
    taken = {row.name.lower() for row in db.query(models.Node) if row.id != own}
    result, number = name, 2
    while result.lower() in taken:
        result, number = f"{name[:74]} {number}", number + 1
    return result


def find(db: Session, wanted: str) -> models.Node | None:
    text = wanted.strip().lower()
    rows = db.query(models.Node).order_by(models.Node.name).all()
    named = [row for row in rows if row.name.lower() == text]
    # Several servers may share an address and differ in the port: then only the name tells.
    found = named or [row for row in rows if row.address == text]
    return found[0] if len(found) == 1 else None


def call(node: models.Node, method: str, path: str, data: object = None, wait: float = 60) -> object:
    """For threads: the JSON answer, or a ``NodeError`` with what went wrong."""
    try:
        status, answer = asyncio.run(link.ask(peer_of(node), method, path, data, wait))
    except link.LinkError as exc:
        raise NodeError(f"{node.name}: {exc}") from exc
    if status >= 400:
        detail = answer.get("detail") if isinstance(answer, dict) else None
        if status == 401:
            detail = "it does not let this manager in any longer"
        if isinstance(detail, dict):
            detail = detail.get("message")
        raise NodeError(f"{node.name}: {detail if isinstance(detail, str) else f'error {status}'}")
    return answer


def leave(db: Session, node: models.Node) -> bool:
    """Forget a server; the key is given back if it can be reached."""
    try:
        call(node, "POST", "/api/node/leave", wait=8)
        told = True
    except NodeError:
        told = False
    name = node.name
    db.delete(node)
    db.commit()
    node_watch.states.pop(node.id, None)
    journal.add_event("node_removed", "info", name)
    return told


def _checked(answer: dict) -> dict:
    """What another server says about itself, in the shape the pages rely on."""
    def number(name: str) -> int | float | None:
        value = answer.get(name)
        return value if isinstance(value, int | float) and not isinstance(value, bool) and abs(value) < 1e12 else None

    def words(value: object, length: int) -> str:
        """Half characters, which JSON lets through, could not be sent to the browser."""
        return str(value or "").encode("utf-8", "replace").decode()[:length]

    down = answer.get("down") if isinstance(answer.get("down"), list) else []
    return {
        **{name: words(answer.get(name), 40) for name in ("version", "newer", "engine")},
        **{name: answer.get(name) is True for name in ("engine_ok", "fresh", "dirty", "pending")},
        **{name: number(name) or 0 for name in ("services", "sites")}, "requests": number("requests"),
        "down": [words(name, 120) for name in down[:100]],
    }


class NodeWatch:
    """Asks every server now and then how it does and passes on its news."""

    def __init__(self) -> None:
        self.states: dict[int, dict] = {}
        self._told: dict[int, collections.deque] = {}
        self._wake = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._loop, name="node-watch", daemon=True).start()

    def wake(self) -> None:
        self._wake.set()

    def _loop(self) -> None:
        time.sleep(3)
        while True:
            try:
                self.look()
            except Exception as exc:  # keep watching after any surprise
                print(f"servers: {type(exc).__name__}: {exc}", flush=True)
            self._wake.wait(INTERVAL)
            self._wake.clear()

    def look(self) -> None:
        with SessionLocal() as db:
            rows = [(row.id, row.name, row.last_event, peer_of(row)) for row in db.query(models.Node)]
        if not rows:
            self.states = {}
            return
        answers = asyncio.run(self._ask_all(rows))
        for (number, name, last, _peer), answer in zip(rows, answers, strict=True):
            try:
                self._take(number, name, last, answer)
            except Exception as exc:  # one odd server must not hide the others
                print(f"server {name}: {type(exc).__name__}: {exc}", flush=True)
        self.states = {number: self.states[number] for number, *_rest in rows if number in self.states}

    @staticmethod
    async def _ask_all(rows: list) -> list:
        async def one(last: int | None, peer: link.Peer) -> dict:
            status, answer = await link.ask(
                peer, "GET", "/api/node/summary" + ("" if last is None else f"?after={last}"), wait=20, limit=1024 * 1024,
            )
            if status == 401:
                raise link.LinkError("it does not let this manager in any longer")
            if status != 200 or not isinstance(answer, dict) or type(answer.get("event")) is not int or not 0 <= answer["event"] < 2**62:
                raise link.LinkError(f"it answered with error {status}")
            return answer
        return await asyncio.gather(*(one(last, peer) for _id, _name, last, peer in rows), return_exceptions=True)

    def _take(self, number: int, name: str, last: int | None, answer: dict | BaseException) -> None:
        before = self.states.get(number) or {}
        now = time.time()
        if isinstance(answer, BaseException):
            failures = before.get("failures", 0) + 1
            lost = before.get("lost")
            if lost is None:  # the manager was restarted: what was told before counts
                lost = journal.last_kind(("node_lost", "node_back"), name) == "node_lost"
            state = {**before, "ok": False, "failures": failures, "error": str(answer) or type(answer).__name__, "lost": lost}
            if failures >= FAILURES_BEFORE_EVENT and not lost:
                state["lost"] = True
                journal.add_event("node_lost", "critical", name, error=state["error"])
            state["since"] = before["since"] if before.get("ok") is False else now
            self.states[number] = state
            return
        lost = before.get("lost")
        if lost is None:
            lost = journal.last_kind(("node_lost", "node_back"), name) == "node_lost"
        if lost:
            journal.add_event("node_back", "good", name)
        events = answer.get("events") if isinstance(answer.get("events"), list) else []
        self.states[number] = {
            "ok": True, "failures": 0, "error": "", "lost": False, "seen": now,
            "since": before["since"] if before.get("ok") else now, "summary": _checked(answer),
        }
        newest = answer["event"]
        if newest != last:
            with SessionLocal() as db:
                row = db.get(models.Node, number)
                if row is None:
                    return
                row.last_event = newest
                db.commit()
        # A server with channels of its own has told already. After a long gap old news is no news.
        if last is not None and newest > last and not answer.get("notifies"):
            told = self._told.setdefault(number, collections.deque(maxlen=FORWARDED_PER_HOUR))
            for event in events[-20:]:
                if len(told) == FORWARDED_PER_HOUR and told[0] > now - 3600:
                    break  # its noise must not drown what this server has to say
                told.append(now)
                self._forward(name, answer.get("engine"), event, now)

    @staticmethod
    def _forward(name: str, engine: object, event: object, now: float) -> None:
        if not isinstance(event, dict) or not isinstance(event.get("kind"), str) or event["kind"] not in FORWARDED or not isinstance(event.get("data"), dict):
            return
        if not isinstance(event.get("ts"), int | float) or event["ts"] < now - 3600:
            return
        notify.pass_on({
            "kind": event["kind"], "severity": str(event.get("severity", "info"))[:20], "subject": str(event.get("subject", ""))[:300],
            "ts": event["ts"], "data": event["data"], "node": name, "engine": str(engine)[:20],
        })


node_watch = NodeWatch()


def describe(node: models.Node) -> dict:
    """For the browser; the key stays here."""
    state = node_watch.states.get(node.id) or {}
    return {
        "id": node.id, "name": node.name, "address": node.address, "port": node.port,
        "ok": state.get("ok"), "error": state.get("error", ""), "since": state.get("since"),
        "seen": state.get("seen"), "summary": state.get("summary"),
    }
