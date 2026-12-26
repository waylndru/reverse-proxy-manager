"""One manager talking to another over HTTPS.

Managers sign their certificates themselves, so the other one is known by the
fingerprint of its certificate, not by an authority. Nothing is sent before the
fingerprint was compared. When it has changed, because certificates are renewed, the
other manager first has to prove that it knows the shared key and that the new
certificate is its own; somebody in between cannot do that.
"""

import asyncio
import hashlib
import hmac
import json
import secrets
import ssl
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field

import h11

CONNECT_SECONDS = 8
# Python needs many times the size of a JSON text to take it apart.
MAX_ANSWER = 32 * 1024 * 1024
MAX_ASKED = 4 * 1024 * 1024
PROOF = "rpm-node-proof"


class LinkError(OSError):
    """The other manager cannot be used now; the text is for the owner."""


class WrongCertificate(LinkError):
    """Another certificate than the known one, and no proof for it."""


@dataclass
class Peer:
    address: str
    port: int
    fingerprint: str
    token: str = ""
    # Called with the new fingerprint after the other manager proved that it is its own.
    renewed: Callable[[str], None] | None = field(default=None, compare=False)


@dataclass
class Answer:
    status: int
    headers: dict[str, str]
    body: AsyncIterator[bytes]
    close: Callable[[], None]


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


def proof(token_hash: str, nonce: str, fingerprint: str) -> str:
    """Both sides can compute it: one keeps the key, the other its digest."""
    return hmac.new(token_hash.encode(), f"{PROOF}\n{nonce}\n{fingerprint}".encode(), "sha256").hexdigest()


# Connections are aborted rather than closed: everything has been read by then, and a
# polite farewell would outlive the short loops of the callers in threads.


def _context() -> ssl.SSLContext:
    """No authority is asked, so none is loaded."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # _open compares the fingerprint instead
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


CONTEXT = _context()


def _reason(exc: BaseException) -> str:
    if isinstance(exc, TimeoutError):
        return "no answer in time"
    if isinstance(exc, ConnectionRefusedError):
        return "the connection was refused"
    if isinstance(exc, ssl.SSLError):
        return "it does not speak HTTPS"
    return getattr(exc, "strerror", None) or str(exc) or type(exc).__name__


async def _open(peer: Peer):
    try:
        async with asyncio.timeout(CONNECT_SECONDS):
            reader, writer = await asyncio.open_connection(peer.address.strip("[]"), peer.port, ssl=CONTEXT)
    except (OSError, ValueError, asyncio.IncompleteReadError) as exc:
        raise LinkError(f"{peer.address}:{peer.port}: {_reason(exc)}") from exc
    seen = hashlib.sha256(writer.get_extra_info("ssl_object").getpeercert(True)).hexdigest()
    return reader, writer, seen


async def _exchange(reader, writer, peer: Peer, method: str, path: str, headers: dict, body: bytes, wait: float) -> Answer:
    connection = h11.Connection(our_role=h11.CLIENT, max_incomplete_event_size=64 * 1024)
    host = f"[{peer.address}]" if ":" in peer.address and not peer.address.startswith("[") else peer.address
    lines = {
        "Host": f"{host}:{peer.port}", "User-Agent": "reverse-proxy-manager", "Accept-Encoding": "identity",
        "Connection": "close", "Content-Length": str(len(body)), **headers,
    }

    async def event():
        while (found := connection.next_event()) is h11.NEED_DATA:
            async with asyncio.timeout(wait):
                connection.receive_data(await reader.read(65536))
        return found

    try:
        async with asyncio.timeout(wait):
            writer.write(connection.send(h11.Request(method=method, target=path, headers=list(lines.items()))))
            if body:
                writer.write(connection.send(h11.Data(data=body)))
            writer.write(connection.send(h11.EndOfMessage()))
            await writer.drain()
        first = await event()
        while isinstance(first, h11.InformationalResponse):
            first = await event()
        if not isinstance(first, h11.Response):
            raise LinkError(f"{peer.address}:{peer.port}: the connection was closed")
    except (OSError, h11.ProtocolError) as exc:
        writer.transport.abort()
        if isinstance(exc, LinkError):
            raise
        raise LinkError(f"{peer.address}:{peer.port}: {_reason(exc)}") from exc
    except BaseException:
        writer.transport.abort()
        raise

    async def chunks():
        try:
            while not isinstance(found := await event(), (h11.EndOfMessage, h11.ConnectionClosed)):
                if isinstance(found, h11.Data):
                    yield bytes(found.data)
        except (OSError, h11.ProtocolError) as exc:
            raise LinkError(f"{peer.address}:{peer.port}: {_reason(exc)}") from exc
        finally:
            writer.transport.abort()

    return Answer(
        first.status_code, {name.decode("latin-1").lower(): value.decode("latin-1") for name, value in first.headers},
        chunks(), writer.transport.abort,
    )


async def _read(answer: Answer, limit: int = MAX_ANSWER) -> bytes:
    content = bytearray()
    try:
        async for chunk in answer.body:
            content += chunk
            if len(content) > limit:
                raise LinkError("the answer is too large")
    finally:
        answer.close()
    return bytes(content)


async def _prove(peer: Peer, reader, writer, seen: str) -> bool:
    """Ask on this very connection for a proof that belongs to its certificate."""
    nonce = secrets.token_hex(32)
    answer = await _exchange(
        reader, writer, peer, "POST", "/api/node/proof", {"Content-Type": "application/json"},
        json.dumps({"nonce": nonce}).encode(), CONNECT_SECONDS,
    )
    try:
        proofs = json.loads(await _read(answer, 64 * 1024))["proofs"]
        wanted = proof(digest(peer.token), nonce, seen)
        return answer.status == 200 and any(isinstance(item, str) and hmac.compare_digest(item.encode(), wanted.encode()) for item in proofs)
    except (ValueError, KeyError, TypeError):
        return False


async def send(peer: Peer, method: str, path: str, body: bytes = b"", headers: dict | None = None, wait: float = 30) -> Answer:
    """``wait`` limits every pause, not the whole answer, so streams may last."""
    reader, writer, seen = await _open(peer)
    if not hmac.compare_digest(seen, peer.fingerprint):
        try:
            known = bool(peer.token) and await _prove(peer, reader, writer, seen)
        finally:
            writer.transport.abort()
        if not known:
            raise WrongCertificate(
                f"{peer.address}:{peer.port} shows an unknown certificate. If the manager was installed again there, "
                "remove the server here and connect it anew."
            )
        if peer.renewed:
            await asyncio.to_thread(peer.renewed, seen)
        peer.fingerprint = seen
        reader, writer, again = await _open(peer)
        if not hmac.compare_digest(again, seen):
            writer.transport.abort()
            raise WrongCertificate(f"{peer.address}:{peer.port} changes its certificate all the time")
    lines = dict(headers or {})
    if peer.token:
        lines["Authorization"] = f"Bearer {peer.token}"
    return await _exchange(reader, writer, peer, method, path, lines, body, wait)


async def ask(
    peer: Peer, method: str, path: str, data: object = None, wait: float = 30, limit: int = MAX_ASKED,
) -> tuple[int, object]:
    """One question with a JSON answer; ``wait`` is for all of it."""
    body = b"" if data is None else json.dumps(data).encode()
    try:
        async with asyncio.timeout(wait):
            answer = await send(peer, method, path, body, {"Content-Type": "application/json"} if body else None, wait)
            content = await _read(answer, limit)
    except TimeoutError as exc:
        raise LinkError(f"{peer.address}:{peer.port}: {_reason(exc)}") from exc
    try:
        return answer.status, json.loads(content)
    except (ValueError, RecursionError) as exc:
        raise LinkError(f"{peer.address}:{peer.port} does not answer like a manager") from exc
