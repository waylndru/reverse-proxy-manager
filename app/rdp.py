"""Chooses a computer for Remote Desktop by the name the client asked for.

An RDP client names the computer only inside TLS, and starts TLS only after the
server has answered its first packet. So this program answers that packet itself,
reads the name from the TLS greeting, connects to the right service and repeats the
conversation there. Nothing is decrypted: the computer keeps its own certificate, and
signing in (NLA) is bound to it as if there were no proxy.

    visitor -> web server :3389 -> this program -> web server 127.0.0.1:2xxxx -> computer

The web server stays in charge of blocked addresses, networks, balancing and checks.
systemd starts the program with the first connection and it leaves when idle. It runs
apart from the manager, so restarting or updating that does not end anybody's session.
Only the standard library is used, to start fast and to stay small.
"""

import asyncio
import ipaddress
import json
import os
import socket
import struct
import sys
import time
import zlib
from collections import Counter
from pathlib import Path

LISTEN = ("127.0.0.1", 8406)
LOG = ("127.0.0.1", 8403)
DEFAULT_PORTS, RULE_PORTS = 20000, 21000
STATE = Path(__file__).resolve().parent.parent / "data" / "applied" / "state.json"

NLA_PLUS, NLA, TLS = 8, 2, 1  # CredSSP with early authorization, CredSSP, only TLS
EVERYTHING = NLA_PLUS | NLA | TLS
# What every Windows since 8.1 and Server 2012 R2 can do; used until the computers have been asked.
USUAL_FLAGS = 0x0F
GREETING_SECONDS, ANSWER_SECONDS, PROBE_SECONDS = 15, 20, 2
PROBE_AGAIN, IDLE_SECONDS = 600, 300
LARGEST_GREETING = 1 << 16
CHUNK = 1 << 15
LONGEST_NAME, LONGEST_USER = 253, 64
SECURITY_BITS = 0x1F  # all that are defined; a client may set others at will


class Refused(Exception):
    """The connection cannot go on; the text is shown in the list of requests."""


def same_address(bound: str, address: str) -> bool:
    """Whether an entry on `bound` takes connections to `address`, however the two are spelled."""
    bound = bound.strip("[]")
    if bound in {"*", "0.0.0.0", "::", ""} or bound == address:
        return True
    try:
        one, other = (ipaddress.ip_address(item) for item in (bound, address))
    except ValueError:
        return False
    return (getattr(one, "ipv4_mapped", None) or one) == (getattr(other, "ipv4_mapped", None) or other)


def default_port(frontend_id: int) -> int:
    """Where the web server waits for connections without a rule of their own."""
    return DEFAULT_PORTS + frontend_id


def rule_port(rule_id: int) -> int:
    return RULE_PORTS + rule_id


# --- the protocol ------------------------------------------------------------

def request(wanted: int) -> bytes:
    """The first packet of a client."""
    return bytes.fromhex("030000130ee00000000000") + struct.pack("<BBHI", 1, 0, 8, wanted)


def read_request(packet: bytes) -> tuple[int, str]:
    """Kinds of security the client offers, and the user name some clients add."""
    if len(packet) < 11 or packet[5] != 0xE0:
        raise Refused("not RDP")
    rest, user = packet[11:], ""
    if b"\r\n" in rest and rest[:1] != b"\x01":
        cookie, rest = rest.split(b"\r\n", 1)
        if cookie.startswith(b"Cookie: mstshash="):
            user = cookie[17:17 + LONGEST_USER].decode("ascii", "replace")
    if len(rest) >= 8 and rest[0] == 1:
        return struct.unpack("<I", rest[4:8])[0], user
    return 0, user


def answer(chosen: int, flags: int) -> bytes:
    return bytes.fromhex("030000130ed00000123400") + struct.pack("<BBHI", 2, flags, 8, chosen)


def read_answer(packet: bytes) -> tuple[int, int] | None:
    """The security a computer chose and its abilities; None when it refused."""
    if len(packet) >= 19 and packet[5] == 0xD0 and packet[11] == 2:
        return struct.unpack("<I", packet[15:19])[0], packet[12]
    return None


def server_name(hello: bytes) -> str:
    """The name in a TLS ClientHello, given without the record headers."""
    try:
        at = 4 + 2 + 32
        at += 1 + hello[at]
        at += 2 + int.from_bytes(hello[at:at + 2], "big")
        at += 1 + hello[at]
        end = at + 2 + int.from_bytes(hello[at:at + 2], "big")
        at += 2
        while at + 4 <= end:
            kind, size = struct.unpack(">HH", hello[at:at + 4])
            if kind == 0:
                length = int.from_bytes(hello[at + 7:at + 9], "big")
                if length > LONGEST_NAME + 1:
                    return ""
                return hello[at + 9:at + 9 + length].decode("ascii").lower().rstrip(".")
            at += 4 + size
    except (IndexError, struct.error, UnicodeDecodeError):
        pass
    return ""


def offer(best: int, wanted: int) -> int:
    """What a computer that prefers `best` chooses among the wanted kinds of security."""
    for kind in (NLA_PLUS, NLA, TLS):
        if kind <= best and kind & wanted:
            return kind
    return 0


# --- reading from the network --------------------------------------------------

class Stream:
    """A socket that can give exactly as many bytes as asked for."""

    def __init__(self, connection: socket.socket) -> None:
        self.socket = connection
        self.count = 0

    async def exactly(self, size: int) -> bytes:
        data = bytearray()
        while len(data) < size:
            part = await asyncio.get_running_loop().sock_recv(self.socket, size - len(data))
            if not part:
                raise Refused("closed by the client" if not self.count else "closed early")
            data += part
            self.count += len(part)
        return bytes(data)

    async def send(self, data: bytes) -> None:
        await asyncio.get_running_loop().sock_sendall(self.socket, data)

    async def packet(self) -> bytes:
        head = await self.exactly(4)
        size = int.from_bytes(head[2:4], "big")
        if head[0] != 3 or not 7 <= size <= 4096:
            raise Refused("not RDP")
        return head + await self.exactly(size - 4)

    async def announced(self) -> tuple[str, int, str, int]:
        """The PROXY line of the web server: visitor and the address they connected to."""
        line = bytearray()
        while not line.endswith(b"\r\n"):
            if len(line) > 107:
                raise Refused("no PROXY line")
            line += await self.exactly(1)
        words = line.decode("ascii", "replace").split()
        if len(words) != 6 or words[0] != "PROXY":
            raise Refused("no PROXY line")
        return words[2], int(words[4]), words[3], int(words[5])

    async def greeting(self) -> tuple[bytes, bytes]:
        """The ClientHello: as it came, and without its record headers."""
        raw, hello = b"", b""
        while len(hello) < 4 or len(hello) < 4 + int.from_bytes(hello[1:4], "big"):
            head = await self.exactly(5)
            size = int.from_bytes(head[3:5], "big")
            if head[0] != 22 or len(raw) + size > LARGEST_GREETING:
                raise Refused("no TLS greeting")
            body = await self.exactly(size)
            raw, hello = raw + head + body, hello + body
        return raw, hello


async def connect(address: tuple[str, int], source: str = "") -> Stream:
    loop = asyncio.get_running_loop()
    found = await loop.getaddrinfo(*address, type=socket.SOCK_STREAM)
    connection = socket.socket(found[0][0], socket.SOCK_STREAM)
    connection.setblocking(False)
    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        if source:
            connection.bind((source, 0))
        await loop.sock_connect(connection, found[0][4])
    except BaseException:
        connection.close()
        raise
    return Stream(connection)


async def pump(source: Stream, target: Stream) -> None:
    loop, buffer = asyncio.get_running_loop(), bytearray(CHUNK)
    view = memoryview(buffer)
    while size := await loop.sock_recv_into(source.socket, buffer):
        source.count += size
        await loop.sock_sendall(target.socket, view[:size])
    target.socket.shutdown(socket.SHUT_WR)


async def relay(one: Stream, other: Stream) -> None:
    tasks = [asyncio.create_task(pump(one, other)), asyncio.create_task(pump(other, one))]
    try:
        done, left = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if left and not any(task.exception() for task in done):
            await asyncio.wait(left, timeout=10)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


# --- choosing --------------------------------------------------------------------

class Way:
    """One service behind an entry point."""

    def __init__(self, port: int, name: str, service: dict, servers: list[dict]) -> None:
        self.port, self.name, self.service = port, name, service["name"]
        self.addresses = [(item["address"].strip("[]"), item["port"]) for item in servers]
        self.server = servers[0]["name"] if len(servers) == 1 else "<NOSRV>"
        self.networks = [ipaddress.ip_network(item) for item in (service.get("allow_networks") or "").split()]

    def lets_in(self, visitor: str) -> bool:
        address = ipaddress.ip_address(visitor)
        address = getattr(address, "ipv4_mapped", None) or address
        return not self.networks or any(address in network for network in self.networks)


class Entry:
    def __init__(self, row: dict, ways: dict[str, Way], default: Way | None) -> None:
        self.name, self.ways, self.default = row["name"], ways, default

    def way(self, host: str) -> Way | None:
        starred = (way for name, way in self.ways.items() if name.startswith("*.") and host.endswith(name[1:]))
        return self.ways.get(host) or next(starred, None) or self.default

    @property
    def all(self) -> list[Way]:
        return [*self.ways.values(), *([self.default] if self.default else [])]


def entries(tables: dict) -> list[tuple[str, int, Entry]]:
    """Entry points of the running configuration that choose by name."""
    services = {row["id"]: row for row in tables.get("backends", [])}
    servers: dict[int, list[dict]] = {}
    for row in tables.get("servers", []):
        if row["enabled"]:
            servers.setdefault(row["backend_id"], []).append(row)
    result = []
    for row in tables.get("frontends", []):
        if not row.get("rdp") or not row["enabled"]:
            continue
        ways: dict[str, Way] = {}
        rules = [rule for rule in tables.get("routing_rules", []) if rule["frontend_id"] == row["id"]]
        for rule in sorted(rules, key=lambda item: (item["priority"], item["id"])):
            name = rule["match_value"].lower()
            if rule["backend_id"] in services:
                ways.setdefault(name, Way(
                    rule_port(rule["id"]), name, services[rule["backend_id"]], servers.get(rule["backend_id"], [])
                ))
        default = services.get(row["default_backend_id"])
        result.append((row["bind_address"], row["bind_port"], Entry(row, ways, default and Way(
            default_port(row["id"]), "", default, servers.get(default["id"], [])
        ))))
    return result


class Dispatcher:
    def __init__(self, state: Path = STATE) -> None:
        self.state, self.stamp, self.entries = state, None, []
        self.announce = True
        # What the computers prefer, by address; and what they chose for a certain request.
        self.known: dict[tuple[str, int], tuple[int, int]] = {}
        self.chosen: dict[tuple[str, int], tuple[int, int]] = {}
        self.asked: dict[tuple[str, int], float] = {}
        # Where a visitor went last, to answer right when computers differ.
        self.last: dict[tuple[str, str], str] = {}
        self.open, self.quiet_since = 0, time.monotonic()
        self.log = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def entry(self, address: str, port: int) -> Entry:
        try:
            info = self.state.stat()
            stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
            if stamp != self.stamp:
                tables = json.loads(self.state.read_text(encoding="utf-8"))["tables"]
                self.entries = entries(tables)
                # Caddy loses the end of a connection that begins with a PROXY line.
                self.announce = not any(
                    (row["key"], row["value"]) == ("engine", "caddy") for row in tables.get("global_config", [])
                )
                self.stamp = stamp
        except (OSError, ValueError, KeyError) as exc:
            print(f"the saved configuration cannot be read: {exc}", flush=True)
        for bound, number, entry in self.entries:
            if number == port and same_address(bound, address):
                return entry
        raise Refused("no such entry point")

    async def ask(self, address: tuple[str, int]) -> None:
        """Learn what a computer prefers, the way any client begins."""
        self.asked[address] = time.monotonic()

        async def talk() -> None:
            stream = await connect(address)
            try:
                await stream.send(request(EVERYTHING))
                if found := read_answer(await stream.packet()):
                    self.known[address] = found
            finally:
                stream.socket.close()

        try:
            await asyncio.wait_for(talk(), PROBE_SECONDS)
        except (OSError, asyncio.TimeoutError, Refused):
            pass  # switched off or asleep; it is asked again later

    async def promise(self, entry: Entry, visitor: str, wanted: int) -> tuple[int, int]:
        """The computer is not known yet, so answer what most of them would."""
        addresses = list(dict.fromkeys(address for way in entry.all for address in way.addresses))
        now = time.monotonic()
        due = [item for item in addresses if now - self.asked.get(item, -PROBE_AGAIN) >= PROBE_AGAIN]
        if due:
            asking = asyncio.gather(*(self.ask(item) for item in due))
            if not any(item in self.known for item in addresses):
                await asking
            else:
                self.background = asking
        # A visitor who comes back most likely wants the same computer.
        name = self.last.get((entry.name, visitor))
        last = entry.default if name == "" else entry.ways.get(name)
        if last:
            if (last.port, wanted & SECURITY_BITS) in self.chosen:
                return self.chosen[last.port, wanted & SECURITY_BITS]
            for address in last.addresses:
                if address in self.known and (kind := offer(self.known[address][0], wanted)):
                    return kind, self.known[address][1]
        found = [
            (kind, self.known[item][1]) for item in addresses
            if item in self.known and (kind := offer(self.known[item][0], wanted))
        ]
        if not found:
            kind = offer(EVERYTHING, wanted)
            if not kind:
                raise Refused("the client offers no security that is known here")
            return kind, USUAL_FLAGS
        votes = Counter(kind for kind, _flags in found)
        kind = max(votes, key=lambda item: (votes[item], item))
        flags = 0xFF
        for other, value in found:
            if other == kind:
                flags &= value
        return kind, flags

    async def forward(self, way: Way, first: bytes, visitor: tuple[str, int, str, int]) -> Stream:
        """Connect through the web server and repeat the first packet there."""
        source, line = "", b""
        if self.announce:
            family = "TCP6" if ":" in visitor[0] else "TCP4"
            line = f"PROXY {family} {visitor[0]} {visitor[2]} {visitor[1]} {visitor[3]}\r\n".encode()
        else:
            # Every visitor gets a loopback address of their own, for balancing by address.
            source = str(ipaddress.IPv4Address(0x7F010000 + zlib.crc32(visitor[0].encode()) % 0xFE0000))
        try:
            stream = await connect(("127.0.0.1", way.port), source)
        except OSError as exc:
            raise Refused("the web server does not take it") from exc
        await stream.send(line + first)
        return stream

    async def greet(self, client: Stream, note: dict) -> tuple[Way, tuple, bytes, int, bytes]:
        """Talk to the client until it has named the computer."""
        visitor = await client.announced()
        client.count, note["ip"] = 0, visitor[0]
        entry = self.entry(visitor[2], visitor[3])
        note["fe"] = entry.name
        first = await client.packet()
        wanted, note["user"] = read_request(first)
        kind, greeting = 0, b""
        if wanted:
            kind, flags = await self.promise(entry, visitor[0], wanted)
            await client.send(answer(kind, flags))
            greeting, hello = await client.greeting()
            note["host"] = server_name(hello)
        way = entry.way(note["host"])
        if not way:
            raise Refused("no rule for this name" if note["host"] else "the client gave no name")
        note.update(be=way.service, srv=way.server)
        if not way.lets_in(visitor[0]):
            raise Refused("this network may not enter")
        return way, visitor, first, kind, greeting

    async def introduce(self, server: Stream, way: Way, note: dict, first: bytes, kind: int) -> None:
        """The computer has to answer the way the client was told it would."""
        try:
            found = read_answer(await server.packet())
        except (OSError, Refused) as exc:
            raise Refused("the computer does not answer") from exc
        if len(self.last) > 5000:
            self.last.clear()
        self.last[note["fe"], note["ip"]] = way.name
        if not found:
            raise Refused("the computer refused this kind of security")
        self.chosen[way.port, read_request(first)[0] & SECURITY_BITS] = found
        if found[0] != kind:
            # The next attempt of this visitor gets the right answer.
            raise Refused("the computer uses another kind of security, try once more")

    async def serve(self, connection: socket.socket) -> None:
        connection.setblocking(False)
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client, server, started = Stream(connection), None, time.monotonic()
        note = {"type": "rdp", "ip": "", "fe": "", "be": "", "srv": "<NOSRV>", "host": "", "user": "", "why": ""}
        self.open += 1
        try:
            way, visitor, first, kind, greeting = await asyncio.wait_for(self.greet(client, note), GREETING_SECONDS)
            server = await self.forward(way, first, visitor)
            if kind:
                await asyncio.wait_for(self.introduce(server, way, note, first, kind), ANSWER_SECONDS)
                await server.send(greeting)
            await relay(client, server)
        except asyncio.TimeoutError:
            note["why"] = "the computer does not answer" if note["be"] else "the client went silent"
        except Refused as exc:
            note["why"] = str(exc)
        except OSError:
            pass  # one side hung up, the usual end of a session
        finally:
            self.open -= 1
            self.quiet_since = time.monotonic()
            connection.close()
            if server:
                server.socket.close()
            if note["fe"] and client.count:
                note.update({
                    "in": client.count, "bytes": server.count if server else 0,
                    "ms": round((time.monotonic() - started) * 1000),
                })
                try:
                    self.log.sendto(json.dumps(note).encode(), LOG)
                except OSError:
                    pass

    async def run(self, listener: socket.socket, idle: float | None) -> None:
        listener.setblocking(False)
        loop, tasks = asyncio.get_running_loop(), set()
        while True:
            try:
                connection, _address = await asyncio.wait_for(loop.sock_accept(listener), 30)
            except asyncio.TimeoutError:
                if idle and not self.open and time.monotonic() - self.quiet_since > idle:
                    return
                continue
            except OSError as exc:  # out of files for a moment
                print(f"accept: {exc}", flush=True)
                await asyncio.sleep(1)
                continue
            task = asyncio.create_task(self.serve(connection))
            tasks.add(task)
            task.add_done_callback(tasks.discard)


def main() -> None:
    if os.environ.get("LISTEN_FDS") == "1" and os.environ.get("LISTEN_PID") == str(os.getpid()):
        listener, idle = socket.socket(fileno=3), IDLE_SECONDS
    else:
        listener, idle = socket.create_server(LISTEN, backlog=128), None
    state = Path(sys.argv[1]) if len(sys.argv) > 1 else STATE
    asyncio.run(Dispatcher(state).run(listener, idle))


if __name__ == "__main__":
    main()
