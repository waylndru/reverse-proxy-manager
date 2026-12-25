"""What the readers of foreign configurations find, in words all of them share.

A site is a set of names on one kind of port. Whatever cannot come along becomes a ``Trouble``:
moving must never lose something, or open something that was closed, without saying so.
"""

import re
from dataclasses import dataclass, field, replace

from ..engines.haproxy import HOST_FETCH

ACME = "/.well-known/acme-challenge"
NOT_ACME = f"!{{ path_beg {ACME}/ }}"
PATH = r"/[\w/.~-]*"
REDIRECTS = {301, 302, 303, 307, 308}


@dataclass(frozen=True)
class Trouble:
    """``lost`` does not work after moving, ``closed`` waits for the owner, ``changed`` is good to know,
    ``note`` hardly that."""

    kind: str
    code: str
    text: str = ""


class Lost(ValueError):
    def __init__(self, code: str, text: str = "") -> None:
        super().__init__(code)
        self.trouble = Trouble("lost", code, text)


@dataclass(frozen=True)
class Upstream:
    host: str
    port: int
    weight: int = 1
    limit: int = 0
    enabled: bool = True


@dataclass(frozen=True)
class Target:
    """A program behind the proxy, with everything that is done to its requests."""

    servers: tuple[Upstream, ...]
    name: str = ""
    tls: bool = False
    verify: bool = False
    tls_name: str = ""
    balance: str = "roundrobin"
    sticky: bool = False
    forward: bool = False
    compress: bool = False
    lines: tuple[str, ...] = ()
    networks: tuple[str, ...] = ()
    closed: str = ""  # why nobody may enter before the owner has looked


@dataclass(frozen=True)
class Answer:
    """The proxy answers by itself: ``line`` is a directive of HAProxy without its condition."""

    line: str
    test: str = ""  # path_beg /x
    hosts: tuple[str, ...] = ()  # only these names of the site
    # The place it belongs to, when longer paths go their own way.
    path: str | None = None
    exact: bool = False


@dataclass
class Listen:
    address: str
    port: int
    default: bool = False
    quic: bool = False


@dataclass
class Place:
    path: str
    exact: bool
    target: Target


@dataclass
class Site:
    hosts: list[str]
    listens: list[Listen]
    tls: bool = False
    certificate: tuple[str, ...] = ()  # files, or the name under which Caddy keeps its own
    places: list[Place] = field(default_factory=list)
    answers: list[Answer] = field(default_factory=list)
    to_https: bool = False
    closed: str = ""  # a rule about who may enter was not understood
    only: tuple[str, ...] = ()  # networks that may enter
    troubles: list[Trouble] = field(default_factory=list)

    def say(self, kind: str, code: str, text: str = "") -> None:
        trouble = Trouble(kind, code, text)
        if trouble not in self.troubles:
            self.troubles.append(trouble)

    @property
    def lost(self) -> bool:
        return any(item.kind == "lost" for item in self.troubles)


@dataclass
class Stream:
    listen: Listen
    udp: bool = False
    default: Target | None = None
    names: list[tuple[str, Target]] = field(default_factory=list)
    troubles: list[Trouble] = field(default_factory=list)


@dataclass
class Found:
    sites: list[Site] = field(default_factory=list)
    streams: list[Stream] = field(default_factory=list)
    first_for_strangers: bool = False  # nginx has an answer for names it does not know


# --- directives of HAProxy ------------------------------------------------------


def literal(value: str) -> str:
    """A text that HAProxy takes the way it is, where it would look for variables."""
    return quoted(value.replace("%", "%%"))


def quoted(value: str) -> str:
    if any(ord(char) < 32 for char in value):
        raise Lost("words", value[:80])
    if re.fullmatch(r"[\w./:@,;=+*%()\[\]{}|&?!<>~^-]+", value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
    return f'"{escaped}"'


def filled(value: str, variables: dict[str, str]) -> str | None:
    """Text of nginx or Caddy as one for HAProxy; None if a variable has no counterpart.

    ``variables`` maps a placeholder the way it is written to a sample such as ``src``.
    """
    names = sorted(variables, key=len, reverse=True)
    parts = re.split("(" + "|".join(map(re.escape, names)) + ")", value) if names else [value]
    text = ""
    for part in parts:
        if part in variables:
            text += f"%[{variables[part]}]"
        elif re.search(r"\$\{?\w|\{[\w.$-]+\}", part):
            return None
        else:
            text += part.replace("%", "%%")
    return quoted(text)


def redirect(location: str, code: int) -> str:
    return f"http-request redirect location {location} code {code if code in REDIRECTS else 302}"


def new_beginning(before: str, after: str) -> str:
    """The program gets another path: /app/x becomes /x."""
    if not re.fullmatch(PATH, before) or not re.fullmatch(PATH, after):
        raise Lost("path_change", f"{before} → {after}")
    return f"http-request replace-path '^{before.replace('.', chr(92) + '.')}(.*)' '{after}{chr(92)}1'"


def _names(hosts: list[str], sign: str = "") -> list[str]:
    """Tests that a name is one of these; with ``!`` that it is none of them."""
    exact = [host for host in hosts if not host.startswith("*.")]
    wild = [host[1:] for host in hosts if host.startswith("*.")]
    return [f"{sign}{{ {HOST_FETCH} {how}-i {' '.join(values)} }}" for how, values in (("", exact), ("-m end ", wild)) if values]


def answer_lines(answer: Answer, hosts: list[str], others: list[str], places: list["Place"]) -> list[str]:
    """The directive for these names, leaving out what belongs to closer names and longer paths."""
    tests = [f"{{ {answer.test} }}"] if answer.test else []
    if answer.path is not None and not answer.exact:
        for exact in (True, False):
            deeper = sorted({
                place.path for place in places
                if place.exact == exact and place.path.startswith(answer.path) and (exact or len(place.path) > len(answer.path))
            })
            tests += [f"!{{ path{'' if exact else '_beg'} {' '.join(deeper)} }}"] if deeper else []
    lines = []
    for name in _names(hosts) or [""]:
        closer = [item for item in others if item not in hosts and (
            not name or "-m end" in name and any(item.endswith(host[1:]) for host in hosts if host.startswith("*.")))]
        lines.append(" ".join(filter(None, [answer.line, "if", name, *_names(closer, "!"), *tests, NOT_ACME])))
    return lines


def with_lines(target: Target, *lines: str) -> Target:
    return replace(target, lines=(*target.lines, *lines))
