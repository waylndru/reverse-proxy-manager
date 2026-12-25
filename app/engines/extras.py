"""Understands the hand-written HAProxy directives well enough to carry them over.

Extra directives are kept in the syntax of HAProxy. The common ones have an exact
counterpart in nginx and Caddy and are translated. The rest is sorted in two
heaps: tuning that has no effect elsewhere is listed for information, and rules
that decide who gets which answer stop the generation, because leaving one out
silently could open something that was closed.
"""

import re
import shlex
from dataclasses import dataclass, field
from itertools import product
from pathlib import Path

MAX_PAGE_BYTES = 256_000
NO_LIMIT = 10 * 86_400_000  # what a timeout of 0 means in HAProxy, ten days in milliseconds
TERMINAL = {"return", "deny", "reject", "tarpit", "redirect", "silent-drop"}
# Options and directives that only tune HAProxy itself or describe its defaults.
HARMLESS_OPTIONS = {
    "http-keep-alive", "http-server-close", "httpclose", "forceclose", "httplog", "tcplog",
    "dontlognull", "idle-close-on-response", "dontlog-normal", "log-health-checks", "redispatch", "tcpka", "clitcpka",
    "srvtcpka", "http-buffer-request", "http-no-delay", "splice-auto", "logasap", "contstats",
    "prefer-last-server", "tcp-smart-accept", "tcp-smart-connect", "abortonclose",
}
IGNORED = {
    "option", "log", "log-format", "retries", "maxconn", "fullconn", "description", "capture",
    "balance", "hash-type", "compression", "cookie", "stick-table", "http-check", "timeout",
    "unique-id-format", "unique-id-header", "http-reuse", "errorfile", "default-server", "load-server-state-from-file",
}
FETCHES = {
    "src": "source", "path": "path", "url": "uri", "pathq": "uri", "method": "method",
    "ssl_fc_sni": "host", "hdr(host)": "host", "req.hdr(host)": "host", "base": None,
}
METHODS = {f"METH_{name}": name for name in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "TRACE", "CONNECT")}


@dataclass(frozen=True)
class Test:
    kind: str  # host, path, source, method or header:<name>
    match: str  # str, beg, end, sub, reg, net
    values: tuple[str, ...]
    negate: bool = False
    ignore_case: bool = False


# Alternatives of tests that must all hold. ALWAYS has one empty alternative, NEVER none.
Condition = tuple[tuple[Test, ...], ...]
ALWAYS: Condition = ((),)
NEVER: Condition = ()


@dataclass(frozen=True)
class Answer:
    """A request that ends in the proxy itself. Status 0 closes the connection."""

    when: Condition
    status: int
    body: str = ""
    content_type: str = "text/plain"
    headers: tuple[tuple[str, tuple], ...] = ()
    location: tuple = ()


@dataclass(frozen=True)
class HeaderChange:
    when: Condition
    side: str  # request or response
    action: str  # set, add or del
    name: str
    value: tuple = ()


@dataclass
class Extras:
    answers: list[Answer] = field(default_factory=list)
    headers: list[HeaderChange] = field(default_factory=list)
    timeouts: dict[str, int] = field(default_factory=dict)
    paths: list[tuple[str, str]] = field(default_factory=list)  # (beginning, what the program sees instead)
    forward_for: bool = False
    ignored: list[str] = field(default_factory=list)
    blocking: list[str] = field(default_factory=list)


class Unsupported(ValueError):
    pass


def negate(condition: Condition) -> Condition:
    """De Morgan: none of the alternatives holds."""
    result = [()]
    for alternative in condition:
        if not alternative:
            return NEVER
        flipped = [
            Test(test.kind, test.match, test.values, not test.negate, test.ignore_case)
            for test in alternative
        ]
        result = [(*left, right) for left, right in product(result, flipped)]
    return tuple(result)


def _both(left: Condition, right: Condition) -> Condition:
    return tuple((*a, *b) for a, b in product(left, right))


def milliseconds(value: str) -> int:
    match = re.fullmatch(r"(\d+)(us|ms|s|m|h|d)?", value)
    if not match:
        raise Unsupported(f"unknown duration {value}")
    factor = {"us": 0.001, "ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}
    if not int(match[1]):
        return NO_LIMIT
    return max(1, round(int(match[1]) * factor[match[2] or "ms"]))


def _fetch(name: str) -> tuple[str, str]:
    """The meaning of a sample fetch and the match its suffix implies."""
    base, *converters = name.split(",")
    converters = [item for item in converters if item not in {"host_only", "lower"}]
    match = "str"
    for suffix in ("beg", "end", "sub", "reg"):
        if base == f"path_{suffix}":
            base, match = "path", suffix
        else:
            header = re.fullmatch(rf"(req\.)?hdr_{suffix}(\(.+\))", base, re.IGNORECASE)
            if header:
                base, match = f"hdr{header[2]}", suffix
    if converters:
        raise Unsupported(f"unknown check {name}")
    kind = FETCHES.get(base.lower())
    header = re.fullmatch(r"(?:req\.)?f?hdr\(([A-Za-z0-9-]+)\)", base, re.IGNORECASE)
    if not kind and header:
        kind = "host" if header[1].lower() == "host" else f"header:{header[1]}"
    if not kind:
        raise Unsupported(f"unknown check {name}")
    return kind, "net" if kind == "source" else match


def _test(words: list[str], tls: bool) -> Condition:
    if not words:
        raise Unsupported("empty condition")
    name, *rest = words
    constant = {"ssl_fc": tls, "always_true": True, "always_false": False}.get(name)
    if constant is not None and not rest:
        return ALWAYS if constant else NEVER
    kind, match = _fetch(name)
    ignore_case = kind == "host"
    while rest and rest[0].startswith("-"):
        flag = rest.pop(0)
        if flag == "-i":
            ignore_case = True
        elif flag == "-m" and rest and rest[0] in {"str", "beg", "end", "sub", "reg"}:
            match = rest.pop(0)
        elif flag == "--":
            break
        else:
            raise Unsupported(f"unknown flag {flag}")
    if not rest:
        raise Unsupported(f"{name} is compared with nothing")
    return ((Test(kind, match, tuple(rest), False, ignore_case),),)


def _condition(words: list[str], acls: dict[str, Condition | None], tls: bool) -> Condition:
    total, current = NEVER, ALWAYS
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word in {"||", "or"}:
            total, current = total + current, ALWAYS
            continue
        inverted = False
        while word.startswith("!"):
            inverted, word = not inverted, word[1:]
            if not word:
                if index >= len(words):
                    raise Unsupported("incomplete condition")
                word, index = words[index], index + 1
        if word == "{":
            if "}" not in words[index:]:
                raise Unsupported("incomplete condition")
            end = words.index("}", index)
            result = _test(words[index:end], tls)
            index = end + 1
        elif word in METHODS:
            result = ((Test("method", "str", (METHODS[word],)),),)
        elif word in {"TRUE", "FALSE"}:
            result = ALWAYS if word == "TRUE" else NEVER
        else:
            result = acls.get(word)
            if result is None:
                raise Unsupported(f"condition {word} is not understood")
        current = _both(current, negate(result) if inverted else result)
    return total + current


def _value(text: str) -> tuple:
    """A log-format string as literal parts and ("var", name) parts."""
    parts: list = []
    position = 0
    for match in re.finditer(r"%%|%\[([^\]]+)\]|%", text):
        if match.start() > position:
            parts.append(text[position:match.start()])
        position = match.end()
        if match[0] == "%%":
            parts.append("%")
        elif match[1]:
            parts.append(("var", _fetch(match[1])[0]))
        else:
            raise Unsupported(f"unknown variable in {text}")
    if position < len(text):
        parts.append(text[position:])
    return tuple(parts)


def _read_page(path: str) -> str:
    try:
        file = Path(path)
        if file.stat().st_size > MAX_PAGE_BYTES:
            raise Unsupported(f"{path} is too large")
        return file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise Unsupported(f"{path} cannot be read") from exc


def _pairs(words: list[str], allowed: set[str]) -> dict[str, str]:
    if len(words) % 2 or any(word not in allowed for word in words[::2]):
        raise Unsupported("unknown parameters")
    return dict(zip(words[::2], words[1::2]))


def _answer(action: str, words: list[str], when: Condition, tcp: bool) -> Answer:
    if action in {"reject", "silent-drop"}:
        return Answer(when, 0)
    if action in {"deny", "tarpit"}:
        if words and words[0] in {"deny_status", "status"} and len(words) == 2:
            return Answer(when, int(words[1]))
        if words:
            raise Unsupported("unknown parameters")
        return Answer(when, 0 if tcp else 403 if action == "deny" else 500)
    if action == "return":
        headers = []
        while "hdr" in words:
            index = words.index("hdr")
            if len(words) < index + 3:
                raise Unsupported("incomplete header")
            headers.append((words[index + 1], _value(words[index + 2])))
            words = words[:index] + words[index + 3:]
        values = _pairs(words, {"status", "content-type", "string", "file"})
        body = values.get("string", "")
        if "file" in values:
            body = _read_page(values["file"])
        return Answer(when, int(values.get("status", 200)), body,
                      values.get("content-type", "text/plain"), tuple(headers))
    values = _pairs(words, {"scheme", "location", "prefix", "code"})
    targets = values.keys() & {"scheme", "location", "prefix"}
    if len(targets) != 1:
        raise Unsupported("unknown redirect")
    if "scheme" in values:
        location = (f"{values['scheme']}://", ("var", "host"), ("var", "uri"))
    elif "prefix" in values:
        location = (*_value(values["prefix"].rstrip("/")), ("var", "uri"))
    else:
        location = _value(values["location"])
    return Answer(when, int(values.get("code", 302)), location=location)


def _path_change(words: list[str]) -> tuple[str, str]:
    """Only another beginning, the way a program moves into a folder: '^/app/(.*)' '/\\1'."""
    before = re.fullmatch(r"\^((?:[\w/~-]|\\\.)+)\(\.\*\)\$?", words[0] if words else "")
    after = re.fullmatch(r"(/[\w/.~-]*)\\1", words[1] if len(words) == 2 else "")
    if not before or not after or not before[1].startswith("/"):
        raise Unsupported("another path than a new beginning")
    return before[1].replace("\\.", "."), after[1]


def _split_condition(words: list[str]) -> tuple[list[str], str, list[str]]:
    for index in range(len(words) - 1, 0, -1):
        if words[index] in {"if", "unless"}:
            return words[:index], words[index], words[index + 1:]
    return words, "", []


def translate(text: str, *, tls: bool, mode: str = "http", acls: dict[str, str] | None = None) -> Extras:
    """``acls`` holds conditions of the generated configuration that lines may name."""
    result = Extras()
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    known: dict[str, Condition | None] = {}
    parsed = []
    for line in [*(f"acl {name} {rule}" for name, rule in (acls or {}).items()), *lines]:
        try:
            words = shlex.split(line, comments=True)
        except ValueError:
            result.blocking.append(line)
            continue
        if words[:1] == ["acl"] and len(words) > 2:
            try:
                test = _test(words[2:], tls)
            except Unsupported:
                known[words[1]] = None
                continue
            before = known.get(words[1], NEVER)
            known[words[1]] = None if before is None else before + test
        elif words:
            parsed.append((line, words))
    for line, words in parsed:
        try:
            _directive(words, result, known, tls, mode)
        except (Unsupported, ValueError):
            result.blocking.append(line)
        except LookupError:
            result.ignored.append(line)
    return result


def _directive(words: list[str], result: Extras, acls: dict, tls: bool, mode: str) -> None:
    """Raises LookupError for lines without any effect outside of HAProxy."""
    if words[0] == "redirect":
        words = ["http-request", *words]
    elif words[0] == "block":
        words = ["http-request", "deny", *words[1:]]
    keyword, rest = words[0], words[1:]
    if keyword == "no" and rest:
        raise LookupError
    if keyword == "timeout" and len(rest) == 2 and rest[0] in {"connect", "server", "tunnel"}:
        result.timeouts[rest[0]] = milliseconds(rest[1])
        return
    if keyword == "option" and rest == ["forwardfor"]:
        result.forward_for = True
        return
    if keyword == "option" and rest[:1] == ["forwardfor"]:
        raise Unsupported("forwardfor with parameters")
    if keyword == "option" and rest and rest[0] in HARMLESS_OPTIONS:
        return
    if keyword in IGNORED:
        raise LookupError
    if keyword == "tcp-request" and rest[:1] == ["inspect-delay"]:
        return
    if keyword == "tcp-request" and rest[:2] == ["content", "accept"]:
        # Waiting for the first packet means nothing elsewhere, but letting an address in
        # past the rules below does.
        names = {word.lstrip("!") for word in rest}
        if "src" in names or any(
            test.kind == "source" for name in names for alternative in acls.get(name) or () for test in alternative
        ):
            raise Unsupported("accept by address")
        return
    if keyword not in {"http-request", "http-response", "tcp-request"} or not rest:
        raise Unsupported(keyword)
    if keyword == "tcp-request":
        rest = rest[1:] if rest[0] in {"connection", "content", "session"} else rest
    rest, mark, tests = _split_condition(rest)
    when = _condition(tests, acls, tls) if mark else ALWAYS
    if mark == "unless":
        when = negate(when)
    action, *parameters = rest
    if when == NEVER:
        return
    if action in TERMINAL and keyword != "http-response":
        if keyword == "tcp-request" and any(test.kind != "source" for item in when for test in item):
            raise Unsupported("only the client address is known this early")
        result.answers.append(_answer(action, parameters, when, keyword == "tcp-request"))
        return
    if mode == "http" and keyword == "http-request" and action == "replace-path" and when == ALWAYS:
        result.paths.append(_path_change(parameters))
        return
    if mode == "http" and keyword != "tcp-request" and action in {"set-header", "add-header", "del-header"}:
        names = re.fullmatch(r"\^\(([\w|-]+)\)\$", parameters[0]) if parameters[1:] == ["-m", "reg"] else None
        if action == "del-header" and names:  # written by the manager itself
            result.headers += [HeaderChange(when, "request", "del", name, ()) for name in names[1].split("|")]
            return
        if len(parameters) != (1 if action == "del-header" else 2):
            raise Unsupported("unknown parameters")
        value = _value(parameters[1]) if len(parameters) == 2 else ()
        side = "request" if keyword == "http-request" else "response"
        result.headers.append(HeaderChange(when, side, action[:3], parameters[0], value))
        return
    raise Unsupported(action)
