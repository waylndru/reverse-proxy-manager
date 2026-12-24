"""Decides whether an HAProxy condition holds for one known request.

Only the simple, common checks are understood. Everything else yields None, so
callers can say "unknown" instead of guessing.
"""

import ipaddress
import re
import shlex
from dataclasses import dataclass

TERMINAL_RE = re.compile(
    r"(?:http-request (return|deny|reject|tarpit|redirect|silent-drop)"
    r"|tcp-request (?:connection|content|session) (reject|silent-drop)|redirect)\b"
)
STATUS_DEFAULTS = {"return": "200", "deny": "403", "tarpit": "500", "redirect": "302"}


@dataclass(frozen=True)
class Request:
    host: str
    port: int
    path: str
    tls: bool
    source: str = ""


def _words(line: str) -> list[str] | None:
    try:
        return shlex.split(line, comments=True)
    except ValueError:
        return None


def _values(fetch: str, request: Request) -> tuple[list[str] | None, str]:
    """What a sample fetch returns and the match it implies."""
    name, *converters = fetch.split(",")
    match = "str"
    for suffix in ("beg", "end", "sub", "dom", "dir", "reg", "len", "cnt"):
        if name == f"path_{suffix}":
            name, match = "path", suffix
        elif re.fullmatch(rf"(req\.)?hdr_{suffix}\(host\)", name, re.IGNORECASE):
            name, match = "hdr(host)", suffix
    if re.fullmatch(r"(req\.)?f?hdr\(host\)", name, re.IGNORECASE):
        usual = request.port == (443 if request.tls else 80)
        value = request.host if usual or "host_only" in converters else f"{request.host}:{request.port}"
        converters = [item for item in converters if item != "host_only"]
    elif name == "path":
        value = request.path
    elif name == "ssl_fc_sni":
        value = request.host if request.tls else ""
    elif name == "src" and not converters:
        return ([request.source] if request.source else None), "ip"
    else:
        return None, match
    for converter in converters:
        if converter != "lower":
            return None, match
        value = value.lower()
    return [value], match


def _test(words: list[str], request: Request) -> bool | None:
    """One check: ``fetch [flags] values``."""
    if not words:
        return None
    fetch, *rest = words
    if fetch in {"ssl_fc", "always_true", "always_false"} and not rest:
        return {"ssl_fc": request.tls, "always_true": True, "always_false": False}[fetch]
    values, match = _values(fetch, request)
    ignore_case = False
    while rest and rest[0].startswith("-"):
        flag = rest.pop(0)
        if flag == "-i":
            ignore_case = True
        elif flag == "-m" and rest:
            match = rest.pop(0)
        elif flag == "--":
            break
        else:
            return None
    if values is None or not rest:
        return None
    value = values[0]
    if match == "ip":
        try:
            address = ipaddress.ip_address(value)
            return any(address in ipaddress.ip_network(item, strict=False) for item in rest)
        except ValueError:
            return None
    if ignore_case:
        value, rest = value.lower(), [item.lower() for item in rest]
    checks = {
        "str": lambda item: value == item, "beg": value.startswith,
        "end": value.endswith, "sub": lambda item: item in value,
    }
    return any(checks[match](item) for item in rest) if match in checks else None


def _both(left: bool | None, right: bool | None) -> bool | None:
    if left is False or right is False:
        return False
    return None if left is None or right is None else True


def _either(left: bool | None, right: bool | None) -> bool | None:
    if left or right:
        return True
    return None if left is None or right is None else False


def _evaluate(words: list[str], request: Request, acls: dict[str, bool | None]) -> bool | None:
    total: bool | None = False
    current: bool | None = True
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word in {"||", "or"}:
            total, current = _either(total, current), True
            continue
        negated = False
        while word.startswith("!"):
            negated, word = not negated, word[1:]
            if not word and index < len(words):
                word = words[index]
                index += 1
        if word == "{":
            if "}" not in words[index:]:
                return None
            end = words.index("}", index)
            result = _test(words[index:end], request)
            index = end + 1
        else:
            result = acls.get(word)
        current = _both(current, not result if negated and result is not None else result)
    return _either(total, current)


def applies(line: str, request: Request, acls: dict[str, bool | None] | None = None) -> bool | None:
    """True or False when certain, None when the condition is not understood."""
    words = _words(line)
    if words is None:
        return None
    # The keyword of the condition is the last one outside of quotes.
    for index in range(len(words) - 1, 0, -1):
        if words[index] in {"if", "unless"}:
            result = _evaluate(words[index + 1:], request, acls or {})
            return result if words[index] == "if" or result is None else not result
    return True


def named_acls(lines: list[str], request: Request) -> dict[str, bool | None]:
    """Named ACLs; several lines with one name are alternatives."""
    result: dict[str, bool | None] = {}
    for line in lines:
        words = _words(line)
        if words and len(words) > 2 and words[0] == "acl":
            verdict = _test(words[2:], request)
            result[words[1]] = _either(result[words[1]], verdict) if words[1] in result else verdict
    return result


def final_status(line: str) -> str | None:
    """Status code of a directive that ends the request, or None if it does not."""
    match = TERMINAL_RE.match(line.strip())
    if not match:
        return None
    action = match[1] or match[2] or "redirect"
    if action in {"reject", "silent-drop"}:
        return "refused"
    code = re.search(r"\b(?:status|deny_status|code) (\d{3})\b", line)
    return code[1] if code else STATUS_DEFAULTS[action]
