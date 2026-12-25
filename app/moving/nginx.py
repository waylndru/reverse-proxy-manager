"""Reads a configuration of nginx, also of OpenResty, Nginx Proxy Manager and SWAG."""

import re
from dataclasses import replace

from .model import (
    ACME, REDIRECTS, Answer, Found, Listen, Lost, Place, Site, Stream, Target, Trouble, Upstream,
    filled, literal, new_beginning, quoted, redirect, with_lines,
)

# Programs behind another protocol than HTTP, and content that lies on the disk.
PROGRAMS = {"fastcgi_pass": "FastCGI", "uwsgi_pass": "uWSGI", "scgi_pass": "SCGI", "memcached_pass": "memcached", "grpc_pass": "gRPC"}
CONTENT = {"root", "alias", "index", "try_files", "autoindex", "content_by_lua_block", "content_by_lua_file", "js_content", "dav_methods"}
TRIFLES = {"/favicon.ico", "/robots.txt", "/ping", "/nginx_status", "/stub_status", "/basic_status"}
OWN_PAGES = re.compile(r"/usr/share/nginx/html|/var/www/html|/var/lib/nginx/html|/usr/local/openresty/nginx/html|/config/www/?$|html$")
SAMPLES = {
    "$http_host": "hdr(host)", "$host": "hdr(host),host_only", "$remote_addr": "src", "$request_uri": "pathq",
    "$realip_remote_addr": "src", "$uri$is_args$args": "pathq", "$uri": "path", "$request_method": "method",
}
# The manager writes these itself, or they belong to a connection.
KNOWN_HEADERS = re.compile(
    r"(?i)x-forwarded-.*|x-real-ip|x-original-.*|x-scheme|x-url-scheme|x-nginx-proxy|forwarded|upgrade|connection|accept-encoding|"
    r"early-data|proxy|range|if-range|x-client-verify|cookie|x-served-by"
)
# Conditions on these keep bots and odd requests out; any other may decide who is allowed in.
ABOUT_REQUEST = {
    "query_string", "args", "http_user_agent", "http_referer", "request_uri", "uri", "request_method", "host", "http_host",
    "request_filename", "content_type", "content_length", "invalid_referer", "scheme", "server_port",
}
OWN_SERVERS = {"nginxproxymanager", "localhost-nginx-proxy-manager"}


def words_and_blocks(text: str) -> list[tuple[list[str], list | None]]:
    """The directives, each with its words and the directives inside of it."""
    top: list = []
    stack, words = [top], []
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if char in " \t\r\n\ufeff":
            index += 1
        elif char == "#":
            end = text.find("\n", index)
            index = length if end < 0 else end
        elif char == ";":
            if words:
                stack[-1].append((words, None))
            words, index = [], index + 1
        elif char == "{":
            index += 1
            inside: list = []
            if not words:
                raise ValueError("a block without a name")
            stack[-1].append((words, inside))
            if words[0].endswith("_by_lua_block"):
                depth = 1
                while index < length and depth:
                    depth += {"{": 1, "}": -1}.get(text[index], 0)
                    index += 1
            else:
                stack.append(inside)
            words = []
        elif char == "}":
            if len(stack) < 2:
                raise ValueError("a block ends that never began")
            stack.pop()
            words, index = [], index + 1
        else:
            quote = char if char in "\"'" else ""
            index += bool(quote)
            word, variable = "", False
            while index < length:
                char = text[index]
                if char == "\\" and index + 1 < length:
                    word += text[index + 1] if text[index + 1] in "\\\"'" else text[index:index + 2]
                    index, variable = index + 2, False
                    continue
                if char == quote if quote else char in " \t\r\n;" or char == "{" and not variable:
                    break
                variable = char == "$" or char == "{" and variable
                word += char
                index += 1
            index += bool(quote)
            words.append(word)
    return top


def load(server: dict) -> list:
    """The main file with every include in its place."""
    parsed: dict[str, list] = {}

    def read(path: str, depth: int) -> list:
        if path not in parsed:
            parsed[path] = words_and_blocks(server["files"].get(path, ""))
        return expand(parsed[path], depth)

    def expand(nodes: list, depth: int) -> list:
        if depth > 12:
            raise ValueError("files include each other")
        result = []
        for words, inside in nodes:
            if words[0] == "include" and len(words) == 2 and inside is None:
                for path in server["includes"].get(words[1], []):
                    result += read(path, depth + 1)
            else:
                result.append((words, None if inside is None else expand(inside, depth)))
        return result

    return read(server["main"], 0) if server["main"] else []


def every(nodes: list, name: str) -> list[list[str]]:
    return [words[1:] for words, _inside in nodes if words[0] == name]


def blocks(nodes: list, name: str) -> list[tuple[list[str], list]]:
    return [(words[1:], inside) for words, inside in nodes if words[0] == name and inside is not None]


def duration(value: str) -> str:
    match = re.fullmatch(r"(\d+)(ms|s|m|h|d)?", value)
    return f"{match[1]}{match[2] or 's'}" if match else ""


def listen(words: list[str]) -> tuple[Listen, set[str]] | None:
    place, flags = words[0], set(words[1:])
    if place.startswith("unix:"):
        return None
    match = re.fullmatch(r"(?:(\[[0-9a-fA-F:.]*\]|[^:]+):)?(\d+)", place)
    address, port = (match[1] or "*", int(match[2])) if match else (place, 80)
    address = address.strip("[]")
    return Listen("*" if address in {"", "*", "0.0.0.0", "::"} else address.replace("localhost", "127.0.0.1"), port,
                  bool(flags & {"default_server", "default"}), "quic" in flags), flags


class Unknown(Exception):
    """A condition that depends on the request in a way that has no counterpart."""


class Reader:
    def __init__(self, server: dict) -> None:
        self.nodes = load(server)
        self.found = Found(first_for_strangers=True)
        self.cause: dict[str, str] = {}  # which variable of the request another one depends on

    def read(self) -> Found:
        for _words, http in blocks(self.nodes, "http"):
            self.upstreams = {words[0]: inside for words, inside in blocks(http, "upstream") if words}
            self.maps = self._maps(http)
            for _name, inside in blocks(http, "server"):
                self._server(inside, http)
        for _words, stream in blocks(self.nodes, "stream"):
            self.upstreams = {words[0]: inside for words, inside in blocks(stream, "upstream") if words}
            self.maps = self._maps(stream)
            for _name, inside in blocks(stream, "server"):
                self._stream(inside, stream)
        return self.found

    @staticmethod
    def _maps(nodes: list) -> dict[str, tuple[str, list]]:
        return {
            words[1].lstrip("$"): (words[0], [entry for entry, _inside in inside])
            for words, inside in blocks(nodes, "map") if len(words) == 2
        }

    # --- variables and conditions ---

    def _known(self, text: str, values: dict[str, str | None]) -> str:
        """The text with every variable replaced whose value does not depend on the request."""
        def value(match) -> str:
            name = match[1] or match[2]
            if name in values:
                return match[0] if values[name] is None else values[name]
            if name in self.maps:
                source, entries = self.maps[name]
                key = self._known(source, values)
                if "$" not in key:
                    table = {entry[0]: entry[1] for entry in entries if len(entry) == 2}
                    chosen = table.get(key, table.get("default", ""))
                    if not any(entry.startswith("~") for entry in table) or key in table:
                        return self._known(chosen, values)
            return match[0]

        for _ in range(5):
            after = re.sub(r"\$(?:\{(\w+)\}|(\w+))", value, text)
            if after == text:
                break
            text = after
        return text

    def _condition(self, words: list[str], values: dict) -> bool | tuple[str, ...]:
        """True, False, or the names for which it holds."""
        text = " ".join(words).strip()
        text = text[1:-1].strip() if text.startswith("(") and text.endswith(")") else text
        match = re.fullmatch(r"(\S+)(?:\s*(!=|!~\*|!~|=|~\*|~)\s*(.*))?", text, re.DOTALL)
        if not match:
            raise Unknown("")
        left, sign, right = self._known(match[1], values), match[2], (match[3] or "").strip().strip("\"'")
        if re.fullmatch(r"\$(http_x_\w+|http_cf_\w+|http_upgrade|http_authorization|cookie_\w+)", left):
            left = ""  # an ordinary visitor does not send it
        if "$" not in left:
            if not sign:
                return left not in {"", "0"}
            if sign in {"=", "!="}:
                return (left == self._known(right, values)) == (sign == "=")
            found = re.search(right, left, re.IGNORECASE if "*" in sign else 0)
            return bool(found) != sign.startswith("!")
        if left in {"$host", "$http_host"} and sign == "=" and "$" not in right:
            return (right.lower(),)
        if left in {"$request_uri", "$uri"} and sign == "=":
            return False  # one address among all the others, mostly a test of the certificates
        raise Unknown(re.sub(r"\W", "", left.split("$")[1]))

    def _flow(self, nodes: list, values: dict, hosts: tuple[str, ...], site: Site) -> tuple[list[tuple[str, tuple]], str]:
        """What the rewrite phase answers: directives with the names they are for, and a new beginning of the path."""
        answers, change = [], ""
        for words, inside in nodes:
            name, rest = words[0], words[1:]
            if name == "set" and len(rest) == 2:
                values[rest[0].lstrip("$")] = self._known(rest[1], values)
            elif name == "if" and inside is not None:
                try:
                    verdict = self._condition(rest, values)
                except (Unknown, re.error) as exc:
                    names = {item[0][0] for item in inside}
                    refuses = any(item[:1] in (["401"], ["403"], ["404"], ["405"], ["444"]) for item in every(inside, "return"))
                    root = self.cause.get(str(exc), str(exc))
                    for item in inside:
                        if item[0][0] == "set":
                            variable = item[0][1].lstrip("$")
                            values[variable], self.cause[variable] = None, root
                    if refuses and root not in ABOUT_REQUEST:
                        site.closed = "condition"
                    elif refuses:
                        site.say("note", "filter")
                    elif names & {"return", "rewrite", "proxy_pass"}:
                        site.say("changed", "condition", " ".join(rest))
                    continue
                if verdict is False:
                    continue
                some = () if verdict is True else verdict
                copy = values if verdict is True else dict(values)
                more, _change = self._flow(inside, copy, some or hosts, site)
                answers += more
                if verdict is True and more:
                    return answers, change
            elif name == "return" and rest:
                answers.append((self._return(rest, values, site), hosts))
                return answers, change
            elif name == "rewrite" and len(rest) >= 2:
                line, begins = self._rewrite(rest, values, site)
                if line:
                    answers.append((line, hosts))
                    if rest[0] in {"^", "^(.*)$", "^/(.*)$", ".*", "^/(.*)", "^(.*)"}:
                        return answers, change
                change = begins or change
        return answers, change

    def _return(self, words: list[str], values: dict, site: Site) -> str:
        code, text = (int(words[0]), words[1:]) if words[0].isdigit() else (302, words)
        if code in REDIRECTS and text:
            return self._redirect(self._known(text[0], values), code, site)
        if code == 444:
            return "http-request reject"
        line = f"http-request return status {code}"
        body = self._known(" ".join(text), values)
        if body and "$" not in body and "\n" not in body:
            line += f" content-type text/plain string {quoted(body)}"
        return line

    @staticmethod
    def _redirect(location: str, code: int, site: Site) -> str:
        location = re.sub(r"\$\{(\w+)\}", r"$\1", location)
        if not site.tls and re.fullmatch(r"https://\$(host|http_host|server_name)(:443)?\$(request_uri|uri\$is_args\$args|uri)", location):
            return f"http-request redirect scheme https code {code}"
        line = filled(location, SAMPLES)
        if line is None:
            raise Lost("redirect", location)
        return redirect(line, code)

    def _rewrite(self, words: list[str], values: dict, site: Site) -> tuple[str, str]:
        pattern, target, flag = words[0], self._known(words[1], values), (words[2:] or [""])[0]
        if flag in {"permanent", "redirect"} or re.match(r"https?://|\$scheme:", target):
            code = 301 if flag == "permanent" else 302
            if pattern in {"^", ".*", "^/", "^(.*)$", "^(.*)", "^/(.*)$", "^/(.*)"}:
                # "$1" is the path, and the query is added by nginx itself.
                whole = re.sub(r"/\$1$" if pattern.startswith("^/(") else r"\$1$", "$request_uri", target).rstrip("?")
                return self._redirect(whole, code, site), ""
            exact = re.fullmatch(r"\^(/[\w./~-]*)(/\?)?\$", pattern)
            if exact and "$" not in target:
                return f"{redirect(literal(target), code)}\0path {exact[1]}{' ' + exact[1] + '/' if exact[2] else ''}", ""
            site.say("changed", "rewrite", f"{pattern} → {target}")
            return "", ""
        moved = re.fullmatch(r"\^?(/[\w./~-]*?)(/\?)?(?:\(/\|\$\))?\(\.\*\)\$?", pattern)
        ends = re.fullmatch(r"(/[\w./~-]*)\$[12]", target)
        if moved and ends:
            return "", f"{moved[1]}{'/' if moved[2] else ''}\0{ends[1]}"
        if pattern not in {"^", "/"}:
            site.say("changed", "rewrite", f"{pattern} → {target}")
        return "", ""

    # --- sites ---

    def _server(self, server: list, http: list) -> None:
        names = [name.lower() for words in every(server, "server_name") for name in words]
        if OWN_SERVERS & set(names):
            return
        kinds: dict[bool, list[Listen]] = {}
        certificate = self._last("ssl_certificate", [server, http])
        proxied = False
        for words in every(server, "listen") or [["80"]]:
            place = listen(words) if words else None
            if not place:
                continue
            entry, flags = place
            tls = bool(flags & {"ssl", "quic"}) or ["on"] in every(server, "ssl")
            proxied = proxied or "proxy_protocol" in flags
            same = next((item for item in kinds.get(tls, []) if (item.address, item.port) == (entry.address, entry.port)), None)
            if same:
                same.default, same.quic = same.default or entry.default, same.quic or entry.quic
            else:
                kinds.setdefault(tls, []).append(entry)
        hosts, odd = [], []
        for name in names:
            if name in {"_", "", '""', "localhost"} or not re.search(r"[a-z0-9]", name):
                continue
            if name.startswith("~") or not re.fullmatch(r"(\*\.|\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*(\.\*)?", name):
                odd.append(name)
            else:
                hosts += [name[1:], f"*{name}"] if name.startswith(".") else [name]
        for tls, listens in kinds.items():
            site = Site(list(dict.fromkeys(hosts)), listens, tls)
            if tls and certificate:
                key = self._last("ssl_certificate_key", [server, http])
                if key and "$" not in certificate[-1][0] + key[-1][0]:
                    site.certificate = (certificate[-1][0], key[-1][0])
            for name in odd:
                site.say("lost", "name_pattern", name)
            if proxied:
                site.say("lost", "proxy_protocol")
            values = {
                "scheme": "https" if tls else "http", "https": "on" if tls else "", "server_port": str(listens[0].port),
                "server_name": hosts[0] if hosts else None,
            }
            self._content(site, server, http, values)
            if site.hosts or odd or site.places or site.answers:
                self.found.sites.append(site)

    @staticmethod
    def _last(name: str, scopes: list[list]) -> list[list[str]]:
        """The directives in force: of the innermost block that has any."""
        for nodes in scopes:
            if found := every(nodes, name):
                return found
        return []

    def _content(self, site: Site, server: list, http: list, values: dict) -> None:
        try:
            answers, _change = self._flow(server, values, (), site)
        except Lost as exc:
            site.troubles.append(exc.trouble)
            answers = []
        for line, hosts in answers:
            self._answer(site, line, "", hosts)
        if any(not hosts and "\0" not in line for line, hosts in answers):
            site.to_https = site.answers[-1].line.startswith("http-request redirect scheme https")
            return  # nothing after this is ever reached
        main: Target | None = None
        later = []
        content = False
        for words, inside in self._locations(server):
            kind, path = (words[0], words[1]) if len(words) == 2 else ("", words[0])
            if path.startswith("@") or path.startswith(ACME) or "acme-challenge" in path:
                continue
            if kind in {"~", "~*"}:
                later.append((kind, path, inside))
                continue
            target = self._location(site, path, kind == "=", inside, server, http, dict(values))
            if target == "content":
                content = content or path == "/"
            elif target:
                site.places.append(Place(path, kind == "=", target))
                if path == "/" and kind != "=":
                    main = target
        if not site.places and any(
            answer.path == "/" and not answer.exact and not answer.hosts and answer.line.startswith("http-request redirect scheme https")
            for answer in site.answers
        ):
            site.to_https = True
        has_main = main is not None or any(not item.test and not item.hosts for item in site.answers)
        if content or not has_main and self._own_content(server) and not self._default_page(site, server):
            folder = (self._last("root", [server, http]) or [[""]])[-1][0]
            site.say("lost", "files", folder)
        for kind, path, inside in later:
            self._pattern(site, kind, path, inside, server, http, dict(values), main)

    @staticmethod
    def _own_content(server: list) -> bool:
        return any(words[0] in {"root", "try_files", "autoindex"} for words, _inside in server)

    @staticmethod
    def _default_page(site: Site, server: list) -> bool:
        """The page that says "Welcome to nginx!"."""
        folder = (every(server, "root") or [["html"]])[-1][0]
        return bool(OWN_PAGES.search(folder)) and not site.hosts

    def _locations(self, nodes: list) -> list[tuple[list[str], list]]:
        result = []
        for words, inside in blocks(nodes, "location"):
            if words:
                if len(words) == 1 and (match := re.fullmatch(r"(=|~\*|~|\^~)(.+)", words[0])):
                    words = [match[1], match[2]]
                result.append((words, inside))
                result += self._locations(inside)
        return result

    def _location(self, site: Site, path: str, exact: bool, inside: list, server: list, http: list, values: dict):
        """A target, "content" for files, or None when there is nothing to carry over."""
        test = f"path {path}" if exact else f"path_beg {path}" if path != "/" else ""
        try:
            if test and not re.fullmatch(r"/[^\s\"'\\#?{}]*", path):
                raise Lost("path", path)
            answers, change = self._flow(inside, values, (), site)
            for line, hosts in answers:
                self._answer(site, line, test, hosts, path, exact)
            if any(not hosts for _line, hosts in answers):
                return None
            passes = every(inside, "proxy_pass")
            if passes:
                return self._target(site, self._known(passes[-1][0], values), path, change, [inside, server, http], values)
            for name, what in PROGRAMS.items():
                if every(inside, name):
                    raise Lost("program", f"{what} {path if path != '/' else ''}".strip())
            names = {words[0] for words, _inside in inside}
            if "internal" in names:
                self._answer(site, "http-request deny deny_status 404", test, ())
                return None
            if "stub_status" in names or path in TRIFLES or exact and not names & CONTENT:
                return None
            if ["all"] in every(inside, "deny") and "allow" not in names:
                self._answer(site, "http-request deny", test, ())
                return None
            if names & CONTENT or self._own_content(server):
                if self._default_page(site, server) and not names & {"alias"}:
                    return None
                if path == "/":
                    return "content"
                if self._last("root", [inside, server]) or "alias" in names:
                    site.say("changed", "files_path", path)
        except Lost as exc:
            site.troubles.append(exc.trouble if path == "/" or exc.trouble.kind != "lost" else replace(exc.trouble, text=exc.trouble.text or path))
        return None

    def _pattern(self, site, kind, path, inside, server, http, values, main) -> None:
        """Locations with a regular expression; mostly they only tune the cache of the same program."""
        names = {words[0] for words, _inside in inside}
        denied = ["all"] in every(inside, "deny") or any(words[:1] in (["403"], ["404"]) for words in every(inside, "return"))
        try:
            re.compile(path)
        except re.error:
            return site.say("changed", "pattern", path)
        if denied and "proxy_pass" not in names:
            status = next((words[0] for words in every(inside, "return") if words), "403")
            self._answer(site, f"http-request deny deny_status {status}", f"path_reg{' -i' if '*' in kind else ''} {quoted(path)}", ())
            return None
        if "proxy_pass" in names:
            silent = Site([], [])
            target = None
            try:
                _answers, change = self._flow(inside, values, (), silent)
                target = self._target(silent, self._known(every(inside, "proxy_pass")[-1][0], values), "", change, [inside, server, http], values)
            except Lost:
                pass
            if target and main and target.servers == main.servers and target.closed in {"", main.closed} and not target.networks:
                return None
            simple = re.fullmatch(r"\^?(/[\w/-]+)(?:/\?)?(?:\(\.\*\)|\.\*)?\$?|\^(/[\w/-]*)\(([\w|/-]+)\)(?:\(\.\*\)|\.\*)?", path)
            if target and simple:
                paths = [simple[1]] if simple[1] else [f"{simple[2]}{part}" for part in simple[3].split("|")]
                site.places += [Place(item, False, target) for item in paths]
                return None
            if target and (target.closed or target.networks):
                self._answer(site, "http-request deny", f"path_reg{' -i' if '*' in kind else ''} {quoted(path)}", ())
                return site.say("closed", "path", path)
            return site.say("changed", "pattern", path)
        for name, what in PROGRAMS.items():
            if name in names:
                return site.say("lost", "program", f"{what} {path}")
        return None

    @staticmethod
    def _answer(site: Site, line: str, test: str, hosts: tuple, path: str | None = None, exact: bool = False) -> None:
        line, _, own = line.partition("\0")
        hosts = tuple(host for host in hosts if host in site.hosts)
        site.answers.append(Answer(line, own or test, hosts, path, exact))

    # --- programs behind ---

    def _servers(self, name: str, port: str, tls: bool) -> tuple[tuple[Upstream, ...], dict]:
        options: dict = {}
        if name not in self.upstreams:
            return (Upstream(name.strip("[]"), int(port or (443 if tls else 80))),), options
        servers = []
        for words, _inside in self.upstreams[name]:
            if words[0] == "least_conn":
                options["balance"] = "leastconn"
            elif words[0] == "ip_hash" or words[0] == "hash" and "$remote_addr" in words[1]:
                options["balance"] = "source"
            elif words[0] == "hash" and "uri" in words[1]:
                options["balance"] = "uri"
            elif words[0] == "random":
                options["balance"] = "random"
            elif words[0] == "sticky":
                options["sticky"] = True
            if words[0] != "server":
                continue
            address = self._known(words[1], {})
            if address.startswith("unix:"):
                raise Lost("socket", address)
            match = re.fullmatch(r"(\[[^\]]+\]|[^:]+)(?::(\d+))?", address)
            if not match:
                raise Lost("address", address)
            settings = dict(word.split("=", 1) for word in words[2:] if "=" in word)
            servers.append(Upstream(
                match[1].strip("[]"), int(match[2] or 80), int(settings.get("weight", 1)), int(settings.get("max_conns", 0)),
                not {"down", "backup"} & set(words[2:]),
            ))
        if not servers:
            raise Lost("address", name)
        if not any(server.enabled for server in servers):
            servers = [replace(server, enabled=True) for server in servers]
        options["name"] = name
        return tuple(servers), options

    def _target(self, site: Site, address: str, path: str, change: str, scopes: list[list], values: dict) -> Target:
        for ending in ("$request_uri", "$uri$is_args$args"):
            address = address.removesuffix(ending)
        match = re.fullmatch(r"(https?)://(\[[^\]]+\]|[^:/$\s]+)(?::(\d+))?(/[^$]*)?", address)
        if not match:
            raise Lost("socket" if "unix:" in address else "address", address)
        tls = match[1] == "https"
        servers, options = self._servers(match[2], match[3], tls)
        target = Target(servers, tls=tls, **options)
        last = lambda name: self._last(name, scopes)  # noqa: E731
        if tls:
            verify = last("proxy_ssl_verify")[-1:] == [["on"]]
            name = (last("proxy_ssl_name") or [[""]])[-1][0]
            name = "" if "$" in name else name
            asked = last("proxy_ssl_server_name")[-1:] == [["on"]]
            known = match[2] if re.search(r"[a-z]", match[2]) and "." in match[2] else ""
            target = replace(target, tls_name=name or (known if asked or verify else ""), verify=verify and bool(name or known))
        lines: list[str] = []
        own_host = False
        forward = False
        for words in last("proxy_set_header"):
            if len(words) != 2:
                continue
            name, value = words[0], self._known(words[1], values)
            if name.lower() == "host":
                own_host = True
                if value.startswith(("$host", "$http_host", "$server_name")):
                    continue
                if value != "$proxy_host" and "$" not in value:
                    lines.append(f"http-request set-header Host {literal(value)}")
                    continue
                own_host = value != "$proxy_host"
                continue
            forward = forward or name.lower().startswith(("x-forwarded-", "x-real-ip"))
            if KNOWN_HEADERS.fullmatch(name):
                continue
            if not value:
                lines.append(f"http-request del-header {name}")
                continue
            text = filled(value, SAMPLES)
            if text is None:
                site.say("changed", "header", name)
            else:
                lines.append(f"http-request set-header {name} {text}")
        outside = "." in match[2] and re.search(r"[a-z]", match[2])
        if not own_host and outside and match[2] not in self.upstreams:
            lines.append(f"http-request set-header Host {match[2]}")
        for words in last("proxy_hide_header"):
            lines.append(f"http-response del-header {words[0]}")
        for words in last("add_header"):
            if len(words) < 2 or words[0].lower() in {"alt-svc", "x-served-by"}:
                continue
            text = filled(self._known(words[1], values), {})
            if text is None:
                site.say("changed", "header", words[0])
            elif words[1]:
                how = "add" if words[0].lower() in {"set-cookie", "link", "vary"} else "set"
                lines.append(f"http-response {how}-header {words[0]} {text}")
        for words in last("proxy_read_timeout")[-1:]:
            if (seconds := duration(words[0])) and seconds != "60s":
                lines.append(f"timeout server {seconds}")
        uri = match[4]
        if change:
            before, after = change.split("\0")
            lines.append(new_beginning(before, after))
        elif uri and path and uri != path:
            lines.append(new_beginning(path, uri))
        target = with_lines(replace(target, forward=forward), *dict.fromkeys(lines))
        return self._access(site, target, scopes)

    def _access(self, site: Site, target: Target, scopes: list[list]) -> Target:
        """Whoever could not enter before must not be able to enter afterwards."""
        last = lambda name: self._last(name, scopes)  # noqa: E731
        if any(words != ["off"] for words in last("auth_basic")[-1:]):
            target = replace(target, closed="password")
        if any(words != ["off"] for words in last("auth_request")[-1:]) or any(
            words[0].startswith("access_by_lua") for nodes in scopes[:2] for words, _inside in nodes
        ):
            target = replace(target, closed="sign_in")
        if any(words and words[0] in {"on", "optional"} for words in last("ssl_verify_client")[-1:]):
            target = replace(target, closed="client_certificate")
        for nodes in scopes:
            rules = [(words[0], words[1]) for words, _inside in nodes if words[0] in {"allow", "deny"} and len(words) == 2]
            if not rules:
                continue
            if last("satisfy")[-1:] == [["any"]]:
                return replace(target, closed=target.closed or "networks")
            if rules[-1] == ("deny", "all") and all(kind == "allow" for kind, _value in rules[:-1]):
                networks = tuple(value for _kind, value in rules[:-1])
                if not networks or "all" in networks or any(value == "unix:" for value in networks):
                    return target if "all" in networks else replace(target, closed="networks")
                return replace(target, networks=networks)
            refused = [value for kind, value in rules if kind == "deny"]
            if all(kind == "deny" for kind, _value in rules) or rules[-1] == ("allow", "all") and all(
                kind == "deny" for kind, _value in rules[:-1]
            ):
                if refused:
                    # For the whole name: better too strict than open.
                    site.answers.append(Answer("http-request deny", f"src {' '.join(refused)}"))
                return target
            if not refused:
                return target
            return replace(target, closed="networks")
        return target

    # --- TCP and UDP ---

    def _stream(self, server: list, stream: list) -> None:
        passes = every(server, "proxy_pass")
        listens: dict[tuple[int, bool], Listen] = {}
        troubles = []
        for words in every(server, "listen"):
            place = listen(words) if words else None
            if not place:
                continue
            entry, flags = place
            if flags & {"ssl", "proxy_protocol"}:
                troubles.append(Trouble("lost", "stream_tls", str(entry.port)))
            listens.setdefault((entry.port, "udp" in flags), entry)
        if not passes or not listens:
            return
        for (_port, udp), entry in listens.items():
            result = Stream(entry, udp, troubles=list(troubles))
            try:
                if not troubles:
                    self._stream_targets(result, passes[-1][0], [server, stream])
            except Lost as exc:
                result.troubles.append(exc.trouble)
            self.found.streams.append(result)

    def _stream_targets(self, result: Stream, address: str, scopes: list[list]) -> None:
        def target(text: str) -> Target:
            match = re.fullmatch(r"(\[[^\]]+\]|[^:$\s]+)(?::(\d+))?", text)
            if not match or not (match[2] or match[1] in self.upstreams):
                raise Lost("address", text)
            servers, options = self._servers(match[1], match[2], False)
            if any(words == ["on"] for words in self._last("proxy_ssl", scopes)[-1:]):
                raise Lost("stream_tls", str(result.listen.port))
            if any(words == ["on"] for words in self._last("proxy_protocol", scopes)[-1:]):
                raise Lost("proxy_protocol", str(result.listen.port))
            return Target(servers, **options)

        address = self._known(address, {})
        if not address.startswith("$"):
            result.default = target(address)
            return
        source, entries = self.maps.get(address.lstrip("$"), ("", []))
        if source != "$ssl_preread_server_name":
            raise Lost("address", address)
        for entry in entries:
            if len(entry) != 2 or entry[0] == "hostnames":
                continue
            name, value = entry
            if name == "default":
                result.default = target(value)
            elif name.startswith("~"):
                result.troubles.append(Trouble("lost", "name_pattern", name))
            else:
                result.names.append((name.lower(), target(value)))


def read(server: dict) -> Found:
    return Reader(server).read()
