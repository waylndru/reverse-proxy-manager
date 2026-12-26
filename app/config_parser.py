"""Import of an existing haproxy.cfg into the manager's model.

The model covers only part of the HAProxy language. Whatever it cannot express
exactly is kept verbatim in the "Extra Config" of the same proxy, and anything
that really has to be left out is reported in ``warnings``.
"""

import re
from pathlib import Path

from . import legacy, models, passes, protection, schemas
from .engines.haproxy import TLS_DEFAULTS, companion_config
from .topology import RDP_TIMEOUT


UNSUPPORTED_TOP_LEVEL_SECTIONS = {
    "resolvers", "peers", "userlist", "mailers", "program", "ring", "cache",
    "http-errors", "crt-store", "acme", "traces", "log-forward", "log-profile",
    "fcgi-app",
}
MANAGED_GLOBAL = {
    "daemon", "log /dev/log local0", "log /dev/log local1 notice",
    "chroot /var/lib/haproxy", "user haproxy", "group haproxy",
    "stats timeout 30s",
    "stats socket /run/haproxy/admin.sock mode 660 level admin",
    "stats socket /run/haproxy/reverse-proxy-manager.sock mode 660 group reverse-proxy-manager level user",
    "log 127.0.0.1:8403 len 4096 format raw local0",
}
# Replaced by the managed equivalents above; importing them is not possible.
UNMANAGEABLE_GLOBAL = ("stats socket", "stats timeout", "chroot ", "user ", "group ", "uid ", "gid ", "pidfile ")
BALANCE_ALGORITHMS = {"roundrobin", "leastconn", "source", "uri", "first", "random"}
SYSTEM_CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
REDIRECT_RE = re.compile(
    r"^(?:http-request )?redirect scheme https(?: code 301)?"
    r"(?: (?:unless \{ ssl_fc \}|if !\{ ssl_fc \})(?: (?:\|\||or) is_acme)?| unless is_acme)?$"
)
SNI_INSPECTION = {
    "tcp-request inspect-delay 5s",
    "tcp-request content accept if { req_ssl_hello_type 1 }",
    "tcp-request content accept if { req.ssl_hello_type 1 }",
}
LISTEN_BACKEND_LINES = (
    "balance ", "server ", "server-template ", "default-server ", "cookie ",
    "option httpchk", "option tcp-check", "option redispatch", "option ssl-hello-chk",
    "option mysql-check", "option pgsql-check", "option redis-check", "option smtpchk",
    "option ldap-check", "option spop-check", "option allbackups", "option srvtcpka",
    "option log-health-checks", "option persist", "option prefer-last-server", "option independent-streams",
    "http-check ", "tcp-check ", "stick ", "stick-table ", "hash-type ", "retries ",
    "timeout connect ", "timeout server ", "timeout queue ", "timeout check ", "timeout tunnel ",
    "fullconn ", "http-reuse ", "source ",
)
RULE_FETCHES = {
    "req.ssl_sni": "sni",
    "req_ssl_sni": "sni",
    "ssl_fc_sni": "sni",
    "hdr(host)": "host",
    "hdr(host),host_only": "host",
    "req.hdr(host)": "host",
    "path_beg": "path_prefix",
    "path": "path",
}


# Sections written by the manager; anything else that begins with "rpm_" belongs to the owner.
GENERATED_SECTION = re.compile(
    r"rpm_(?:(?:pt_tls|pt_acme|terminated|tls_terminate|rdp|rdp_to)_\d+|blocked|revoked|portal)"
)
# Where a directive names another section: as a service, or as the owner of a stick table.
NAMES_SERVICE = (
    r"^(?:use_backend|default_backend) |\btrack |\b(?:nbsrv|connslots|queue|avg_queue|(?:be|srv)_\w+)\((?:[^()]*,)?"
)
NAMES_TABLE = r"\btable |\b(?:in_table|(?:table|src|sc\d?)_\w+)\((?:[^()]*,)?"
# Counters of the section's own stick table.
OWN_TABLE = re.compile(r"\btrack-sc\d+ (?!.*\btable )|\bsrc_\w+(?!\w|\([^)])")

# Added to every service that RDP entries lead to.
COMPUTER_LINES = {"option srvtcpka", f"timeout tunnel {RDP_TIMEOUT}"}


def parse_haproxy_config(text: str) -> dict:
    warnings: list[str] = []
    result = {
        "global": {},
        "defaults": {},
        "frontends": [],
        "backends": [],
        "warnings": warnings,
    }
    # A file saved long ago may still carry the names of that time.
    sections = _split_sections(legacy.renamed(text))
    terminated = {
        name.removeprefix("rpm_terminated_"): lines
        for kind, name, lines in sections
        if kind == "frontend" and name.startswith("rpm_terminated_")
    }

    default_mode = "tcp"
    default_maxconn = 0
    inherited = [
        line for kind, _name, lines in sections if kind == "defaults"
        for line in lines if line.startswith(("balance ", "default-server "))
    ]
    if sum(kind == "defaults" for kind, _name, _lines in sections) > 1:
        warnings.append("Several 'defaults' sections were merged; the last value of a setting wins")
    for kind, name, lines in sections:
        if kind == "global":
            result["global"].update(_parse_global(lines, warnings))
        elif kind == "defaults":
            defaults, mode = _parse_defaults(lines)
            result["defaults"].update(defaults)
            default_mode = mode or default_mode
            for line in lines:
                if re.fullmatch(r"maxconn \d+", line):
                    default_maxconn = int(line.split()[1])
    # Without a limit of its own an entry point may use up the one of the whole server.
    default_maxconn = default_maxconn or int(
        result["global"].get("global_maxconn") or models.DEFAULT_SETTINGS["global_maxconn"]
    )

    ports = re.findall(r"(?m)^\s*listen (?:\S*:)?(\d+) udp\b", companion_config(legacy.renamed(text)))
    if ports:
        warnings.append(
            f"UDP entry points and their services are not imported (ports {', '.join(dict.fromkeys(ports))}); "
            "create them again or restore a backup instead"
        )

    computers = {
        line.split()[1] for kind, name, lines in sections if kind == "frontend" and name.startswith("rpm_rdp_")
        for line in lines if line.startswith(("use_backend ", "default_backend "))
    }
    if any(name.startswith("rpm_pt_") for _kind, name, _lines in sections):
        warnings.append(
            "TLS passthrough routes generated by Reverse Proxy Manager are not imported; "
            "recreate them on the Passthrough page or restore a backup instead"
        )
    listens = []
    for kind, name, lines in sections:
        if kind in {"frontend", "backend", "listen"} and not re.fullmatch(r"\S+", name):
            raise ValueError(f"Unsupported section header: {kind} {name}".rstrip())
        if GENERATED_SECTION.fullmatch(name):
            continue
        if kind == "frontend":
            if name == "stats" and any(line.startswith("stats ") for line in lines):
                warnings.append("Frontend 'stats' was not imported: it is managed on the Settings page")
                continue
            lines = _merge_terminated(lines, terminated)
            # Generated again for every configuration, so not worth keeping.
            lines = [
                line for line in lines
                if line not in {protection.BLOCKED_CONNECTION, protection.BLOCKED_REQUEST}
                and not line.startswith(protection.MISDIRECTED)
                and not line.startswith(f"use_backend {protection.PORTAL_BACKEND} ")
            ]
            inner = _computers(lines, sections)
            entries = _parse_frontend(name, inner or lines, default_mode, default_maxconn, warnings)
            for entry in entries if inner else ():
                entry["rdp"] = True
            result["frontends"].extend(entries)
        elif kind == "backend":
            if name == "acme_challenge" and any("127.0.0.1:8402" in line for line in lines):
                continue
            if name in computers:
                lines = [line for line in lines if line not in COMPUTER_LINES]
            result["backends"].append(_parse_backend(name, lines, default_mode, warnings, inherited))
        elif kind == "listen":
            frontends, backend = _parse_listen(name, lines, default_mode, default_maxconn, warnings, inherited)
            result["frontends"].extend(frontends)
            if backend:
                result["backends"].append(backend)
            listens.append((name, frontends, backend))
    for name, frontends, backend in listens:
        if backend:
            rename_service(result, name, backend["name"], NAMES_SERVICE)
        for item in [*frontends, *([backend] if backend else [])]:
            if re.search(r"(?m)^stick-table ", item["extra_config"]):
                rename_service(result, name, item["name"], NAMES_TABLE)
                break

    known = {backend["name"] for backend in result["backends"]}
    for frontend in result["frontends"]:
        used = {rule["backend_name"] for rule in frontend["routing_rules"]}
        used.add(frontend["default_backend_name"])
        for missing in sorted(used - known - {None}):
            warnings.append(
                f"Frontend '{frontend['name']}' refers to backend '{missing}', "
                "which is not part of this configuration"
            )
    return result


def rename_service(parsed: dict, old: str, new: str, places: str = f"{NAMES_SERVICE}|{NAMES_TABLE}") -> None:
    """Let everything that names this section follow it to its new name."""
    pattern = re.compile(rf"({places}){re.escape(old)}(?=[\s/),]|$)", re.MULTILINE)
    for item in [*parsed["frontends"], *parsed["backends"]]:
        item["extra_config"] = pattern.sub(lambda match: match[1] + new, item["extra_config"])
    if places == NAMES_TABLE:
        return
    for item in parsed["frontends"]:
        for owner in (item, *item["routing_rules"]):
            for key in ("backend_name", "default_backend_name"):
                if owner.get(key) == old:
                    owner[key] = new


def _strip_comment(line: str) -> str:
    quote = ""
    index = 0
    while index < len(line):
        char = line[index]
        if char == "\\" and quote != "'":
            index += 1
        elif quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#":
            return line[:index]
        index += 1
    return line


def _split_sections(text: str) -> list[tuple[str, str, list[str]]]:
    sections = []
    current_lines = None
    skipping = False
    for raw_line in text.split("\n"):
        line = _strip_comment(raw_line).strip()
        if not line:
            continue
        if line.startswith("userlist rpm_users_"):
            # Written by the manager for protected services; see _parse_backend.
            skipping = True
            continue
        if skipping and line.startswith("user "):
            continue
        skipping = False
        keyword, rest = [*line.split(None, 1), ""][:2]
        if keyword in {"global", "defaults", "frontend", "backend", "listen"}:
            current_lines = []
            sections.append((keyword, rest.strip(), current_lines))
        elif keyword in UNSUPPORTED_TOP_LEVEL_SECTIONS and (
            not raw_line[0].isspace() or keyword not in {"cache", "http-errors"}
        ):
            raise ValueError(f"Unsupported top-level section: {keyword}")
        elif current_lines is None:
            raise ValueError(f"Directive outside of a section: {line}")
        else:
            # Quoted arguments keep their spacing.
            if '"' not in line and "'" not in line and "\\" not in line:
                line = " ".join(line.split())
            else:
                line = f"{keyword} {rest}".rstrip()
            current_lines.append(line)
    return sections


def _duration(value: str) -> str:
    """HAProxy reads a bare number as milliseconds; the model needs a unit."""
    return f"{value}ms" if value.isdigit() else value


def _parse_global(lines: list[str], warnings: list[str]) -> dict:
    values = {}
    extra = []
    for line in lines:
        if re.fullmatch(r"maxconn \d+", line):
            values["global_maxconn"] = line.split()[1]
        elif line in MANAGED_GLOBAL or line in TLS_DEFAULTS or line == "limited-quic":
            continue
        elif line.startswith(UNMANAGEABLE_GLOBAL):
            warnings.append(f"global: '{line}' is managed by Reverse Proxy Manager and was not imported")
        else:
            extra.append(line)
    if extra:
        values["global_extra"] = "\n".join(extra)
    return values


def _parse_defaults(lines: list[str]) -> tuple[dict, str | None]:
    values = {}
    extra = []
    mode = None
    for line in lines:
        timeout = re.fullmatch(r"timeout (connect|client|server|tunnel) (\S+)", line)
        if timeout:
            values[f"timeout_{timeout[1]}"] = _duration(timeout[2])
        elif line.startswith("mode "):
            mode = line.split()[1]
        elif line in {"log global", "option dontlognull"} or re.fullmatch(
            r"errorfile (\d{3}) /etc/haproxy/errors/\1\.http", line
        ):
            continue
        else:
            extra.append(line)
    if extra:
        values["defaults_extra"] = "\n".join(extra)
    return values, mode


def _computers(lines: list[str], sections: list) -> list[str]:
    """Rules of an RDP entry stand in the listener behind the dispatcher; bring them back."""
    marker = next(filter(None, (re.fullmatch(r"default_backend rpm_rdp_to_(\d+)", line) for line in lines)), None)
    if not marker:
        return []
    inner = next((rest for kind, name, rest in sections if (kind, name) == ("frontend", f"rpm_rdp_{marker[1]}")), [])
    rules = [line.replace("{ so_name ", "{ req.ssl_sni -i ") for line in inner if line.startswith("use_backend ")]
    rules += [line for line in inner if line.startswith("default_backend ")]
    return [line for line in lines if line not in {marker[0], "option clitcpka"}] + rules


def _merge_terminated(lines: list[str], terminated: dict[str, list[str]]) -> list[str]:
    """Undo the dispatcher/terminator split generated for passthrough routes."""
    for line in lines:
        match = re.fullmatch(r"default_backend rpm_tls_terminate_(\d+)", line)
        if match and match[1] in terminated:
            address = next(item.split()[1] for item in lines if item.startswith("bind ") and "quic" not in item)
            return [
                " ".join(["bind", address, *(word for word in item.split()[2:] if word != "accept-proxy")])
                if item.startswith("bind ") and "@" not in item.split()[1]
                else item
                for item in terminated[match[1]]
            ]
    return lines


def _accepted(check, value: str) -> bool:
    try:
        return bool(check(value))
    except ValueError:
        return False


def _parse_bind(line: str, name: str, warnings: list[str]) -> list[dict]:
    words = line.split()
    addresses = words[1] if len(words) > 1 else ""
    options = {
        "ssl_enabled": False,
        "ssl_crt_list": False,
        "ssl_strict_sni": False,
        "ssl_cert_path": None,
    }
    index = 2
    while index < len(words):
        word = words[index]
        value = words[index + 1] if index + 1 < len(words) else ""
        if word == "ssl":
            options["ssl_enabled"] = True
        elif word == "strict-sni":
            options["ssl_strict_sni"] = True
        elif word in {"crt", "crt-list"}:
            if options["ssl_cert_path"]:
                warnings.append(f"Frontend '{name}': additional certificate '{value}' was not imported")
            else:
                options["ssl_cert_path"] = value
                options["ssl_crt_list"] = word == "crt-list"
            index += 1
        elif word == "alpn":
            if value != "h2,http/1.1":
                warnings.append(f"Frontend '{name}': bind option 'alpn {value}' was not imported")
            index += 1
        else:
            warnings.append(f"Frontend '{name}': bind option '{word}' was not imported")
        index += 1

    binds = []
    for address in addresses.split(","):
        host, _separator, port = address.rpartition(":")
        if not port.isdigit() or "@" in host or host.startswith("/") or not _accepted(
            schemas._bind_address, host or "*"
        ):
            warnings.append(f"Frontend '{name}': unsupported bind address '{address}' was not imported")
            continue
        binds.append({"bind_address": host or "*", "bind_port": int(port), **options})
    return binds


def _acl_to_rules(expression: str, backend_name: str, ssl_enabled: bool) -> list[dict]:
    """Rules equivalent to one ACL expression, or [] when there are none."""
    words = expression.split()
    rule_type = RULE_FETCHES.get(words[0]) if words else None
    if rule_type is None:
        return []
    if rule_type == "sni" and ssl_enabled != (words[0] == "ssl_fc_sni"):
        return []
    values = words[1:]
    any_case = values[:1] == ["-i"]
    while values and values[0] == "-i":
        values = values[1:]
    if not values or any(value.startswith("-") or re.search(r"[\"'\\]", value) for value in values):
        return []
    path = rule_type in {"path", "path_prefix"}
    if not path and any(":" in value for value in values):
        return []  # rules compare the name without the port
    return [
        {"rule_type": rule_type, "match_value": value, "backend_name": backend_name,
         "exact": path and not any_case and value.lower() != value.upper()}
        for value in values
    ]


def _condition_to_rules(
    condition: str,
    backend_name: str,
    acls: dict[str, list[str]],
    ssl_enabled: bool,
) -> tuple[list[dict], set[str]]:
    """Convert "a", "{ expr }" and "a || b"; anything else yields no rules."""
    rules: list[dict] = []
    names: set[str] = set()
    for part in re.split(r"\s(?:\|\||or)\s", condition):
        part = part.strip()
        inline = re.fullmatch(r"\{ ([^{}]+) \}", part)
        if inline:
            expressions = [inline[1]]
        elif part in acls:
            expressions = acls[part]
            names.add(part)
        else:
            return [], set()
        for expression in expressions:
            converted = _acl_to_rules(expression, backend_name, ssl_enabled)
            if not converted:
                return [], set()
            rules.extend(converted)
    return rules, names


def _parse_frontend(
    name: str,
    lines: list[str],
    default_mode: str,
    default_maxconn: int,
    warnings: list[str],
) -> list[dict]:
    mode = default_mode
    maxconn = default_maxconn
    default_backend = None
    binds: list[dict] = []
    quic_ports: set[int] = set()
    acls: dict[str, list[str]] = {}
    for line in lines:
        if match := re.fullmatch(r"bind quic[46]@\S*:(\d+) ssl .*", line):
            quic_ports.add(int(match[1]))
        elif line.startswith("bind "):
            binds.extend(_parse_bind(line, name, warnings))
        elif line.startswith("mode "):
            mode = line.split()[1]
        elif re.fullmatch(r"maxconn \d+", line):
            maxconn = int(line.split()[1])
        elif re.fullmatch(r"default_backend \S+", line):
            default_backend = line.split()[1]
        elif line.startswith("acl ") and len(line.split(None, 2)) == 3:
            _keyword, acl_name, expression = line.split(None, 2)
            # Path rules of the manager compare a cleaned path.
            own = re.fullmatch(rf"{re.escape(protection.CLEAN_PATH)} -m (str|beg) (.+)", expression)
            if own:
                expression = f"{'path' if own[1] == 'str' else 'path_beg'} {own[2]}"
            acls.setdefault(acl_name, []).append(expression)
    if not binds:
        warnings.append(f"Frontend '{name}' has no supported bind address and was not imported")
        return []
    ssl_enabled = binds[0]["ssl_enabled"]

    rules: list[dict] = []
    kept: list[str] = []
    exact_paths: list[str] = []
    http_to_https = False
    keep_order = False
    for line in lines:
        if line.startswith(("bind ", "mode ", "maxconn ", "default_backend ", "acl ")):
            continue
        if line.startswith("http-request ") and (
            "(txn.rpm_path)" in line or line == f"http-request deny deny_status 414 if {{ path -m len gt {protection.LONGEST_PATH} }}"
        ):
            continue
        if line.startswith("use_backend "):
            match = re.fullmatch(r"use_backend (\S+) if (.+)", line)
            if match and (
                match[1].startswith("rpm_pt_") or (match[1], match[2]) == ("acme_challenge", "is_acme")
            ):
                continue
            converted = []
            if match and not keep_order:
                converted, _names = _condition_to_rules(match[2], match[1], acls, ssl_enabled)
            if converted:
                for rule in converted:
                    if rule.pop("exact"):
                        exact_paths.append(rule["match_value"])
                    if rule not in rules:
                        rules.append(rule)
            else:
                # Rules precede Extra Config, so everything after the first
                # inexpressible rule stays with it to preserve the order.
                keep_order = True
                kept.append(line)
        elif (
            REDIRECT_RE.fullmatch(line)
            and mode == "http"
            and not any(item.startswith(("http-request ", "redirect ")) for item in kept)
            and (not ssl_enabled or "ssl_fc" in line)
        ):
            http_to_https = not ssl_enabled
        elif line in {
            "capture request header Host len 100", "capture request header User-Agent len 160",
            "option idle-close-on-response",
        }:
            continue
        elif quic_ports and re.match(r"http-(after-)?response set-header alt-svc ", line, re.IGNORECASE):
            continue
        elif line == ("option httplog" if mode == "http" else "option tcplog"):
            continue
        else:
            kept.append(line)

    if mode == "tcp" and not ssl_enabled and any(rule["rule_type"] == "sni" for rule in rules):
        kept = [line for line in kept if line not in SNI_INSPECTION]
    if keep_order:
        warnings.append(
            f"Frontend '{name}': some use_backend rules cannot be shown as routing rules "
            "and were kept in Extra Config"
        )
    if exact_paths:
        warnings.append(
            f"Frontend '{name}': upper and lower case no longer differ in these paths: "
            + ", ".join(dict.fromkeys(exact_paths))
        )
    referenced = {word.lstrip("!") for line in kept for word in line.split()}
    kept_acls = [
        f"acl {acl_name} {expression}"
        for acl_name, expressions in acls.items()
        if acl_name in referenced
        for expression in expressions
    ]

    frontends = []
    for index, bind in enumerate(binds):
        frontends.append({
            "name": name if index == 0 else f"{name}_{index + 1}",
            "mode": mode,
            "http_to_https": http_to_https and not bind["ssl_enabled"],
            "http3": bind["ssl_enabled"] and bind["bind_port"] in quic_ports,
            "maxconn": maxconn,
            "enabled": True,
            "default_backend_name": default_backend,
            "routing_rules": [dict(rule) for rule in rules],
            "extra_config": "\n".join(kept_acls + kept),
            **bind,
        })
    if len(binds) > 1:
        warnings.append(
            f"Frontend '{name}' has {len(binds)} bind addresses and was split into {len(binds)} frontends"
        )
        if len({bind["ssl_enabled"] for bind in binds}) > 1 and http_to_https is False:
            redirect = next((line for line in lines if REDIRECT_RE.fullmatch(line)), None)
            if redirect and redirect not in kept:
                for frontend in frontends:
                    frontend["http_to_https"] = not frontend["ssl_enabled"]
    if any(frontend["http_to_https"] for frontend in frontends) and not any(
        REDIRECT_RE.fullmatch(line) and " code 301" in line for line in lines
    ):
        warnings.append(
            f"Frontend '{name}': the redirect to HTTPS was temporary (302) and is permanent now (301), "
            "browsers will remember it"
        )
    return frontends


def _parse_backend(
    name: str, lines: list[str], default_mode: str, warnings: list[str], inherited: list[str] = (),
) -> dict:
    backend = {
        "name": name,
        "mode": default_mode,
        "balance": "roundrobin",
        "health_check": False,
        "health_check_interval": "2s",
        "health_check_uri": "/",
        "ssl_to_backend": False,
        "ssl_verify": False,
        "ssl_server_name": "",
        "sticky_sessions": False,
        "enabled": True,
        "servers": [],
        "extra_config": "",
    }
    for line in lines:
        if line.startswith("mode "):
            backend["mode"] = line.split()[1]
        elif line == "cookie SERVERID insert indirect nocache":
            backend["sticky_sessions"] = True
    if not any(line.startswith("balance ") for line in lines):
        # The generated section always has a "balance" of its own, so the inherited one has to come along.
        lines = [line for line in inherited if line.startswith("balance ")][-1:] + lines
    http = backend["mode"] == "http"
    backend["sticky_sessions"] = backend["sticky_sessions"] and http

    kept = []
    server_lines = []
    if any("http_auth(rpm_users_" in line for line in lines):
        warnings.append(
            f"Backend '{name}': password protection was not imported; set its users again"
        )
        lines = [
            line for line in lines
            if "http_auth(rpm_users_" not in line and line != "http-request del-header Authorization"
        ]
    if any("var(txn.rpm_ok)" in line for line in lines):
        warnings.append(
            f"Backend '{name}': the sign-in page was not imported; switch it on again under Access"
        )
        lines = [
            line for line in lines
            if "rpm_" not in line and line not in {
                "http-request del-header Remote-User", "http-request del-header ^(remote_user)$ -m reg",
                protection.CLAIMS_LINE,
            }
        ]
    lines = [
        line for line in lines
        if f"{passes.COOKIE}=" not in line
        and line != "http-request del-header Cookie if { req.hdr(cookie) -m len 0 }"
    ]
    for line in lines:
        words = line.split()
        if words[0] == "mode" or (backend["sticky_sessions"] and words[:2] == ["cookie", "SERVERID"]):
            continue
        if words[0] == "balance" and len(words) == 2 and words[1] in BALANCE_ALGORITHMS:
            backend["balance"] = words[1]
        elif http and words[:3] == ["option", "httpchk", "GET"] and re.fullmatch(
            r'/[^"\'\\]*|"/[^"\\$]*"', " ".join(words[3:])
        ) and len(words) == 4:
            backend["health_check"] = True
            backend["health_check_uri"] = words[3].strip('"')
        elif words[0] == "server":
            server_lines.append(line)
        else:
            kept.append(line)

    # What the servers get from "default-server" unless they say otherwise.
    usual = {"inter": "2s", "weight": None}
    for line in [*inherited, *kept]:
        words = line.split()
        if words[0] == "default-server":
            for word, value in zip(words[1:], words[2:]):
                if word == "inter":
                    usual["inter"] = _duration(value)
                elif word == "weight" and value.isdigit() and int(value) <= 256:
                    usual["weight"] = int(value)
    parsed = [(line, _parse_server(line, backend["sticky_sessions"], usual)) for line in server_lines]
    simple = [server for _line, server in parsed if server]
    intervals = [server["inter"] for server in simple if server["check"]]
    if intervals:
        backend["health_check_interval"] = intervals[0]
    names = [server["verify_name"] for server in simple if server["ssl"]]
    if names and names[0]:
        backend["ssl_verify"] = True
        backend["ssl_server_name"] = names[0]
    raw_servers = [
        line
        for line, server in parsed
        if server is None
        or (server["check"] and server["inter"] != backend["health_check_interval"])
        or (server["ssl"] and server["verify_name"] != backend["ssl_server_name"])
    ]
    if raw_servers and backend["balance"] == "first":
        raw_servers = server_lines  # this algorithm depends on the server order
    managed = [server for line, server in parsed if line not in raw_servers]
    # HAProxy's default weight is 1, the model's neutral value is 100.
    default_weight = (
        1 if raw_servers or any(server["weight"] is not None for server in managed) else 100
    )
    for server in managed:
        del server["inter"], server["verify_name"]
        if server["weight"] is None:
            server["weight"] = default_weight
        backend["servers"].append(server)
    if raw_servers:
        warnings.append(
            f"Backend '{name}': {len(raw_servers)} server(s) use options without a form field "
            "and were kept in Extra Config"
        )
    backend["ssl_to_backend"] = bool(backend["servers"]) and all(
        server["ssl"] for server in backend["servers"]
    )
    backend["extra_config"] = "\n".join(kept + raw_servers)
    return backend


def _parse_server(line: str, sticky: bool, usual: dict) -> dict | None:
    """Model of a server line, or None if an option cannot be represented."""
    words = line.split()
    if len(words) < 3 or '"' in line or "'" in line:
        return None
    address, _separator, port = words[2].rpartition(":")
    if not port.isdigit() or not address or "@" in address or address.startswith("/"):
        return None
    if not _accepted(schemas._address, address):
        return None
    server = {
        "name": words[1],
        "address": address,
        "port": int(port),
        "max_connections": 0,
        "check": False,
        "ssl": False,
        "enabled": True,
        "verify_name": "",
        **usual,
    }
    tls = {}
    cookie = None
    index = 3
    while index < len(words):
        word = words[index]
        if word in {"check", "ssl"}:
            server[word] = True
        elif word == "disabled":
            server["enabled"] = False
        elif index + 1 < len(words):
            value = words[index + 1]
            index += 1
            if word == "weight" and value.isdigit() and int(value) <= 256:
                server["weight"] = int(value)
            elif word == "maxconn" and value.isdigit():
                server["max_connections"] = int(value)
            elif word == "inter":
                server["inter"] = _duration(value)
            elif word == "cookie":
                cookie = value
            elif word in {"verify", "ca-file", "sni", "verifyhost", "check-sni"}:
                tls[word] = value
            else:
                return None
        else:
            return None
        index += 1
    if cookie != (server["name"] if sticky else None):
        return None
    if server["ssl"]:
        name = tls.get("verifyhost", "")
        if tls != {"verify": "none"}:
            if (
                not name
                or tls.get("verify") != "required"
                or tls.get("ca-file") not in {SYSTEM_CA_FILE, "@system-ca"}
                or tls.get("sni") != f"str({name})"
                or tls.get("check-sni", name) != name
            ):
                return None
            server["verify_name"] = name
    elif tls:
        return None
    return server


def _parse_listen(
    name: str,
    lines: list[str],
    default_mode: str,
    default_maxconn: int,
    warnings: list[str],
    inherited: list[str],
) -> tuple[list[dict], dict | None]:
    backend_name = f"bk_{name}"
    if not any(line.startswith("bind ") for line in lines):
        # Only reached from other sections, like a backend.
        return [], _parse_backend(backend_name, lines, default_mode, warnings, inherited)
    mode = [line for line in lines if line.startswith("mode ")]
    backend_lines = [line for line in lines if f"{line} ".startswith(LISTEN_BACKEND_LINES)]
    frontend_lines = [line for line in lines if line not in backend_lines]
    has_servers = any(line.startswith(("server ", "server-template ")) for line in backend_lines)
    table = [line for line in backend_lines if line.startswith("stick-table ")]
    if table and (not has_servers or any(OWN_TABLE.search(line) for line in frontend_lines)):
        # Counted where the requests arrive, so the table has to be there as well.
        frontend_lines = table + frontend_lines
        if not any(line.startswith("stick ") for line in backend_lines):
            backend_lines = [line for line in backend_lines if line not in table]
    if has_servers and not any(line.startswith("default_backend ") for line in lines):
        frontend_lines.append(f"default_backend {backend_name}")
    frontends = _parse_frontend(f"ft_{name}", frontend_lines, default_mode, default_maxconn, warnings)
    if not has_servers:
        if backend_lines:
            warnings.append(
                f"Section 'listen {name}' has no servers of its own, so this was not imported: {'; '.join(backend_lines)}"
            )
        return frontends, None
    return frontends, _parse_backend(backend_name, mode + backend_lines, default_mode, warnings, inherited)


def read_current_config() -> str:
    cfg_path = Path("/etc/haproxy/haproxy.cfg")
    if cfg_path.exists():
        return cfg_path.read_text()
    return ""
