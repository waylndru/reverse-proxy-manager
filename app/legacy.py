"""Takes over what version 3 and older left behind under the former name.

Nothing else in the project knows that name. The installer calls this file while it
moves an installation, and restoring an encrypted copy calls it for a copy made back
then. It only needs the standard library and runs before the new environment exists.

    python3 legacy.py data DIRECTORY           the copied data directory
    python3 legacy.py servers DATA FILE...     configurations of the web servers
    python3 legacy.py settings FILE...         settings of the service and of Certbot
"""

import hashlib
import json
import os
import re
import sqlite3
import sys
from pathlib import Path

NAME, NEW_NAME = "haproxy-manager", "reverse-proxy-manager"
DATABASE, NEW_DATABASE = "haproxy_manager.db", "reverse_proxy_manager.db"
COPY_NAME = rf"{NAME}-\d{{8}}-\d{{6}}\.tar\.gz\.enc"
EVENTS = re.compile(r"\bhaproxy_(down|up)\b")
# Only what the generators wrote. A site may well be called "hpm" by its owner.
PLACES = [
    (re.compile(rf"(/opt|/etc/letsencrypt|/var/backups)/{NAME}(?=/)"), rf"\1/{NEW_NAME}"),
    (re.compile(rf"/run/haproxy/{NAME}\.sock"), f"/run/haproxy/{NEW_NAME}.sock"),
    (re.compile(rf"(/renewal-hooks/deploy/){NAME}\b"), rf"\1{NEW_NAME}"),
    (re.compile(rf"\bgroup {NAME}(?= level\b)"), f"group {NEW_NAME}"),
]
GENERATED = [
    *PLACES,
    (re.compile(
        r"(?<![A-Za-z0-9-])hpm_(?=(?:pt_(?:tls|acme)(?:_host)?_\d|pt_\d|terminated_\d|tls_terminate_\d|rdp_(?:to_)?\d"
        r"|users_\d|rate_\d|gate_\d|net_\d|to_\d|part\d|v\d|\d|(?:pass|ok|until|session|user|open|odd|blocked"
        r"|revoked|portal|tcp|service|servers|dollar|be|fe|sign_in|connection|cookie|before|after|host|authority)\b))"
    ), "rpm_"),
    (re.compile(r"(?<=x_)hpm_(?=location\b)"), "rpm_"),
    (re.compile(r"\bX-Hpm-(?=(?:Service|Redirect|Host|Uri|Method|Location)\b)"), "X-Rpm-"),
    (re.compile(r"(?<=/\.)hpm-(?=(?:auth|none|page-\d))"), "rpm-"),
    (re.compile(r"(?<=# )hpm:"), "rpm:"),
    (re.compile(r"(?<=nohostname,tag=)hpm\b"), "rpm"),
    (re.compile(r"(?<=nohostname,tag=rpm )hpm(?=;)"), "rpm"),
    (re.compile(r"(?<=log_format )hpm(?= escape)"), "rpm"),
    (re.compile(r"(?<=ssl_session_cache shared:)hpm(?=:)"), "rpm"),
    (re.compile(r'^(   )"hpm"(?=: \{$)', re.MULTILINE), r'\1"rpm"'),
    (re.compile(r"\bcheck\.hpm\.internal\b"), "check.rpm.internal"),
]
# These hold passwords, tokens, digests and people, never a name of ours.
UNTOUCHED = re.compile(r"password|passphrase|secret|token|hash|digest|csrf|username|users|display_name")


def renamed(text: str, rules: list = GENERATED) -> str:
    for pattern, replacement in rules:
        text = pattern.sub(replacement, text)
    return text


def _text(content: bytes) -> str:
    # A comment in a file written by hand may be in any encoding.
    return content.decode("utf-8", "surrogateescape")


def _bytes(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def _digest(text: str) -> str:
    return hashlib.sha256(_bytes(text)).hexdigest()


def _write(path: Path, text: str) -> None:
    """Replace the content, keep the owner, the mode and the time."""
    info = path.stat()
    temporary = path.with_name(f".{path.name}.renamed")
    temporary.unlink(missing_ok=True)
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(_bytes(text))
    if os.geteuid() == 0:
        os.chown(temporary, info.st_uid, info.st_gid)
    temporary.chmod(info.st_mode & 0o777)
    os.utime(temporary, ns=(info.st_atime_ns, info.st_mtime_ns))
    temporary.replace(path)


def _strings(value: object, change) -> object:
    if isinstance(value, dict):
        return {
            key: item if UNTOUCHED.search(str(key)) else _strings(item, change) for key, item in value.items()
        }
    if isinstance(value, list):
        return [_strings(item, change) for item in value]
    return change(value) if isinstance(value, str) else value


def _database(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.create_function(
        "renamed", 1, lambda value: EVENTS.sub(r"proxy_\1", renamed(value)), deterministic=True,
    )
    with connection:
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        for (table,) in tables:
            for column in connection.execute(f'PRAGMA table_info("{table}")').fetchall():
                name = column[1]
                if UNTOUCHED.search(name):
                    continue
                # The names of settings tell which of the values are secrets.
                where = f"typeof(\"{name}\") = 'text' AND renamed(\"{name}\") <> \"{name}\""
                if table in {"app_settings", "global_config"} and name == "value":
                    where += " AND NOT (" + " OR ".join(
                        f"key LIKE '%{word}%'" for word in UNTOUCHED.pattern.split("|")
                    ) + ")"
                connection.execute(f'UPDATE "{table}" SET "{name}" = renamed("{name}") WHERE {where}')
    # Without the journal beside it the file is complete on its own.
    connection.execute("PRAGMA journal_mode = DELETE")
    connection.close()


def _certificate_lists(data: Path) -> dict[str, str]:
    """The lists carry the digest of their content in the name."""
    names = {}
    for path in sorted((data / "certs" / "crt-lists").glob("*.txt")):
        old = path.read_text(encoding="utf-8")
        new = renamed(old)
        if new == old:
            continue
        _write(path, new)
        match = re.fullmatch(r"((?:set|frontend)-\d+)-[a-f0-9]{16}\.txt", path.name)
        if match:
            target = path.with_name(f"{match[1]}-{_digest(new)[:16]}.txt")
            path.replace(target)
            names[path.name] = target.name
    if names:
        (data / "crt-lists.json").write_text(json.dumps(names), encoding="utf-8")
    return names


def _configuration(text: str, lists: dict[str, str]) -> str:
    text = renamed(text)
    for old, new in lists.items():
        text = text.replace(f"/crt-lists/{old}", f"/crt-lists/{new}")
    return text


def _state(path: Path, digests: dict[str, str], lists: dict[str, str]) -> None:
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return
    state = _strings(state, lambda value: _configuration(value, lists))
    if isinstance(state, dict) and state.get("config_sha256") in digests:
        state["config_sha256"] = digests[state["config_sha256"]]
    _write(path, json.dumps(state, ensure_ascii=False, separators=(",", ":")))


def convert_data(data: Path) -> None:
    if (data / DATABASE).exists():
        # Also takes in what a stopped service left in the journal.
        _database(data / DATABASE)
        (data / DATABASE).replace(data / NEW_DATABASE)
        for suffix in ("-wal", "-shm", "-journal"):
            (data / f"{DATABASE}{suffix}").unlink(missing_ok=True)
    if (data / "metrics.db").exists():
        _database(data / "metrics.db")
    lists = _certificate_lists(data)
    digests = {}
    for path in sorted((data / "backups").glob("*_*")):
        if path.is_file() and path.suffix in {".cfg", ".conf", ".json"} and not path.name.endswith(".state.json"):
            old = _text(path.read_bytes())
            new = _configuration(old, lists)
            digests[_digest(old)] = _digest(new)
            if new != old:
                _write(path, new)
    for path in sorted((data / "backups").glob("*.state.json")):
        _state(path, digests, lists)
    if (data / "applied" / "state.json").is_file():
        _state(data / "applied" / "state.json", digests, lists)
    # An empty folder of the very first versions.
    if (data / "haproxy").is_dir() and not any((data / "haproxy").iterdir()):
        (data / "haproxy").rmdir()


def convert_servers(data: Path, files: list[Path]) -> None:
    """The running configurations, so that nothing waits to be applied afterwards."""
    listed = data / "crt-lists.json"
    lists = json.loads(listed.read_text(encoding="utf-8")) if listed.is_file() else {}
    digests = {}
    for path in files:
        old = _text(path.read_bytes())
        new = _configuration(old, lists)
        digests[_digest(old)] = _digest(new)
        if new != old:
            _write(path, new)
    if (data / "applied" / "state.json").is_file():
        _state(data / "applied" / "state.json", digests, lists)
    listed.unlink(missing_ok=True)


def convert_copy(files: dict[str, bytes]) -> dict[str, bytes]:
    """The files of an unpacked encrypted copy; one made today is returned as it is."""
    if f"data/{DATABASE}" not in files:
        return files
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.write_bytes(content)
        convert_data(root / "data")
        convert_servers(root / "data", [path for path in root.iterdir() if path.is_file()])
        return {
            str(path.relative_to(root)): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()
        }


def convert_settings(files: list[Path]) -> None:
    for path in files:
        old = _text(path.read_bytes())
        # The second kind of line belongs to units of systemd.
        new = re.sub(r"\bHPM_(?=[A-Z_]+=)", "RPM_", renamed(old, PLACES))
        new = re.sub(rf"(?m)^((?:User|Group)=|EnvironmentFile=-?/etc/default/){NAME}$", rf"\1{NEW_NAME}", new)
        if new != old:
            _write(path, new)


if __name__ == "__main__":
    command, *arguments = sys.argv[1:]
    paths = [Path(item) for item in arguments]
    if command == "data":
        convert_data(paths[0])
    elif command == "servers":
        convert_servers(paths[0], paths[1:])
    elif command == "settings":
        convert_settings(paths)
    else:
        sys.exit(__doc__)
