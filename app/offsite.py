"""Encrypted nightly copies of the manager on another machine."""

import contextlib
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
import time
import zlib
from base64 import b64encode
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from sqlalchemy.orm import Session

from . import engines, journal, legacy, models, storage
from .database import SessionLocal

SETTINGS = {
    "offsite_kind": "", "offsite_url": "", "offsite_user": "", "offsite_password": "",
    "offsite_passphrase": "", "offsite_keep": "14", "offsite_hour": "3", "offsite_last": "{}",
}
SECRETS = ("offsite_password", "offsite_passphrase")
NAME_RE = re.compile(rf"reverse-proxy-manager-\d{{8}}-\d{{6}}\.tar\.gz\.enc|{legacy.COPY_NAME}")
CIPHER = ["-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-md", "sha256"]
FOLDERS = ("certs", "applied", "portal")
# Kept in a copy for reading only, by whichever server was in use.
CONFIG_NAMES = {"haproxy.cfg", "nginx.conf", "caddy.json"}
_lock = threading.Lock()


def load_settings(db: Session) -> dict[str, str]:
    rows = db.query(models.AppSetting).filter(models.AppSetting.key.in_(SETTINGS)).all()
    return SETTINGS | {row.key: row.value for row in rows}


def _archive() -> bytes:
    """Everything needed to bring this manager back on an empty server."""
    data = storage.DATA_DIR
    checksums = {}
    buffer = io.BytesIO()
    storage.TMP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    # What a killed process leaves there is removed at the next start.
    with tempfile.TemporaryDirectory(dir=storage.TMP_DIR) as directory:
        database = Path(directory) / "reverse_proxy_manager.db"
        source, target = sqlite3.connect(data / "reverse_proxy_manager.db"), sqlite3.connect(database)
        with target:
            source.backup(target)
            # Open sessions have no place in a copy that leaves the server.
            target.execute("DELETE FROM user_sessions")
            target.execute("DELETE FROM portal_sessions")
        source.close()
        target.close()
        files = [("data/reverse_proxy_manager.db", database)]
        for folder in FOLDERS:
            files += [
                (f"data/{path.relative_to(data)}", path)
                for path in sorted((data / folder).rglob("*")) if path.is_file() and not path.is_symlink()
            ]
        live = engines.config_path(engines.live())
        if live.is_file():
            files.append((live.name, live))
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            def add(name: str, content: bytes) -> None:
                entry = tarfile.TarInfo(name)
                entry.size, entry.mode, entry.mtime = len(content), 0o600, int(time.time())
                archive.addfile(entry, io.BytesIO(content))

            for name, path in files:
                content = path.read_bytes()
                checksums[name] = hashlib.sha256(content).hexdigest()
                add(name, content)
            add("manifest.json", json.dumps({
                "created": datetime.now(timezone.utc).isoformat(), "files": checksums,
            }, indent=1).encode())
    return buffer.getvalue()


def _openssl(arguments: list[str], data: bytes, passphrase: str) -> bytes:
    # The passphrase goes through a pipe: arguments are visible to other users.
    reader, writer = os.pipe()
    try:
        os.write(writer, passphrase.encode() + b"\n")
        os.close(writer)
        result = subprocess.run(
            ["openssl", "enc", *arguments, *CIPHER, "-pass", f"fd:{reader}"],
            input=data, capture_output=True, timeout=300, pass_fds=(reader,), check=False,
        )
    finally:
        os.close(reader)
    if result.returncode != 0:
        raise ValueError("Wrong passphrase or damaged file" if "-d" in arguments else "Encryption failed")
    return result.stdout


def create(passphrase: str) -> bytes:
    return _openssl(["-salt"], _archive(), passphrase)


def unpack(content: bytes, passphrase: str) -> dict[str, bytes]:
    """Decrypt a copy and verify every file against the list inside it."""
    try:
        with tarfile.open(fileobj=io.BytesIO(_openssl(["-d"], content, passphrase)), mode="r:gz") as archive:
            files = {
                entry.name: archive.extractfile(entry).read() for entry in archive if entry.isfile()
            }
        listed = json.loads(files.pop("manifest.json"))["files"]
    except (tarfile.TarError, zlib.error, KeyError, TypeError, EOFError, OSError, ValueError) as exc:
        raise ValueError("Wrong passphrase or damaged file") from exc
    if {name: hashlib.sha256(value).hexdigest() for name, value in files.items()} != listed:
        raise ValueError("The copy is damaged")
    allowed = {f"data/{folder}" for folder in FOLDERS}
    for name in files:
        path = Path(name)
        inside = name in {"data/reverse_proxy_manager.db", f"data/{legacy.DATABASE}", *CONFIG_NAMES} or "/".join(path.parts[:2]) in allowed
        if path.is_absolute() or ".." in path.parts or not inside:
            raise ValueError(f"Unexpected file in the copy: {name}")
    return legacy.convert_copy(files)


# ---- destinations ----
class WebDav:
    def __init__(self, settings: dict[str, str]) -> None:
        self.parts = urlsplit(settings["offsite_url"])
        if self.parts.scheme not in {"http", "https"} or not self.parts.hostname:
            raise ValueError("Enter the WebDAV folder as https://cloud.example.com/…")
        self.folder = quote(self.parts.path, safe="/%").rstrip("/") + "/"
        login = f"{settings['offsite_user']}:{settings['offsite_password']}".encode()
        self.headers = {"Authorization": f"Basic {b64encode(login).decode()}", "User-Agent": "reverse-proxy-manager"}

    def _call(self, method: str, name: str = "", body: bytes = b"", **headers: str) -> tuple[int, bytes]:
        kind = http.client.HTTPSConnection if self.parts.scheme == "https" else http.client.HTTPConnection
        connection = kind(self.parts.hostname, self.parts.port, timeout=60)
        try:
            connection.request(method, self.folder + quote(name), body, {**self.headers, **headers})
            response = connection.getresponse()
            return response.status, response.read(2_000_000)
        finally:
            connection.close()

    def store(self, name: str, content: bytes) -> None:
        status, _ = self._call("PUT", name, content)
        if status in {404, 409}:
            self._call("MKCOL")
            status, _ = self._call("PUT", name, content)
        if status not in {200, 201, 204}:
            raise ValueError(f"The WebDAV server refused the file with status {status}")

    def names(self) -> list[str]:
        status, body = self._call("PROPFIND", Depth="1")
        if status != 207:
            raise ValueError(f"The WebDAV server did not list the folder, status {status}")
        return NAME_RE.findall(unquote(body.decode("utf-8", "replace")))

    def remove(self, name: str) -> None:
        self._call("DELETE", name)


class Sftp:
    """Uses the OpenSSH client with a key made for this purpose only."""

    def __init__(self, settings: dict[str, str]) -> None:
        parts = urlsplit(settings["offsite_url"])
        if parts.scheme != "sftp" or not parts.hostname or parts.hostname.startswith("-"):
            raise ValueError("Enter the folder as sftp://nas.example.com/backups")
        user = settings["offsite_user"]
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}", user):
            raise ValueError("Enter the user name for SFTP")
        self.folder = unquote(parts.path) or "."
        if re.search(r"[\x00-\x1f\"\\]", self.folder):
            raise ValueError("The folder name contains unsupported characters")
        key_dir = storage.DATA_DIR / "offsite"
        ssh_key()
        self.command = [
            "sftp", "-q", "-b", "-", "-P", str(parts.port or 22), "-i", str(key_dir / "id_ed25519"),
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=15",
            # The first contact is trusted, a changed host key later is not.
            "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={key_dir / 'known_hosts'}",
            "-F", "/dev/null", f"{user}@{parts.hostname}",
        ]

    def _batch(self, *commands: str) -> str:
        result = subprocess.run(
            self.command, input="\n".join(commands) + "\n", capture_output=True, text=True,
            timeout=300, check=False,
        )
        if result.returncode != 0:
            lines = [line for line in result.stderr.splitlines() if line.strip()]
            raise ValueError(f"SFTP: {lines[-1][:300] if lines else 'connection failed'}")
        return result.stdout

    def store(self, name: str, content: bytes) -> None:
        with tempfile.NamedTemporaryFile(dir=storage.DATA_DIR / "offsite") as file:
            file.write(content)
            file.flush()
            target = f"{self.folder.rstrip('/')}/{name}"
            self._batch(f'put "{file.name}" "{target}.part"', f'rename "{target}.part" "{target}"')

    def names(self) -> list[str]:
        return NAME_RE.findall(self._batch(f'ls -1 "{self.folder}"'))

    def remove(self, name: str) -> None:
        self._batch(f'rm "{self.folder.rstrip("/")}/{name}"')


def ssh_key() -> str:
    directory = storage.DATA_DIR / "offsite"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    private = directory / "id_ed25519"
    if not private.exists():
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"reverse-proxy-manager@{socket.gethostname()}",
             "-f", str(private)], check=True, capture_output=True, timeout=20,
        )
    return private.with_suffix(".pub").read_text(encoding="utf-8").strip()


def destination(settings: dict[str, str]) -> WebDav | Sftp:
    kinds = {"webdav": WebDav, "sftp": Sftp}
    if settings["offsite_kind"] not in kinds:
        raise ValueError("Choose where to keep the copies first")
    return kinds[settings["offsite_kind"]](settings)


def run() -> dict:
    """Make a copy, send it away and drop the oldest ones."""
    with _lock:
        with SessionLocal() as db:
            settings = load_settings(db)
        result = {"ts": time.time(), "ok": False, "name": "", "size": 0, "error": "", "kept": 0}
        try:
            if not settings["offsite_passphrase"]:
                raise ValueError("Set a passphrase first: copies are always encrypted")
            target = destination(settings)
            content = create(settings["offsite_passphrase"])
            name = datetime.now(timezone.utc).strftime("reverse-proxy-manager-%Y%m%d-%H%M%S.tar.gz.enc")
            target.store(name, content)
            names = sorted(set(target.names()))
            if name not in names:
                raise ValueError("The copy is missing in the folder after sending it")
            for old in names[: -int(settings["offsite_keep"])]:
                target.remove(old)
            result.update(
                ok=True, name=name, size=len(content), kept=min(len(names), int(settings["offsite_keep"]))
            )
        except (OSError, ValueError, RuntimeError, http.client.HTTPException, subprocess.SubprocessError) as exc:
            result["error"] = str(exc) or type(exc).__name__
        with SessionLocal() as db:
            db.merge(models.AppSetting(key="offsite_last", value=json.dumps(result)))
            db.commit()
    if result["ok"]:
        journal.add_event("copy_stored", "good", "copy", size=result["size"])
    else:
        journal.add_event("copy_failed", "warning", "copy", error=result["error"][:300])
    return result


def _scheduler() -> None:
    while True:
        time.sleep(60)
        try:
            with SessionLocal() as db:
                settings = load_settings(db)
            last = json.loads(settings["offsite_last"]).get("ts", 0)
            hour = int(settings["offsite_hour"])
            if (
                settings["offsite_kind"] and settings["offsite_passphrase"]
                and time.localtime().tm_hour == hour and time.time() - last > 2 * 3600
            ):
                run()
        except Exception as exc:  # try again tomorrow
            print(f"off-server copy: {type(exc).__name__}: {exc}", flush=True)


def _remove_leftovers() -> None:
    """Earlier releases made the copy of the database in a folder where nobody cleans up."""
    for path in storage.DATA_DIR.glob("tmp?*/reverse_proxy_manager.db"):
        with contextlib.suppress(OSError):
            if path.stat().st_mtime < time.time() - 3600:
                shutil.rmtree(path.parent)


def start() -> None:
    _remove_leftovers()
    threading.Thread(target=_scheduler, name="offsite", daemon=True).start()


def restore_files(files: dict[str, bytes]) -> list[str]:
    """Put the files of a copy in place; the caller has stopped the service."""
    base = storage.DATA_DIR.parent
    written = []
    for name, content in sorted(files.items()):
        if name in CONFIG_NAMES:
            continue  # generated again from the database
        path = base / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = path.with_name(f".{path.name}.restore")
        temporary.touch(mode=0o600)
        temporary.write_bytes(content)
        temporary.replace(path)
        written.append(name)
    for suffix in ("-wal", "-shm", "-journal"):
        (storage.DATA_DIR / f"reverse_proxy_manager.db{suffix}").unlink(missing_ok=True)
    return written
