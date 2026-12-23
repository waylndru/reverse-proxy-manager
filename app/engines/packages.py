"""Versions of the web servers: what is installed, what is offered and how to get it."""

import gzip
import json
import re
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

from .. import haproxy, journal
from ..privileged import PrivilegedOperationError, run_helper
from . import LABELS, NAMES, live, supports_http3, version

CACHE = haproxy.DATA_DIR / "versions.json"
SOURCES = Path("/etc/apt/sources.list.d")
HAPROXY_BRANCH = "3.2"  # the same as in the helper
MAX_AGE = 86400
MAX_LIST = 30_000_000
NUMBER = re.compile(r"\d+\.\d+(?:\.\d+)*")

_lock = threading.Lock()
_job: dict = {}


def _short(value: str) -> str:
    match = NUMBER.search(value.partition(":")[2] or value)
    return match[0] if match else ""


def _newer(value: str, than: str) -> bool:
    def parts(text: str) -> tuple[int, ...]:
        return tuple(int(part) for part in text.split(".")) if text else ()

    return bool(value) and parts(value) > parts(than)


def _release() -> tuple[str, str, str]:
    try:
        lines = Path("/etc/os-release").read_text(encoding="utf-8").splitlines()
    except OSError:
        return "", "", ""
    values = {key: value.strip('"') for key, _, value in (line.partition("=") for line in lines)}
    machine = subprocess.run(
        ["dpkg", "--print-architecture"], capture_output=True, text=True, check=False
    ).stdout.strip()
    return values.get("ID", ""), values.get("VERSION_CODENAME", ""), machine


def _download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "reverse-proxy-manager"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return response.read(MAX_LIST)


def _from_project(name: str) -> str:
    """The newest version its own project publishes for this system."""
    if name == "caddy":
        # The page redirects to the newest release; the API would limit anonymous requests.
        request = urllib.request.Request(
            "https://github.com/caddyserver/caddy/releases/latest", method="HEAD",
            headers={"User-Agent": "reverse-proxy-manager"},
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            return _short(response.url.rpartition("/")[2])
    distribution, codename, machine = _release()
    if distribution not in {"ubuntu", "debian"}:
        return ""
    if name == "nginx":
        base = f"https://nginx.org/packages/{distribution}/dists/{codename}/nginx"
    elif distribution == "ubuntu":
        base = f"https://ppa.launchpadcontent.net/vbernat/haproxy-{HAPROXY_BRANCH}/ubuntu/dists/{codename}/main"
    else:
        base = f"https://haproxy.debian.net/dists/{codename}-backports-{HAPROXY_BRANCH}/main"
    text = gzip.decompress(_download(f"{base}/binary-{machine}/Packages.gz")).decode("utf-8", "replace")
    found = [
        _short(match[1]) for block in text.split("\n\n") if re.search(rf"^Package: {name}$", block, re.MULTILINE)
        if (match := re.search(r"^Version: (\S+)", block, re.MULTILINE))
    ]
    return max(found, key=lambda value: tuple(map(int, value.split("."))), default="")


def _from_distribution(name: str) -> str:
    result = subprocess.run(
        ["apt-cache", "policy", name], capture_output=True, text=True, timeout=20, check=False,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
    )
    match = re.search(r"Candidate: (\S+)", result.stdout)
    return _short(match[1]) if match else ""


def _refresh() -> str:
    run_helper("engine-refresh", timeout=200)
    offered = {}
    for name in NAMES:
        try:
            offered[name] = _from_project(name)
        except (OSError, ValueError, KeyError) as exc:
            print(f"versions of {name}: {exc}", flush=True)
            offered[name] = ""
    CACHE.write_text(json.dumps({"checked": time.time(), "project": offered}), encoding="utf-8")
    return ""


def _install(name: str, channel: str) -> str:
    before = version(name)
    message = run_helper("engine-install", json_input={"engine": name, "channel": channel}, timeout=960)
    after = version(name)
    if after != before:
        kind = "server_updated" if before else "server_installed"
        journal.add_event(kind, "good", LABELS[name], before=before, after=after)
    return message


def _start(kind: str, name: str, work) -> bool:
    with _lock:
        if _job.get("running"):
            return False
        _job.clear()
        _job.update(kind=kind, engine=name, running=True, ok=None, message="", started=time.time())

    def run() -> None:
        try:
            ok, message = True, work()
        except (PrivilegedOperationError, subprocess.TimeoutExpired, OSError) as exc:
            ok, message = False, str(exc)[-2000:]
        _job.update(running=False, ok=ok, message=message, finished=time.time())

    threading.Thread(target=run, name="packages", daemon=True).start()
    return True


def refresh() -> bool:
    return _start("refresh", "", _refresh)


def install(name: str, channel: str) -> bool:
    return _start("install", name, lambda: _install(name, channel))


def overview() -> dict:
    job = dict(_job)  # first: a finished job promises that the rest is up to date
    try:
        cache = json.loads(CACHE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cache = {"checked": 0, "project": {}}
    servers = []
    for name in NAMES:
        installed = version(name)
        project = cache["project"].get(name, "")
        channels = []
        if name == "caddy":
            source = "project"
            channels.append({"id": "project", "version": project})
        else:
            source = "project" if (SOURCES / f"reverse-proxy-manager-{name}.list").exists() else "distribution"
            if source == "distribution":
                channels.append({"id": "distribution", "version": _from_distribution(name)})
            channels.append({"id": "project", "version": project})
        for channel in channels:
            channel["newer"] = _newer(channel["version"], installed)
        servers.append({
            "name": name, "label": LABELS[name], "version": installed, "installed": bool(installed),
            "source": source, "channels": channels, "live": name == live(), "http3": supports_http3(name),
        })
    return {"servers": servers, "job": job, "checked": cache["checked"],
            "stale": time.time() - cache["checked"] > MAX_AGE}
