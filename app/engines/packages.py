"""Versions of the web servers: what is installed, what is offered and how to get it."""

import gzip
import io
import json
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from .. import journal, storage
from ..privileged import PrivilegedOperationError, run_helper
from . import LABELS, NAMES, live, supports_http3, version

CACHE = storage.DATA_DIR / "versions.json"
SOURCES = Path("/etc/apt/sources.list.d")
FIRST_BRANCH = (3, 2)  # the oldest long-term branch of HAProxy that is offered from its own archive
MAX_AGE = 86400
RETRY_AGE = 600  # after a look that failed
MAX_LIST = 30_000_000
MAX_UNPACKED = 128 * 1024 * 1024
PACKAGE_STATE = tuple(map(Path, (
    "/var/lib/dpkg/status", "/var/lib/apt/lists", "/etc/apt/sources.list", "/etc/apt/sources.list.d", "/etc/apt/preferences.d",
)))
NUMBER = re.compile(r"\d+\.\d+(?:\.\d+)*")

_lock = threading.Lock()
_job: dict = {}
_candidates: dict[str, tuple] = {}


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


def _unpacked(data: bytes) -> bytes:
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as file:
        text = file.read(MAX_UNPACKED + 1)
    if len(text) > MAX_UNPACKED:
        raise OSError("the list of packages is too long")
    return text


def _download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "reverse-proxy-manager"})
    for attempt in (1, 2, 3):
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return response.read(MAX_LIST)
        except urllib.error.HTTPError as exc:
            if exc.code < 500 or attempt == 3:
                raise
        time.sleep(2 * attempt)
    raise AssertionError


def support(name: str, value: str) -> str:
    """HAProxy maintains its even branches for five years. nginx has no such promise, its even
    branches get nothing but fixes, and Caddy has one line of releases."""
    parts = value.split(".")
    if len(parts) < 2:
        return ""
    if name == "caddy":
        return "stable"
    if int(parts[1]) % 2:
        return "short"
    return "lts" if name == "haproxy" else "stable"


def _long_term_branches() -> list[str]:
    """Released branches of HAProxy with long support, the newest first."""
    major, minor = FIRST_BRANCH
    found: list[str] = []
    while len(found) < 20:
        branch = f"{major}.{minor}"
        try:
            text = _download(f"https://www.haproxy.org/download/{branch}/src/releases.json")
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            break
        if not re.fullmatch(r"[\d.]+", json.loads(text)["latest_release"]):
            break  # still in development
        found.insert(0, branch)
        major, minor = (major + 1, 0) if minor == 8 else (major, minor + 2)
    return found


def _haproxy_from_project() -> dict[str, str]:
    """The newest long-term branch that is packaged for this system, and a newer one that is not yet."""
    branches = _long_term_branches()
    for branch in branches:
        try:
            found = _from_project("haproxy", branch)
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            continue
        if found:
            return {"version": found, "branch": branch, "waiting": branches[0] if branch != branches[0] else ""}
    return {"version": "", "branch": "", "waiting": ""}


def _from_project(name: str, branch: str = "") -> str:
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
        base = f"https://ppa.launchpadcontent.net/vbernat/haproxy-{branch}/ubuntu/dists/{codename}/main"
    else:
        base = f"https://haproxy.debian.net/dists/{codename}-backports-{branch}/main"
    text = _unpacked(_download(f"{base}/binary-{machine}/Packages.gz")).decode("utf-8", "replace")
    found = [
        _short(match[1]) for block in text.split("\n\n") if re.search(rf"^Package: {name}$", block, re.MULTILINE)
        if (match := re.search(r"^Version: (\S+)", block, re.MULTILINE))
    ]
    found = [value for value in found if support(name, value) != "short" and value.startswith(branch)]
    return max(found, key=lambda value: tuple(map(int, value.split("."))), default="")


def _from_distribution(name: str) -> str:
    """Asking takes more than half a second, so the answer lasts until the packages change."""
    stamp = tuple(path.stat().st_mtime_ns if path.exists() else 0 for path in PACKAGE_STATE)
    known = _candidates.get(name)
    if known is None or known[0] != stamp:
        known = _candidates[name] = (stamp, _ask_distribution(name))
    return known[1]


def _ask_distribution(name: str) -> str:
    result = subprocess.run(
        ["apt-cache", "policy", name], capture_output=True, text=True, timeout=20, check=False,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
    )
    match = re.search(r"Candidate: (\S+)", result.stdout)
    return _short(match[1]) if match else ""


def _refresh() -> str:
    problem = ""
    try:
        run_helper("engine-refresh", timeout=200)
    except PrivilegedOperationError as exc:  # perhaps a source of somebody else; the projects can still be asked
        problem = str(exc)
    before = _cached()
    # What was known stays when a project cannot be reached.
    offered = dict(before["project"])
    haproxy_branch = {"branch": before["branch"], "waiting": before["waiting"]}
    failed = bool(problem)
    for name in NAMES:
        try:
            if name == "haproxy":
                haproxy_branch = _haproxy_from_project()
                offered[name] = haproxy_branch["version"]
            else:
                offered[name] = _from_project(name)
        except Exception as exc:  # also a list that was cut off
            print(f"versions of {name}: {type(exc).__name__}: {exc}", flush=True)
            offered.setdefault(name, "")
            failed = True
    CACHE.write_text(json.dumps({
        "checked": time.time(), "failed": failed, "project": offered,
        "branch": haproxy_branch["branch"], "waiting": haproxy_branch["waiting"],
    }), encoding="utf-8")
    if problem:
        raise PrivilegedOperationError(problem)
    return ""


def _cached() -> dict:
    try:
        cache = json.loads(CACHE.read_text(encoding="utf-8"))
        cache["branch"]  # written by an older version, which did not look at branches
        return cache
    except (OSError, ValueError, KeyError, TypeError):
        return {"checked": 0, "project": {}, "branch": "", "waiting": ""}


def _channels(name: str, source: str, cache: dict) -> list[dict]:
    """Where a version with lasting support can come from."""
    channels = []
    if source == "distribution":
        found = _from_distribution(name)
        if support(name, found) != "short":
            channels.append({"id": "distribution", "version": found})
    channels.append({"id": "project", "version": cache["project"].get(name, "")})
    return channels


def _source(name: str) -> str:
    own = name == "caddy" or (SOURCES / f"reverse-proxy-manager-{name}.list").exists()
    return "project" if own else "distribution"


def _install(name: str, channel: str) -> str:
    before = version(name)
    cache = _cached()
    if not any(item["id"] == channel and item["version"] for item in _channels(name, _source(name), cache)):
        raise PrivilegedOperationError("There is no version with long support from this source")
    request = {"engine": name, "channel": channel}
    if name == "haproxy" and channel == "project":
        request["branch"] = cache["branch"]
    message = run_helper("engine-install", json_input=request, timeout=5460)  # the helper itself ends after 5400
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
        except Exception as exc:  # whatever it was, the next job has to be possible
            ok, message = False, (str(exc) or type(exc).__name__)[-2000:]
        _job.update(running=False, ok=ok, message=message, finished=time.time())

    threading.Thread(target=run, name="packages", daemon=True).start()
    return True


def refresh() -> bool:
    return _start("refresh", "", _refresh)


def install(name: str, channel: str) -> bool:
    return _start("install", name, lambda: _install(name, channel))


def overview() -> dict:
    job = dict(_job)  # first: a finished job promises that the rest is up to date
    cache = _cached()
    servers = []
    for name in NAMES:
        installed = version(name)
        source = _source(name)
        channels = _channels(name, source, cache)
        for channel in channels:
            channel["newer"] = _newer(channel["version"], installed)
        servers.append({
            "name": name, "label": LABELS[name], "version": installed, "installed": bool(installed),
            "support": support(name, installed), "waiting": cache["waiting"] if name == "haproxy" else "",
            "source": source, "channels": channels, "live": name == live(), "http3": supports_http3(name),
        })
    return {"servers": servers, "job": job, "checked": cache["checked"],
            "stale": time.time() - cache["checked"] > (RETRY_AGE if cache.get("failed") else MAX_AGE)}
