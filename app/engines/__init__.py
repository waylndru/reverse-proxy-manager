"""The web servers this manager can run the same saved configuration on.

Which one to use is a setting like any other: choosing another server is a change
that is reviewed, applied, checked and undone the same way as a new service.
"""

import json
import re
import subprocess
from pathlib import Path

from sqlalchemy.orm import Session

from .. import models
from . import haproxy
from ..privileged import PrivilegedOperationError, run_helper

NAMES = ("haproxy", "nginx", "caddy")
LABELS = {"haproxy": "HAProxy", "nginx": "nginx", "caddy": "Caddy"}
UNITS = {
    "haproxy": "haproxy.service",
    "nginx": "reverse-proxy-nginx.service",
    "caddy": "reverse-proxy-caddy.service",
}
ETC = Path("/etc/reverse-proxy-manager")
# What the manager wrote, compared with the saved state to find changes.
CONFIGS = {"nginx": ETC / "nginx" / "nginx.conf", "caddy": ETC / "caddy" / "caddy.json"}
# What the server reads: the same with blocked clients and servers taken out of use.
ACTIVE = {
    "nginx": ETC / "nginx" / "active.conf", "caddy": ETC / "caddy" / "active.json",
    # The nginx that carries UDP next to HAProxy.
    "udp": ETC / "udp" / "active.conf",
}
NGINX = "/usr/sbin/nginx"
WANTED = Path("/etc/systemd/system/multi-user.target.wants")


def live() -> str:
    """The server that systemd starts with the machine."""
    for name in ("nginx", "caddy"):
        if (WANTED / UNITS[name]).is_symlink():
            return name
    return "haproxy"


def selected(db: Session) -> str:
    row = db.query(models.GlobalConfig).filter_by(key="engine").first()
    return row.value if row and row.value in NAMES else "haproxy"


def of_state(state: dict | None) -> str:
    """The server a saved state was meant for."""
    rows = (state or {}).get("tables", {}).get("global_config", [])
    name = next((row["value"] for row in rows if row["key"] == "engine"), "haproxy")
    return name if name in NAMES else "haproxy"


def of_backup(filename: str) -> str:
    return filename.split("_", 1)[0]


def config_path(name: str) -> Path:
    return Path(haproxy.CONFIG) if name == "haproxy" else CONFIGS[name]


def read_config(path: Path) -> str:
    """Also of files written by hand, where a comment may be in another encoding."""
    return path.read_text(encoding="utf-8", errors="replace")


def read_live() -> str:
    try:
        return read_config(config_path(live()))
    except OSError:
        return ""


def _module(name: str):
    from . import caddy, nginx

    return {"nginx": nginx, "caddy": caddy}[name]


def generate(db: Session, name: str | None = None) -> str:
    name = name or selected(db)
    if name == "haproxy":
        config = haproxy.generate_config(db)
        if haproxy.companion_config(config) and not Path(NGINX).is_file():
            raise ValueError(
                "HAProxy cannot carry UDP by itself. Install nginx in Settings, Web server: "
                "it will run next to HAProxy for the UDP entry points only"
            )
        return config
    from . import plan

    return _module(name).generate(plan.build(db, name))


def notes(db: Session, name: str) -> list[dict]:
    """What would not be carried over to this server exactly."""
    if name == "haproxy":
        return [
            {"kind": "ignored", "code": "http3", "name": item.name, "text": ""}
            for item in db.query(models.Frontend).filter_by(enabled=True, http3=True)
            if not supports_http3(name)
        ] + [
            {"kind": "ignored", "code": "native", "name": item.name, "text": ""}
            for model in (models.Frontend, models.Backend)
            for item in db.query(model).filter_by(enabled=True)
            if (item.extra_nginx or item.extra_caddy) and not item.extra_config and item.mode != "udp"
        ]
    from . import plan

    built = plan.build(db, name)
    try:
        _module(name).generate(built)
    except ValueError as exc:
        if not any(note["kind"] == "blocking" for note in built.notes):
            built.note("blocking", "error", text=str(exc))
    return built.notes


def activate(name: str, config: str, blocked: list[str], down: set[str]) -> str:
    return _module("nginx" if name == "udp" else name).activate(config, blocked, down)


def _run(command: str, **options) -> tuple[bool, str]:
    try:
        return True, run_helper(command, **options)
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def validate(name: str, config: str) -> tuple[bool, str]:
    if name == "haproxy":
        return haproxy.validate_config(config)
    return _run("engine-check", json_input={"engine": name, "config": config}, timeout=60)


def check_policy(name: str, config: str) -> tuple[bool, str]:
    # The helper checks the policy of the others together with the syntax.
    return haproxy.check_policy(config) if name == "haproxy" else (True, "")


def apply(name: str, config: str, reload_service: bool, take_over: bool = False) -> tuple[bool, str]:
    """Install a configuration; hands the ports over when another server runs now."""
    from .. import runtime

    if name == "haproxy" and live() == "haproxy" and not take_over:
        operation = haproxy.apply_and_reload_config if reload_service else haproxy.apply_config
        ok, message = operation(config)
    else:
        if live() != name:
            reload_service = True
        active = config if name == "haproxy" else runtime.active_config(name, config, fresh=True)
        ok, message = _run("engine-apply", json_input={
            "engine": name, "config": config, "active": active, "reload": reload_service, "take_over": take_over,
        }, timeout=150)
    if ok:
        # Like the servers of HAProxy itself, all others are in use again. After a refusal nothing has changed.
        runtime.forget_chosen()
    return ok, message


def conflicts(name: str, config: str) -> list[dict]:
    """Programs of others on the ports this configuration needs."""
    ok, message = _run("engine-conflicts", json_input={"engine": name, "config": config}, timeout=20)
    try:
        return json.loads(message) if ok else []
    except ValueError:
        return []


def is_running() -> bool:
    return subprocess.run(
        ["systemctl", "is-active", "--quiet", UNITS[live()]], capture_output=True, check=False
    ).returncode == 0


def control(action: str) -> tuple[bool, str]:
    name = live()
    if name == "haproxy":
        return haproxy.control(action)
    return _run("engine-control", json_input={"engine": name, "action": action}, timeout=70)


def version(name: str) -> str:
    """Installed version or an empty string."""
    from .caddy import BINARY

    command = {
        "haproxy": ["/usr/sbin/haproxy", "-v"], "nginx": ["/usr/sbin/nginx", "-v"], "caddy": [BINARY, "version"],
    }[name]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=10, check=False, env={"HOME": "/nonexistent"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    match = re.search(r"\d+\.\d+(?:\.\d+)*", result.stdout + result.stderr)
    return match[0] if match else ""


_builds: dict[str, tuple[float, bool]] = {}


def supports_http3(name: str) -> bool:
    """Whether the installed build can speak QUIC."""
    if name == "caddy":
        return True
    binary, option, mark = {
        "haproxy": ("/usr/sbin/haproxy", "-vv", "+QUIC "), "nginx": (NGINX, "-V", "http_v3_module"),
    }[name]
    try:
        changed = Path(binary).stat().st_mtime
        if _builds.get(name, (0, False))[0] != changed:
            result = subprocess.run([binary, option], capture_output=True, text=True, timeout=10, check=False)
            _builds[name] = (changed, mark in result.stdout + result.stderr)
        return _builds[name][1]
    except (OSError, subprocess.TimeoutExpired):
        return False


def uses_file(path: str) -> bool:
    """Whether the running configuration loads this certificate."""
    name = live()
    if name == "haproxy":
        return haproxy.live_config_uses(path)
    wanted = path
    if name == "caddy":
        from .caddy import CERTIFICATES

        wanted = f"{CERTIFICATES}/{Path(path).parent.name}.pem"
    return wanted in re.split(r'[\s";]+', read_live())


def status() -> dict:
    name = live()
    result = {"engine": name, "label": LABELS[name], "running": False, "pid": None, "version": version(name), "uptime": ""}
    shown = subprocess.run(
        ["systemctl", "show", UNITS[name], "--property=ActiveState,MainPID,ActiveEnterTimestamp"],
        capture_output=True, text=True, check=False,
    ).stdout
    values = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    result["running"] = values.get("ActiveState") in {"active", "reloading"}
    if result["running"]:
        result["pid"] = int(values.get("MainPID") or 0) or None
        result["uptime"] = values.get("ActiveEnterTimestamp", "")
    return result
