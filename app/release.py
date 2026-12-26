"""Tells the owner when a newer version of the manager itself is published.

Only the page of the newest release is asked. Nothing about this installation is
sent along, and nothing is downloaded or installed.
"""

import json
import re
import threading
import time
import urllib.request

from sqlalchemy.orm import Session

from . import journal, models, notify
from .database import SessionLocal
from .portal import SOURCE

INTERVAL = 12 * 3600
RETRY = 3600
SWITCH, STATE = "release_watch", "release_state"
BOOTSTRAP = SOURCE.replace("https://github.com/", "https://raw.githubusercontent.com/") + "/main/bootstrap.sh"
COMMAND = f"curl -fsSL {BOOTSTRAP} | sudo bash"

installed = ""  # set by main, which knows the version
_checking = threading.Lock()


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".")) if re.fullmatch(r"\d+(\.\d+){1,3}", version) else ()


def is_newer(version: str) -> bool:
    return bool(_numbers(installed)) and _numbers(version) > _numbers(installed)


def ask() -> str:
    """The page redirects to the newest release; the API would limit anonymous requests."""
    request = urllib.request.Request(
        f"{SOURCE}/releases/latest", method="HEAD", headers={"User-Agent": "reverse-proxy-manager"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        version = response.url.rpartition("/releases/tag/")[2].removeprefix("v")
    if not _numbers(version):
        raise ValueError("the newest release has no version number")
    return version


def enabled(db: Session) -> bool:
    row = db.get(models.AppSetting, SWITCH)
    return not row or row.value != "false"


def _state(db: Session) -> dict:
    row = db.get(models.AppSetting, STATE)
    try:
        state = json.loads(row.value) if row else {}
    except ValueError:
        state = {}
    return state if isinstance(state, dict) else {}


def _remember(db: Session, **values) -> dict:
    state = {**_state(db), **values}
    db.merge(models.AppSetting(key=STATE, value=json.dumps(state)))
    db.commit()
    return state


def describe(db: Session) -> dict:
    state = _state(db)
    latest = state.get("latest", "")
    return {
        "installed": installed, "latest": latest, "available": is_newer(latest), "checked": state.get("checked"),
        "notes": f"{SOURCE}/releases/tag/v{latest}" if latest else "", "command": COMMAND, "watch": enabled(db),
    }


def check(db: Session) -> None:
    with _checking:
        latest = ask()
        state = _remember(db, latest=latest, checked=time.time())
        if is_newer(latest) and state.get("noted") != latest:
            _remember(db, noted=latest)
            journal.add_event("release_available", "info", latest, installed=installed)


def tell(db: Session) -> None:
    """One message per version. It is tried again until a channel takes it."""
    state = _state(db)
    latest = state.get("latest", "")
    channels = notify.channels_of(notify.load_settings())
    if not channels or not is_newer(latest) or state.get("told") == latest:
        return
    errors = notify.deliver({
        "kind": "release_available", "severity": "info", "subject": latest, "ts": time.time(),
        "data": {"installed": installed, "notes": f"{SOURCE}/releases/tag/v{latest}", "command": COMMAND},
    })
    for error in errors:
        print(f"new version: {error}", flush=True)
    if len(errors) < channels:
        _remember(db, told=latest)


class ReleaseWatch:
    def __init__(self) -> None:
        self._failed_at = 0.0

    def start(self) -> None:
        threading.Thread(target=self._loop, name="release-watch", daemon=True).start()

    def look(self) -> None:
        now = time.time()
        with SessionLocal() as db:
            if not enabled(db):
                return
            # A clock that was set back must not stop the checks.
            due = not 0 <= now - (_state(db).get("checked") or 0) < INTERVAL
            if due and not 0 <= now - self._failed_at < RETRY:
                try:
                    check(db)
                except (OSError, ValueError) as exc:
                    self._failed_at = now
                    print(f"new version: {getattr(exc, 'reason', None) or exc}", flush=True)
            tell(db)

    def _loop(self) -> None:
        time.sleep(30)
        while True:
            try:
                self.look()
            except Exception as exc:  # keep looking after any surprise
                print(f"new version: {type(exc).__name__}: {exc}", flush=True)
            time.sleep(300)


release_watch = ReleaseWatch()
