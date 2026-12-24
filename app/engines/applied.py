"""The saved state that the running configuration was made from.

Edits are stored before they are applied, so everything that describes or serves
the running configuration has to look here and not at the current tables.
"""

import json
import threading

from .. import storage

STATE_PATH = storage.DATA_DIR / "applied" / "state.json"
_lock = threading.Lock()
_cache: tuple = (None, {})


def tables() -> dict[str, list[dict]]:
    global _cache
    try:
        info = STATE_PATH.stat()
        stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
    except OSError:
        return {}
    with _lock:
        if _cache[0] != stamp:
            try:
                _cache = (stamp, json.loads(STATE_PATH.read_text(encoding="utf-8"))["tables"])
            except (OSError, ValueError, KeyError):
                return {}
        return _cache[1]


def backend(identifier: int) -> dict | None:
    return next((row for row in tables().get("backends", []) if row["id"] == identifier), None)
