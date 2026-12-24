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


def readable(tables: dict[str, list[dict]]) -> dict[str, list[dict]]:
    """A saved state keeps the raw columns; the names of a passthrough route are JSON in there."""
    routes = [dict(row) for row in tables.get("passthrough_routes", [])]
    for row in routes:
        try:
            names = json.loads(row["domains"]) if isinstance(row.get("domains"), str) else row.get("domains")
        except ValueError:
            names = None
        row["domains"] = names if isinstance(names, list) else []
    return {**tables, "passthrough_routes": routes}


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
                _cache = (stamp, readable(json.loads(STATE_PATH.read_text(encoding="utf-8"))["tables"]))
            except (OSError, ValueError, KeyError):
                return {}
        return _cache[1]


def backend(identifier: int) -> dict | None:
    return next((row for row in tables().get("backends", []) if row["id"] == identifier), None)
