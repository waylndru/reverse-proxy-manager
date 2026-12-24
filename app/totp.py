"""One-time codes for the second sign-in step (RFC 6238) and recovery codes."""

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from urllib.parse import quote

from . import models

STEP = 30


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def matching_step(secret: str, code: str, now: float | None = None) -> int | None:
    """Accept the neighbouring codes too: phone clocks are rarely exact."""
    if not code.isascii():
        return None  # digits of other scripts pass isdigit() and cannot be compared
    current = int(time.time() if now is None else now) // STEP
    for step in (current, current - 1, current + 1):
        if hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def address(secret: str, username: str, issuer: str = "Reverse Proxy Manager") -> str:
    return f"otpauth://totp/{quote(f'{issuer}:{username}')}?secret={secret}&issuer={quote(issuer)}"


def _digest(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def new_recovery_codes() -> tuple[list[str], str]:
    """Readable codes for the user and the value to store."""
    codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(8)]
    return codes, json.dumps([_digest(code) for code in codes])


def verify(user: models.User, value: str) -> str | None:
    """Check a code and spend it; returns "code", "recovery" or None."""
    value = value.strip().lower().replace(" ", "")
    if value.isascii() and value.isdigit() and len(value) == 6:
        step = matching_step(user.totp_secret, value)
        if step is None or step <= user.totp_last_step:
            return None
        user.totp_last_step = step
        return "code"
    remaining = json.loads(user.recovery_codes or "[]")
    digest = _digest(value)
    if digest not in remaining:
        return None
    remaining.remove(digest)
    user.recovery_codes = json.dumps(remaining)
    return "recovery"
