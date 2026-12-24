"""Signed passes for the sign-in page. HAProxy verifies them with the public key, nginx and Caddy ask the manager."""

import base64
import json
import os
import subprocess
import threading
import time
from pathlib import Path

COOKIE = "rpm_pass"
KEY_DIR: Path = Path(__file__).resolve().parent.parent / "data" / "portal"
_lock = threading.Lock()


def _run(*arguments: str, data: bytes = b"") -> bytes:
    result = subprocess.run(
        ["openssl", *arguments], input=data, capture_output=True, timeout=20, check=False
    )
    if result.returncode != 0:
        raise RuntimeError(f"OpenSSL error: {result.stderr.decode('utf-8', 'replace').strip()}")
    return result.stdout


def _whole(path: Path) -> bool:
    """A full disk may have cut a key short."""
    return path.exists() and path.read_bytes().rstrip().endswith(b"KEY-----")


def _write(path: Path, content: bytes, mode: int) -> None:
    temporary = path.with_name(f".{path.name}.new")
    temporary.unlink(missing_ok=True)
    try:
        with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def ensure_keys() -> tuple[Path, Path]:
    private, public = KEY_DIR / "private.pem", KEY_DIR / "public.pem"
    with _lock:
        if not _whole(private):
            KEY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
            key = _run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")
            public.unlink(missing_ok=True)
            _write(private, key, 0o600)
        if not _whole(public):
            _write(public, _run("pkey", "-pubout", data=private.read_bytes()), 0o644)
    return private, public


def public_key_path() -> Path:
    return ensure_keys()[1].resolve()


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def issue(username: str, session_id: str, lifetime: int) -> str:
    claims = {"sub": username, "sid": session_id, "exp": int(time.time()) + lifetime}
    message = ".".join(
        _encode(json.dumps(part, separators=(",", ":")).encode())
        for part in ({"alg": "RS256", "typ": "JWT"}, claims)
    )
    signature = _run("dgst", "-sha256", "-sign", str(ensure_keys()[0]), data=message.encode())
    return f"{message}.{_encode(signature)}"
