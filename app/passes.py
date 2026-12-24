"""Signed passes for the sign-in page. HAProxy verifies them with the public key, nginx and Caddy ask the manager."""

import base64
import json
import subprocess
import time
from pathlib import Path

COOKIE = "rpm_pass"
KEY_DIR: Path = Path(__file__).resolve().parent.parent / "data" / "portal"


def _run(*arguments: str, data: bytes = b"") -> bytes:
    result = subprocess.run(
        ["openssl", *arguments], input=data, capture_output=True, timeout=20, check=False
    )
    if result.returncode != 0:
        raise RuntimeError(f"OpenSSL error: {result.stderr.decode('utf-8', 'replace').strip()}")
    return result.stdout


def ensure_keys() -> tuple[Path, Path]:
    private, public = KEY_DIR / "private.pem", KEY_DIR / "public.pem"
    if not (private.exists() and public.exists()):
        KEY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        key = _run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")
        private.touch(mode=0o600)
        private.write_bytes(key)
        public.write_bytes(_run("pkey", "-pubout", data=key))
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
