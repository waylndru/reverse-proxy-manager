import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any


DELETE_TOKEN_TTL_SECONDS = 300
_DELETE_TOKEN_SECRET = secrets.token_bytes(32)
WILDCARD_BINDS = {"*", "0.0.0.0", "::", "[::]"}


class DeleteTokenError(ValueError):
    pass


def bind_addresses_overlap(left: str, right: str) -> bool:
    left = left.strip().lower()
    right = right.strip().lower()
    return left == right or left in WILDCARD_BINDS or right in WILDCARD_BINDS


def protocols(frontend) -> set[str]:
    """What an entry listens for on its port. HTTP/3 comes over UDP."""
    if frontend.mode == "udp":
        return {"udp"}
    return {"tcp", "udp"} if frontend.http3 and frontend.ssl_enabled else {"tcp"}


def tls_domains_overlap(left: str, right: str) -> bool:
    left = left.lower().rstrip(".")
    right = right.lower().rstrip(".")
    if left == right:
        return True
    if left.startswith("*."):
        suffix = left[1:]
        return right.endswith(suffix) and right != suffix[1:]
    if right.startswith("*."):
        suffix = right[1:]
        return left.endswith(suffix) and left != suffix[1:]
    return False


def names_match(pattern: str, host: str) -> bool:
    """"*.example.com" stands for every name below example.com."""
    return host == pattern or pattern.startswith("*.") and host.endswith(pattern[1:]) and host != pattern[1:]


def every_depth(name: str) -> list[str]:
    """For servers where a star stands for exactly one label."""
    return [f"{'*.' * depth}{name[2:]}" for depth in range(1, 5)] if name.startswith("*.") else [name]


def confirmation_phrase(kind: str, count: int) -> str:
    label = "FRONTENDS" if kind == "frontends" else "BACKENDS"
    return f"DELETE {count} {label}"


def create_delete_token(kind: str, items: list[dict[str, Any]]) -> tuple[str, str]:
    normalized_items = sorted(
        [{"id": int(item["id"]), "name": str(item["name"])} for item in items],
        key=lambda item: item["id"],
    )
    payload = {
        "version": 1,
        "kind": kind,
        "issued_at": int(time.time()),
        "items": normalized_items,
    }
    encoded_payload = _encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signature = _encode(
        hmac.new(_DELETE_TOKEN_SECRET, encoded_payload.encode("ascii"), hashlib.sha256).digest()
    )
    return f"{encoded_payload}.{signature}", confirmation_phrase(kind, len(normalized_items))


def verify_delete_token(token: str, expected_kind: str) -> dict[str, Any]:
    try:
        encoded_payload, encoded_signature = token.split(".", 1)
    except ValueError as exc:
        raise DeleteTokenError("Malformed confirmation token") from exc

    expected_signature = _encode(
        hmac.new(_DELETE_TOKEN_SECRET, encoded_payload.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(encoded_signature, expected_signature):
        raise DeleteTokenError("Invalid confirmation token")

    try:
        payload = json.loads(_decode(encoded_payload))
    except (ValueError, json.JSONDecodeError) as exc:
        raise DeleteTokenError("Invalid confirmation token payload") from exc

    if payload.get("version") != 1 or payload.get("kind") != expected_kind:
        raise DeleteTokenError("Confirmation token does not match this operation")
    issued_at = payload.get("issued_at")
    if not isinstance(issued_at, int) or time.time() - issued_at > DELETE_TOKEN_TTL_SECONDS:
        raise DeleteTokenError("Confirmation token expired; preview the deletion again")
    items = payload.get("items")
    if not isinstance(items, list) or not items:
        raise DeleteTokenError("Confirmation token contains no items")
    return payload


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)
