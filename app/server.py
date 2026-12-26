"""Production launcher: serves the Web UI over HTTPS unless told otherwise.

Environment (see /etc/default/reverse-proxy-manager):
  PORT                 listen port, default 8888
  RPM_HOST             listen address, default 0.0.0.0
  RPM_TLS              true (default) or false for plain HTTP
  RPM_TLS_CERT         PEM certificate chain to use instead of the generated one
  RPM_TLS_KEY          PEM private key belonging to RPM_TLS_CERT
  RPM_TRUSTED_PROXIES  comma-separated reverse proxies whose X-Forwarded-*
                       headers are honoured; empty by default because login
                       throttling relies on the client address
"""

import hashlib
import ipaddress
import os
import re
import socket
import ssl
import subprocess
import tempfile
from datetime import timedelta
from pathlib import Path

import uvicorn

from . import auth, nodes, ssl_manager
from .routes import observability

TLS_DIR = ssl_manager.DATA_DIR / "tls"
RENEW_BEFORE = timedelta(days=30)
VALIDITY_DAYS = 825


def _flag(name: str, default: bool) -> bool:
    value = os.environ.get(name, "").strip().lower()
    return value in {"1", "true", "yes", "on"} if value else default


def _subject_names() -> list[str]:
    names = ["DNS:localhost", "IP:127.0.0.1"]
    hostname = socket.gethostname()
    if re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", hostname):
        names.append(f"DNS:{hostname}")
    result = subprocess.run(["hostname", "-I"], capture_output=True, text=True, check=False)
    for value in result.stdout.split():
        try:
            names.append(f"IP:{ipaddress.ip_address(value)}")
        except ValueError:
            continue
    return list(dict.fromkeys(names))


def ensure_certificate() -> tuple[Path, Path]:
    """Return the self-signed pair, creating or replacing it when needed."""
    cert_path = TLS_DIR / "cert.pem"
    key_path = TLS_DIR / "key.pem"
    expires_at = ssl_manager.get_cert_expiry(str(cert_path))
    if expires_at and expires_at > auth.utcnow() + RENEW_BEFORE:
        try:
            ssl_manager._validate_cert_pair(cert_path, key_path)
            return cert_path, key_path
        except ValueError:
            pass
    TLS_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=TLS_DIR) as directory:
        new_cert, new_key = Path(directory) / "cert.pem", Path(directory) / "key.pem"
        result = ssl_manager._openssl(
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", str(VALIDITY_DAYS), "-subj", "/CN=Reverse Proxy Manager",
            "-addext", f"subjectAltName={','.join(_subject_names())}",
            "-addext", "extendedKeyUsage=serverAuth",
            "-keyout", str(new_key), "-out", str(new_cert),
        )
        if result.returncode != 0:
            raise RuntimeError(f"OpenSSL error: {result.stderr.strip()}")
        new_key.chmod(0o600)
        new_key.replace(key_path)
        new_cert.replace(cert_path)
    return cert_path, key_path


def server_options() -> dict:
    options = {
        "host": os.environ.get("RPM_HOST", "").strip() or "0.0.0.0",
        "port": int(os.environ.get("PORT", "8888")),
        # Live streams end by themselves on shutdown; this covers slow requests.
        "timeout_graceful_shutdown": 3,
    }
    proxies = os.environ.get("RPM_TRUSTED_PROXIES", "").strip()
    options["proxy_headers"] = bool(proxies)
    if proxies:
        options["forwarded_allow_ips"] = proxies
    if _flag("RPM_TLS", True):
        cert, key = os.environ.get("RPM_TLS_CERT", ""), os.environ.get("RPM_TLS_KEY", "")
        if bool(cert) != bool(key):
            raise SystemExit("RPM_TLS_CERT and RPM_TLS_KEY must be set together")
        if not cert:
            cert, key = map(str, ensure_certificate())
        options.update(ssl_certfile=cert, ssl_keyfile=key)
        # The first certificate of the file is the one that is shown.
        first = ssl.PEM_cert_to_DER_cert(re.search(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", Path(cert).read_text(encoding="utf-8"), re.DOTALL,
        )[0])
        nodes.own_fingerprint = hashlib.sha256(first).hexdigest()
    return options


class Server(uvicorn.Server):
    def handle_exit(self, sig, frame) -> None:
        observability.closing.set()
        super().handle_exit(sig, frame)


if __name__ == "__main__":
    server = Server(uvicorn.Config("app.main:app", **server_options()))
    server.run()
    if not server.started:
        raise SystemExit(3)
