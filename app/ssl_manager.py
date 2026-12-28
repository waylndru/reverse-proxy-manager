import contextlib
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from .certificate_sets import dns_name_matches
from .privileged import PrivilegedOperationError, run_helper, run_helper_json


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CERT_DIR = DATA_DIR / "certs"
TMP_DIR = DATA_DIR / "tmp"


def remove_leftovers() -> None:
    """Of processes that were killed; among them may be private keys."""
    for path in TMP_DIR.glob("*"):
        with contextlib.suppress(OSError):
            if path.lstat().st_mtime < time.time() - 600:
                shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
OPENSSL = "/usr/bin/openssl"


def _safe_cert_dir(domain: str) -> Path:
    if not domain or "/" in domain or "\\" in domain or ".." in domain or "\x00" in domain:
        raise ValueError("Invalid certificate domain path")
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", domain.replace("*", "wildcard"))
    slug = slug.strip("._-")[:60] or "cert"
    candidate = (CERT_DIR / f"{slug}-{secrets.token_hex(8)}").resolve()
    cert_root = CERT_DIR.resolve()
    if candidate.parent != cert_root:
        raise ValueError("Invalid certificate domain path")
    candidate.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(candidate, 0o700)
    return candidate


def _atomic_write(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            prefix=f".{path.name}.",
            dir=path.parent,
            delete=False,
            encoding="utf-8",
        ) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            tmp_path = Path(handle.name)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink()


def _openssl(*args: str, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [OPENSSL, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _validate_cert_pair(cert_path: Path, key_path: Path) -> None:
    cert_check = _openssl("x509", "-in", str(cert_path), "-noout")
    if cert_check.returncode != 0:
        raise ValueError(f"Invalid certificate: {cert_check.stderr.strip()}")

    key_check = _openssl("pkey", "-in", str(key_path), "-noout")
    if key_check.returncode != 0:
        raise ValueError(f"Invalid private key: {key_check.stderr.strip()}")

    cert_pub = _openssl("x509", "-in", str(cert_path), "-pubkey", "-noout")
    key_pub = _openssl("pkey", "-in", str(key_path), "-pubout")
    if cert_pub.returncode != 0 or key_pub.returncode != 0 or cert_pub.stdout != key_pub.stdout:
        raise ValueError("Certificate and private key do not match")


def generate_self_signed(domain: str, san_domains: str = "") -> dict:
    TMP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)

    san_list = [domain]
    if san_domains:
        san_list.extend([item.strip() for item in san_domains.split(",") if item.strip()])
    san_string = ",".join(f"DNS:{item}" for item in san_list)

    with tempfile.TemporaryDirectory(prefix="self-signed-", dir=TMP_DIR) as temp_dir:
        temp_path = Path(temp_dir)
        temp_key = temp_path / "privkey.pem"
        temp_cert = temp_path / "fullchain.pem"
        result = _openssl(
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(temp_key),
            "-out", str(temp_cert),
            "-days", "365",
            "-nodes",
            # A common name ends at 64 characters; browsers only read the list of names.
            "-subj", f"/CN={domain}" if len(domain) <= 64 else "/O=Reverse Proxy Manager",
            "-addext", f"subjectAltName={san_string}",
        )
        if result.returncode != 0:
            raise RuntimeError(f"OpenSSL error: {result.stderr.strip()}")
        _validate_cert_pair(temp_cert, temp_key)

        cert_dir = _safe_cert_dir(domain)
        cert_path = cert_dir / "fullchain.pem"
        key_path = cert_dir / "privkey.pem"
        combined_path = cert_dir / "combined.pem"
        _atomic_write(cert_path, temp_cert.read_text(encoding="utf-8"), 0o644)
        _atomic_write(key_path, temp_key.read_text(encoding="utf-8"), 0o600)
        _atomic_write(
            combined_path,
            cert_path.read_text(encoding="utf-8") + key_path.read_text(encoding="utf-8"),
            0o600,
        )

    return {
        "cert_path": str(cert_path),
        "key_path": str(key_path),
        "combined_path": str(combined_path),
        "expires_at": get_cert_expiry(str(cert_path)),
    }


def save_uploaded_cert(domain: str, cert_pem: str, key_pem: str) -> dict:
    # Both go into one file, where the key has to start on a line of its own.
    cert_pem, key_pem = cert_pem.rstrip() + "\n", key_pem.rstrip() + "\n"
    TMP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)

    with tempfile.TemporaryDirectory(prefix="uploaded-cert-", dir=TMP_DIR) as temp_dir:
        temp_path = Path(temp_dir)
        temp_cert = temp_path / "fullchain.pem"
        temp_key = temp_path / "privkey.pem"
        temp_cert.write_text(cert_pem, encoding="utf-8")
        temp_key.write_text(key_pem, encoding="utf-8")
        os.chmod(temp_cert, 0o600)
        os.chmod(temp_key, 0o600)
        _validate_cert_pair(temp_cert, temp_key)
        names = certificate_hosts(str(temp_cert))
        if names and not any(dns_name_matches(name, domain) for name in names):
            raise ValueError(f"The certificate is not valid for '{domain}', only for {', '.join(names[:10])}")

        cert_dir = _safe_cert_dir(domain)
        cert_path = cert_dir / "fullchain.pem"
        key_path = cert_dir / "privkey.pem"
        combined_path = cert_dir / "combined.pem"
        _atomic_write(cert_path, cert_pem, 0o644)
        _atomic_write(key_path, key_pem, 0o600)
        _atomic_write(combined_path, cert_pem + key_pem, 0o600)

    return {
        "cert_path": str(cert_path),
        "key_path": str(key_path),
        "combined_path": str(combined_path),
        "expires_at": get_cert_expiry(str(cert_path)),
    }


def get_cert_expiry(cert_path: str) -> datetime | None:
    """Return the certificate expiry as a naive UTC datetime.

    SQLite stores DateTime columns without timezone information, so expiry
    values are normalized to naive UTC to keep comparisons with stored rows
    consistent.
    """
    try:
        result = _openssl("x509", "-enddate", "-noout", "-in", cert_path)
        if result.returncode == 0:
            date_str = result.stdout.strip().split("=", 1)[1]
            value = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z")
            if value.tzinfo is not None:
                value = value.astimezone(timezone.utc).replace(tzinfo=None)
            return value
    except (IndexError, OSError, subprocess.SubprocessError, ValueError):
        pass
    return None


def is_lets_encrypt(cert_path: str) -> bool:
    try:
        result = _openssl("x509", "-noout", "-issuer", "-in", cert_path)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and "Let's Encrypt" in result.stdout


def certificate_hosts(cert_path: str) -> list[str]:
    """Every host name written into the certificate itself."""
    try:
        result = _openssl("x509", "-noout", "-ext", "subjectAltName", "-in", cert_path)
    except (OSError, subprocess.SubprocessError):
        return []
    names = re.findall(r"DNS:([^\s,]+)", result.stdout) if result.returncode == 0 else []
    return list(dict.fromkeys(name.lower() for name in names))


def request_letsencrypt(
    domain: str,
    san_domains: str = "",
    email: str = "",
    challenge_type: str = "http-01",
    credential_ref: str | None = None,
    propagation_seconds: int = 30,
    dns_provider: str = "",
) -> dict:
    domains = [domain]
    if san_domains:
        domains.extend([item.strip() for item in san_domains.split(",") if item.strip()])
    storage_key = secrets.token_hex(16)
    try:
        payload = {
            "domain": domain,
            "domains": domains,
            "email": email,
            "challenge_type": challenge_type,
            "propagation_seconds": propagation_seconds,
            "storage_key": storage_key,
        }
        if credential_ref:
            if not dns_provider:
                raise ValueError("whose credentials are these?")
            payload |= {"credential_ref": credential_ref, "dns_provider": dns_provider}
        result = run_helper_json(
            "certbot-issue",
            json_input=payload,
            # Certbot itself is limited to 180 s plus the DNS propagation delay, and 150 s more for Hostinger.
            timeout=(390 if dns_provider == "hostinger" else 240) + (propagation_seconds if challenge_type == "dns-01" else 0),
        )
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(str(exc)) from exc

    expires_at = result.get("expires_at")
    if expires_at:
        expires_at = datetime.fromisoformat(expires_at)
        if expires_at.tzinfo is not None:
            expires_at = expires_at.astimezone(timezone.utc).replace(tzinfo=None)
    return {
        "lineage_name": result.get("lineage_name", domain),
        "cert_path": result["cert_path"],
        "key_path": result["key_path"],
        "combined_path": result["combined_path"],
        "expires_at": expires_at,
    }


def renew_certificates() -> tuple[bool, str]:
    try:
        message = run_helper("certbot-renew", timeout=1260)
        return True, message
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def store_dns_credentials(
    provider: str,
    credential_ref: str,
    zones: list[str],
    api_token: str,
) -> dict:
    try:
        return run_helper_json(
            f"{provider}-store",
            json_input={
                "credential_ref": credential_ref,
                "zones": zones,
                "api_token": api_token,
            },
            timeout=90,
        )
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(str(exc)) from exc


def test_dns_credentials(
    provider: str,
    credential_ref: str,
    zones: list[str],
    domains: list[str],
) -> dict:
    try:
        return run_helper_json(
            f"{provider}-test",
            json_input={
                "credential_ref": credential_ref,
                "zones": zones,
                "domains": domains,
            },
            timeout=90,
        )
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(str(exc)) from exc


def delete_dns_credentials(provider: str, credential_ref: str) -> None:
    try:
        run_helper(
            f"{provider}-delete",
            json_input={"credential_ref": credential_ref},
            timeout=20,
        )
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(str(exc)) from exc


def delete_letsencrypt_lineage(lineage_name: str) -> None:
    try:
        run_helper(
            "certbot-delete",
            json_input={"lineage_name": lineage_name},
            timeout=90,
        )
    except (PrivilegedOperationError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(str(exc)) from exc


def delete_cert_files(cert_path: str, key_path: str, combined_path: str) -> None:
    cert_root = CERT_DIR.resolve()
    parents: set[Path] = set()
    for raw_path in (cert_path, key_path, combined_path):
        if not raw_path:
            continue
        candidate = Path(os.path.abspath(raw_path))
        if not candidate.is_relative_to(cert_root):
            continue
        if candidate.is_file() or candidate.is_symlink():
            candidate.unlink()
            parents.add(candidate.parent)
    for parent in sorted(parents, key=lambda item: len(item.parts), reverse=True):
        if parent != cert_root:
            try:
                parent.rmdir()
            except OSError:
                pass
