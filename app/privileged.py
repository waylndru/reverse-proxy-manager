import json
import subprocess
import threading
from pathlib import Path
from typing import Any


PRIVILEGED_HELPER = Path("/usr/local/sbin/reverse-proxy-manager-privileged")
MAX_HELPER_OUTPUT = 1_000_000


class PrivilegedOperationError(RuntimeError):
    pass


class HelperTimeout(PrivilegedOperationError):
    """The helper is still at work, so nobody knows yet what it will have changed."""


def run_helper(
    command: str,
    *,
    text_input: str = "",
    json_input: dict[str, Any] | None = None,
    timeout: int = 30,
) -> str:
    if json_input is not None:
        if text_input:
            raise ValueError("use either text_input or json_input")
        text_input = json.dumps(json_input)

    try:
        process = subprocess.Popen(
            ["sudo", "-n", str(PRIVILEGED_HELPER), command],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise PrivilegedOperationError(f"'{command}' could not be started: {exc}") from exc
    try:
        # A haproxy.cfg written by hand may have comments in another encoding.
        answer = process.communicate(text_input.encode("utf-8", "surrogateescape"), timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        # It runs as root and cannot be stopped from here; somebody has to hear it out.
        threading.Thread(target=process.communicate, name=f"helper-{command}", daemon=True).start()
        raise HelperTimeout(
            f"'{command}' took longer than {timeout} seconds; it may still finish. Look at the state before trying again."
        ) from exc
    stdout, stderr = (part.decode("utf-8", "replace") for part in answer)
    output = (stdout + stderr).strip()
    if len(output) > MAX_HELPER_OUTPUT:
        output = output[:MAX_HELPER_OUTPUT] + "\n[output truncated]"
    if process.returncode != 0:
        raise PrivilegedOperationError(output or f"{command} failed with exit code {process.returncode}")
    return stdout.strip()


def run_helper_json(
    command: str,
    *,
    json_input: dict[str, Any] | None = None,
    timeout: int = 30,
) -> dict[str, Any]:
    output = run_helper(command, json_input=json_input, timeout=timeout)
    try:
        return json.loads(output)
    except json.JSONDecodeError as exc:
        raise PrivilegedOperationError(f"Invalid response from privileged helper: {exc}") from exc
