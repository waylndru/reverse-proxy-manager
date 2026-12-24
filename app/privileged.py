import json
import subprocess
from pathlib import Path
from typing import Any


PRIVILEGED_HELPER = Path("/usr/local/sbin/reverse-proxy-manager-privileged")
MAX_HELPER_OUTPUT = 1_000_000


class PrivilegedOperationError(RuntimeError):
    pass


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
        result = subprocess.run(
            ["sudo", "-n", str(PRIVILEGED_HELPER), command],
            input=text_input,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, PermissionError) as exc:
        # The helper runs as root, so stopping it may be refused.
        raise PrivilegedOperationError(
            f"'{command}' took longer than {timeout} seconds; it may still finish. Look at the state before trying again."
        ) from exc
    output = (result.stdout + result.stderr).strip()
    if len(output) > MAX_HELPER_OUTPUT:
        output = output[:MAX_HELPER_OUTPUT] + "\n[output truncated]"
    if result.returncode != 0:
        raise PrivilegedOperationError(output or f"{command} failed with exit code {result.returncode}")
    return result.stdout.strip()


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
