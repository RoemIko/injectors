"""Subprocess runner for Kali tool invocations."""

import subprocess

DEFAULT_TIMEOUT = 300  # 5 minutes


def run(
    cmd: list[str],
    input_data: str | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple[str, str, int]:
    kwargs = {
        "capture_output": True,
        "check": False,
        "text": True,
        "timeout": timeout,
    }
    if input_data is not None:
        kwargs["input"] = input_data
    try:
        result = subprocess.run(cmd, **kwargs)
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", f"Command timed out after {timeout}s", -1
