"""Waiting for a `zimi serve` a test started to say it is ready.

`zimi serve --port 0` prints `READY <port>` once it has bound a port; a test
starts it with its output going to a file and waits for that line here.
"""

import re
import time

import pytest

READY_RE = re.compile(rb"^READY (\d+)\s*$", re.MULTILINE)
READY_TIMEOUT_SEC = 30


def wait_for_ready(proc, log_path, timeout=READY_TIMEOUT_SEC):
    """The port `proc` (a `zimi serve` writing to `log_path`) listens on.

    Fails the test, with what the server printed, when it exits first or
    says nothing within `timeout` seconds (it is then killed)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            pytest.fail(f"server exited early with code {proc.returncode}\n--- output ---\n{_output(log_path)}")
        found = READY_RE.search(_read(log_path))
        if found:
            return int(found.group(1))
        time.sleep(0.2)
    proc.kill()
    proc.wait(5)
    pytest.fail(f"server did not emit `READY <port>` within {timeout}s\n--- output ---\n{_output(log_path)}")


def _read(log_path):
    try:
        with open(log_path, "rb") as f:
            return f.read()
    except OSError:
        return b""


def _output(log_path):
    return _read(log_path).decode("utf-8", errors="replace")[-3000:]
