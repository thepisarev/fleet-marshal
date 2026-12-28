"""One-shot checks for the endpoint timer, independent of the provider group."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def provider_progress_delay(directory: str, limit: int) -> int:
    """Finite question deadline, otherwise actual provider progress."""
    root = Path(directory)
    try:
        state = json.loads((root / "live-state.json").read_text())
        if not isinstance(state, dict):
            return 0
        phase = state.get("phase")
        # A coordinator question and the re-admission after its answer are
        # bounded waits with their own deadline, not provider progress.
        deadline = {"waiting": state.get("waiting_deadline_at"),
                    "admission": state.get("admission_deadline_at")}.get(phase)
        if deadline is not None:
            remaining = float(deadline) - time.time()
            if remaining <= 0:
                return 0
            if phase == "admission":
                return max(1, min(30, int(remaining) + 1))
        paths = (("live-state.json",) if phase == "waiting" else
                 ("live-state.json", "stdout.raw", "finalizer.stdout.raw", "finalizer.stderr.raw"))
        newest = max((root / name).stat().st_mtime for name in paths if (root / name).is_file())
        return max(0, min(30, int(limit - (time.time() - newest)) + 1))
    except (OSError, ValueError, TypeError):
        return 0


def expire_provider(directory: str, pid: int, started: str) -> None:
    """Revalidate the group leader separately before TERM and KILL."""
    with (Path(directory) / "daemon.log").open("a") as stream:
        stream.write("endpoint watchdog: provider made no progress within runtime limit\n")
    for signum in (signal.SIGTERM, signal.SIGKILL):
        try:
            result = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "lstart="],
                capture_output=True, timeout=5, env=dict(os.environ, LC_ALL="C"))
            if result.returncode or hashlib.sha256(result.stdout.strip()).hexdigest() != started:
                return
            os.killpg(pid, signum)
        except (OSError, subprocess.TimeoutExpired):
            return  # Unknown identity never authorizes a signal.
        if signum == signal.SIGTERM:
            time.sleep(10)


def watch_provider(directory: str, limit: int, pid: int, started: str, *, fixed: bool = False) -> None:
    """One persistent timer process that never spawns a sleep child. The
    Darwin endpoint uses it when /bin/ksh is missing; the 2026-12 package also
    keeps it importable for runners started before the shell timer existed."""
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, lambda *_: sys.exit(0))
    time.sleep(limit)
    while not fixed:
        delay = provider_progress_delay(directory, limit)
        if not delay:
            break
        time.sleep(delay)
    expire_provider(directory, pid, started)


if __name__ == "__main__":
    operation, directory, *arguments = sys.argv[1:]
    if operation == "delay":
        print(provider_progress_delay(directory, int(arguments[0])))
    elif operation == "watch":
        watch_provider(directory, int(arguments[0]), int(arguments[1]), arguments[2],
                       fixed=arguments[3:] == ["fixed"])
    elif operation == "expire":
        expire_provider(directory, int(arguments[0]), arguments[1])
    else:
        raise SystemExit(64)
