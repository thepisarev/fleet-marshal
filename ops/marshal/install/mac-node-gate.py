"""Forced SSH entry point for the named, relay-free Mac endpoint."""

import fcntl
import os
import re
import subprocess
import sys
from pathlib import Path


ENDPOINT = "ai-link-codex-task"
REMOTE_ENDPOINT = "/usr/local/libexec/ai-link/" + ENDPOINT
VERBS = frozenset({
    "health", "preflight", "prepare", "import-base", "export-base", "start",
    "status", "get", "manifest", "chunk", "cancel", "cleanup", "dot-send", "dot-poll",
})
EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
HEALTH_OPERANDS = ("health", "task-00000000-0000-4000-8000-000000000000", "1")


def forced_arguments(command):
    args = command.split(" ")
    if (len(args) < 3 or args[0] not in {ENDPOINT, REMOTE_ENDPOINT}
            or args[1] not in VERBS
            or not re.fullmatch(r"[A-Za-z0-9_.-]{32,8192}", args[2])
            or any(not re.fullmatch(r"[A-Za-z0-9._/-]{1,512}", arg) for arg in args[3:])):
        raise ValueError("expected a signed operation for the named Mac endpoint")
    verb, token, *operands = args[1:]
    if verb == "health" and operands:
        raise ValueError("health accepts only the signed capability")
    if verb == "preflight" and (len(operands) not in {8, 9} or operands[5] not in {"ask", "review"}):
        raise ValueError("the named Mac accepts only ask and review")
    if verb == "start" and len(operands) != 4 and (
        len(operands) not in {6, 7} or operands[4] != "--read-only-base"
    ):
        raise ValueError("the named Mac accepts only read-only starts")
    return verb, token, operands


def main():
    # The gate is entered by sshd only. The worker receives the SSH form so it
    # commits its acceptance before leaving the transport session.
    try:
        if os.geteuid() == 0 or len(sys.argv) != 1:
            raise ValueError("forced command must run as the dedicated executor")
        verb, token, operands = forced_arguments(os.environ.get("SSH_ORIGINAL_COMMAND", ""))
        directory = Path(__file__).absolute().parent
        worker = directory / ENDPOINT
        lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if verb == "health":
            verifier = directory / "ai-link-verify-capability"
            command = [sys.executable, "-IB", str(verifier)]
            settings = subprocess.check_output([*command, "--read-executor-profile", str(worker)],
                                               text=True, timeout=20)
            profile = dict(line.split("\t", 1) for line in settings.splitlines())
            subprocess.run([*command, "codex", profile["host_id"], "health", token, "sha256:" + EMPTY_SHA,
                            "--", *HEALTH_OPERANDS], check=True, timeout=20)
            operands = []
        else:
            operands = [token, *operands]
        os.environ["SSH_ORIGINAL_COMMAND"] = " ".join([str(worker), verb, *operands])
        return subprocess.run([str(worker)], check=False).returncode
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        # A subprocess error from the verifier may contain the bearer in argv.
        detail = "capability or endpoint unavailable" if isinstance(error, subprocess.SubprocessError) else str(error)
        print(f"named Mac endpoint: {detail}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    raise SystemExit(main())
