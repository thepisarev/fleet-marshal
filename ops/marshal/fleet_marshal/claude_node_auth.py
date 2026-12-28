"""Administrator program sent to an enrolled Claude node, including older installations."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile

from . import claude_pair_transaction as pair, node_contract
from .errors import AiLinkError, UsageError
from .node_add_protocol import InstallError

CLI = Path("/usr/local/bin/claude")
EXEC_PATH = "/usr/local/bin:/usr/bin:/bin"
OAUTH_ENV = "CLAUDE_CODE_OAUTH_TOKEN"
API_ENV = "ANTHROPIC_API_KEY"
KEYS = {"oauth": OAUTH_ENV, "api-key": API_ENV}
LIMIT = 16384


def run_setup(args, **options):
    return subprocess.run(args, cwd="/", stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=600, check=False, **options)


def check_cli(path, account, versions, *, expected_sha256=None):
    pair.check_parent(path)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o6022
            or not info.st_mode & 0o111):
        raise InstallError(f"Expected a root-owned regular executable at {path} (no symlinks).")
    if expected_sha256 is not None:
        digest = hashlib.sha256()
        with path.open("rb") as binary:
            for chunk in iter(lambda: binary.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest() != expected_sha256:
            raise InstallError(f"SHA-256 mismatch for {path}. Install the pinned native executable.")
    result = run_setup(["/usr/sbin/runuser", "-u", account, "--", "/usr/bin/env", "-i",
                        "HOME=/nonexistent", f"PATH={EXEC_PATH}", "DISABLE_AUTOUPDATER=1",
                        str(path), "--version"])
    if result.returncode or result.stdout.decode(errors="replace").strip() not in versions:
        raise InstallError(f"{path} must report exactly one of: {', '.join(versions)}.")


def token_frame(value, kind):
    if not isinstance(value, str) or not re.fullmatch(r"[!-~]{1,16384}", value):
        raise UsageError("Expected one token or API key on a single line.")
    if kind is None:
        if value.startswith("sk-ant-oat"):
            kind = "oauth"
        elif value.startswith("sk-ant-api"):
            kind = "api-key"
        else:
            raise UsageError("Unknown credential prefix. Specify --type oauth or --type api-key.")
    return {KEYS[kind]: value}


def write_token(frame, gid):
    if not isinstance(frame, dict) or len(frame) != 1:
        raise UsageError("Invalid token frame.")
    key, value = next(iter(frame.items()))
    kind = next((k for k, name in KEYS.items() if name == key), None)
    if kind is None:
        raise UsageError("Invalid token type.")
    content = json.dumps(token_frame(value, kind)).encode() + b"\n"
    pair.check_parent(pair.TOKEN)
    if os.path.lexists(pair.TOKEN):
        info = pair.TOKEN.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_nlink != 1:
            raise InstallError("Unsafe existing Claude credential file.")
    with tempfile.NamedTemporaryFile(dir=pair.TOKEN.parent, delete=False) as stream:
        staged = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fchown(stream.fileno(), 0, gid)
            os.fchmod(stream.fileno(), 0o640)
            os.fsync(stream.fileno())
            os.replace(staged, pair.TOKEN)
        finally:
            staged.unlink(missing_ok=True)


def login_command(account):
    # HOME itself contains the SSH gate and belongs to root. Give Claude a
    # writable ephemeral HOME at the same path for its onboarding preferences.
    # runuser proxies SSH through a private PTY. Inside the new session,
    # script gives Claude a controlling terminal for its /dev/tty prompts.
    home = account.pw_dir
    return ["/usr/sbin/runuser", "--pty", "-u", account.pw_name, "--", "/usr/bin/env", "-i",
            f"HOME={home}", f"PATH={EXEC_PATH}", "TERM=xterm-256color", "SHELL=/bin/sh", "DISABLE_AUTOUPDATER=1",
            "CLAUDE_CODE_SKIP_PROMPT_HISTORY=1",
            "/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-pid",
            "--ro-bind", "/", "/", "--dev", "/dev",
            "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", home,
            "--bind", home + "/.claude", home + "/.claude", "--chdir", home, "--",
            "/usr/bin/script", "--quiet", "--return", "--command", f"exec {CLI} auth login", "/dev/null"]


def on_node(action, name, fifo=None):
    if os.geteuid() or action not in ("claude-token", "claude-login"):
        raise UsageError("Unsupported node administrator operation.")
    with pair.pair_lock():
        receipt = pair.PairReceipt.load().data
        user = pwd.getpwnam(pair.ACCOUNT)
        if (receipt.get("phase") != "installed" or receipt.get("node") != name or receipt.get("share_login")
                or user.pw_uid == 0 or receipt.get("uid") != user.pw_uid or user.pw_dir != str(pair.HOME)):
            raise UsageError("Expected the installed dedicated Claude executor for this node.")
        if action == "claude-token":
            # The administrator pipes SSH input directly to this private FIFO.
            # sudo receives /dev/null even on hosts that log command input.
            with os.fdopen(os.open(fifo, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
                if not stat.S_ISFIFO(os.fstat(stream.fileno()).st_mode):
                    raise UsageError("Expected a private token pipe.")
                write_token(json.loads(stream.read(2 * LIMIT + 100)), user.pw_gid)
            return 0
        if os.path.lexists(pair.TOKEN):
            raise UsageError("The executor uses a token. Retire the token file before a separate CLI login.")
        versions = getattr(node_contract, "CLAUDE_CLI_VERSIONS", (node_contract.CLAUDE_CLI_VERSION,))
        check_cli(CLI, pair.ACCOUNT, versions)
        fd = os.open(pair.HOME / ".claude", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return subprocess.run(login_command(user), cwd="/", check=False).returncode
        finally:
            os.close(fd)


def remote_main():
    try:
        return on_node(*sys.argv[1:])
    except (OSError, ValueError, KeyError, AiLinkError, InstallError) as error:
        # A malformed JSON frame can contain a secret. Never report its text.
        if sys.argv[1:2] == ["claude-login"]:
            print(f"Fleet Marshal: Claude login failed ({error}).", file=sys.stderr)
        return 1
