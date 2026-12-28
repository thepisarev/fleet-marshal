"""Coordinator commands and node-side setup for the dedicated Linux Claude pair."""

import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import warnings

from . import claude_node_auth, claude_pair_transaction as pair
from .claude_node_auth import CLI, KEYS, LIMIT, check_cli, run_setup, token_frame
from .errors import AiLinkError, UsageError
from .linux_node_catalog import LOGIN_RE, NODE_NAME_RE
from .node_add import helper, key_from_pin, run_command, ssh_command
from .node_add_protocol import InstallError, endpoint
from .node_contract import CLAUDE_CLI_VERSION, CLAUDE_NATIVE_SHA256


def native_pin():
    version = CLAUDE_CLI_VERSION.split()[0]
    arch = {"aarch64": "arm64", "x86_64": "x64"}.get(os.uname().machine)
    expected = CLAUDE_NATIVE_SHA256.get(version, {}).get(arch)
    if not expected:
        raise InstallError(f"No pinned SHA-256 for Claude Code {version} on {os.uname().machine}.")
    return version, arch, expected


def install_native():
    version, arch, expected = native_pin()
    package = f"@anthropic-ai/claude-code-linux-{arch}"
    with tempfile.TemporaryDirectory(dir=CLI.parent, prefix=".marshal-npm-") as temporary:
        prefix = Path(temporary).resolve()
        result = run_setup(["npm", "install", "--global", "--prefix", str(prefix), "--ignore-scripts",
                            "--registry=https://registry.npmjs.org", f"{package}@{version}"])
        if result.returncode:
            raise InstallError(f"npm could not install {package}@{version}. Check npm and registry access.")
        native = prefix / "lib/node_modules" / package / "claude"
        pair.check_parent(native)
        info = native.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise InstallError("Unsafe ownership, type or permissions on npm Claude executable.")
        staged = prefix / "pinned-claude"
        digest = hashlib.sha256()
        with native.open("rb") as binary, staged.open("xb") as output:
            for chunk in iter(lambda: binary.read(1024 * 1024), b""):
                digest.update(chunk)
                output.write(chunk)
        if digest.hexdigest() != expected:
            raise InstallError(f"SHA-256 mismatch for {package}@{version}.")
        staged.chmod(0o755)
        prefix.chmod(0o711)
        check_cli(staged, "nobody", (CLAUDE_CLI_VERSION,))
        os.link(staged, CLI)  # Never replace an existing installation.


def ensure_cli(*, install, account):
    from .closed_node_agent import trusted_directory

    pair.check_parent(CLI)
    exists = os.path.lexists(CLI)
    if exists:
        _, _, expected = native_pin()
        check_cli(CLI, account, (CLAUDE_CLI_VERSION,), expected_sha256=expected)
    elif not install:
        raise InstallError(f"Missing {CLI}. Retry marshal node add with --install-cli.")
    shared = account != pair.ACCOUNT
    if install:
        packages = ["bubblewrap", "socat", "ripgrep"]
        if shared:
            packages.extend(["acl", "fuse3", "python3-fusepy"])
        if not exists and not shutil.which("npm"):
            packages.append("npm")
        if run_setup(["/usr/bin/apt-get", "install", "-y", "--no-install-recommends", *packages]).returncode:
            raise InstallError("Could not install Claude prerequisites. Check apt package indexes and repositories.")
        nest = ["/usr/bin/bwrap", "--unshare-all", "--ro-bind", "/", "/", "--tmpfs", "/tmp"]
        # The inner bwrap writes its UID map through the outer namespace's procfs.
        probe = run_setup(["/usr/sbin/runuser", "-u", account, "--",
                           *nest, "--proc", "/proc", "--", *nest, "--", "/bin/true"])
        if probe.returncode:
            raise InstallError("Nested bubblewrap failed as the executor. Check unprivileged user namespaces and "
                               "Ubuntu 24.04 AppArmor kernel.apparmor_restrict_unprivileged_userns and bwrap profile.")
        if not exists:
            trusted_directory(CLI.parent)
            install_native()
            check_cli(CLI, account, (CLAUDE_CLI_VERSION,))
    if shared:
        if not Path("/usr/bin/setfacl").is_file():
            raise InstallError("Shared login requires setfacl. Install acl or retry with --install-cli.")
        if not os.access("/usr/bin/fusermount", os.X_OK):
            raise InstallError("Shared login requires /usr/bin/fusermount. Install fuse3 or retry with --install-cli.")
        fuse = run_setup(["/usr/sbin/runuser", "-u", account, "--",
                          "/usr/local/libexec/ai-link/ai-link-claude-boundary", "_probe-session-view"])
        if fuse.returncode:
            raise InstallError("Shared login could not mount its session view as the login user. Check /dev/fuse, python3-fusepy and FUSE mount permissions.")
        flags = run_setup(["/usr/bin/bwrap", "--help"])
        if flags.returncode or not all(flag in flags.stdout for flag in (b"--bind-fd", b"--ro-bind-fd")):
            raise InstallError("Shared login needs a bubblewrap build with --bind-fd and --ro-bind-fd.")


def read_token(kind):
    if sys.stdin.isatty():
        # getpass normally falls back to echoed input if tty setup fails.
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                value = getpass.getpass("Claude credential: ")
            except getpass.GetPassWarning:
                raise UsageError("A terminal with hidden input or a pipe is required.") from None
    else:
        try:
            value = sys.stdin.buffer.read(LIMIT + 3).decode("ascii").removesuffix("\n").removesuffix("\r")
        except UnicodeError:
            raise UsageError("Expected an ASCII token or API key.") from None
    return json.dumps(token_frame(value, kind)).encode()


def remote_command(action, name):
    if action == "codex-login":
        from .codex_onboarding import login_command

        return login_command()
    # The installed node might predate these administrator commands. Send the
    # coordinator release's program and use that node's receipt and version pin.
    code = ("import sys\nfrom pathlib import Path\n"
            "root = Path('/usr/local/lib/ai-link-claude')\n"
            "__package__, = [p for p in ('ai_link', 'fleet_marshal') if (root / p).is_dir()]\n"
            "sys.path.insert(0, str(root))\n"
            + Path(claude_node_auth.__file__).read_text() + "\nsys.exit(remote_main())")
    command = shlex.join(["sudo", "-n", "--", "/usr/bin/python3", "-IB", "-c", code, action, name])
    if action == "claude-login":
        return command
    # Never route the secret through sudo's I/O logger, argv, environment or
    # a disk file. cat needs an explicit fd because background stdin is /dev/null.
    pipe = (
        'set -eu; umask 077; d=$(mktemp -d "${TMPDIR:-/tmp}/marshal-credential.XXXXXXXX"); '
        """trap 'rm -rf -- "$d"' EXIT; mkfifo "$d/input"; """
        'exec 3<&0; cat <&3 >"$d/input" & writer=$!; exec 3<&-; '
        """trap 'kill "$writer" 2>/dev/null || :; rm -rf -- "$d"' EXIT; """
        + command + ' "$d/input" </dev/null'
    )
    return shlex.join(["/bin/sh", "-c", pipe])


class TokenParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse includes unrecognised argument values in its default error.
        super().error("Expected NODE and options. Supply the credential through hidden input or stdin.")


def main(argv, *, run=run_command, interactive=subprocess.run):
    action = argv[0]
    parser_class = TokenParser if action == "claude-token" else argparse.ArgumentParser
    parser = parser_class(prog=f"marshal node {action}")
    parser.add_argument("name")
    parser.add_argument("--ssh-identity", type=Path)
    if action == "claude-token":
        parser.add_argument("--type", choices=tuple(KEYS))
    args = parser.parse_args(argv[1:])
    try:
        if not NODE_NAME_RE.fullmatch(args.name):
            raise UsageError("Invalid node name.")
        agent = "codex" if action == "codex-login" else "claude"
        admin = helper(run, f"{agent}-admin", name=args.name)
        if admin.get("share_login"):
            raise UsageError("This pair uses a shared login. Manage that session as its owner on the node.")
        host, port, login = (admin[k] for k in ("host", "port", "login"))
        endpoint(host, port)
        if not LOGIN_RE.fullmatch(login) or login == "root":
            raise UsageError("Invalid recorded SSH administrator.")
        pin = admin["known_hosts"].encode("ascii")
        key_from_pin(pin, host, port)
        with tempfile.TemporaryDirectory(prefix="marshal-claude-") as temporary:
            path = Path(temporary) / "known_hosts"
            path.write_bytes(pin)
            ssh = ssh_command(host, port, login, args.ssh_identity, path, remote_command(action, args.name))
            if action == "claude-token":
                if run(ssh, input=read_token(args.type)).returncode:
                    raise AiLinkError("Credential installation failed. Check the pinned administrator SSH channel and pair.")
            else:
                if not sys.stdin.isatty():
                    raise UsageError(f"{agent.title()} login needs an interactive terminal.")
                ssh[ssh.index("-T")] = "-t"
                if interactive(ssh, check=False).returncode:
                    raise AiLinkError(f"{agent.title()} login failed on the node.")
                if agent == "claude":
                    helper(run, "claude-health", name=args.name)
                    print(f"{args.name}-claude health passed.")
                else:
                    print("Codex login completed. Rerun the same marshal node add command to publish the lane.")
        return 0
    except (AiLinkError, InstallError, OSError, ValueError, KeyError) as error:
        print(f"Fleet Marshal: {error}", file=sys.stderr)
        return getattr(error, "exit_code", 65)
    except (KeyboardInterrupt, EOFError):
        return 130
