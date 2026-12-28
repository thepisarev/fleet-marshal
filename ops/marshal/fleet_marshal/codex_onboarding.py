"""Pinned native CLI and interactive login for the dedicated Linux Codex account."""

import hashlib
import os
from pathlib import Path
import shlex
import shutil
import tarfile
import tempfile
from urllib.request import urlopen

from .claude_node_auth import EXEC_PATH, check_cli
from .node_add_protocol import InstallError

CLI = Path("/usr/local/bin/codex")
ACCOUNT = "ai-link-codex"
HOME = "/var/lib/ai-link-codex"
VERSION = "0.153.0"  # Accepted by the Linux endpoint catalog.
# SHA-256 of the GitHub release archive and its Codex executable, respectively.
ARCHIVE_SHA256 = "35a82c153d83959de09c2cb84ac70ba69d05788aeeb08d4a95ca68e39f86680e"
BINARY_SHA256 = "fce635028842bfe9257140e8b7d53162732945e2f356fc35225be0702b4974be"
ASSET = "codex-x86_64-unknown-linux-musl"
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024


def ensure_cli():
    from .closed_node_agent import trusted_directory

    versions = (f"codex-cli {VERSION}",)
    trusted_directory(CLI.parent)
    if not os.path.lexists(CLI):
        url = f"https://github.com/openai/codex/releases/download/rust-v{VERSION}/{ASSET}.tar.gz"
        with tempfile.TemporaryDirectory(dir=CLI.parent, prefix=".marshal-codex-") as temporary:
            prefix = Path(temporary)
            archive = prefix / "codex.tar.gz"
            digest = hashlib.sha256()
            try:
                with urlopen(url, timeout=60) as response, archive.open("xb") as output:
                    while chunk := response.read(1024 * 1024):
                        if output.tell() + len(chunk) > MAX_ARCHIVE_BYTES:
                            raise InstallError("Codex release archive exceeds the download limit.")
                        digest.update(chunk)
                        output.write(chunk)
            except OSError as error:
                raise InstallError(f"Could not download Codex {VERSION}: {error}.") from error
            if digest.hexdigest() != ARCHIVE_SHA256:
                raise InstallError(f"SHA-256 mismatch for {ASSET}.tar.gz.")
            staged = prefix / "codex"
            with tarfile.open(archive, "r:gz") as release, staged.open("xb") as output:
                member = release.getmember(ASSET)
                if not member.isfile():
                    raise InstallError("Expected a regular Codex executable in the pinned archive.")
                with release.extractfile(member) as binary:
                    shutil.copyfileobj(binary, output)
            staged.chmod(0o755)
            prefix.chmod(0o711)
            check_cli(staged, ACCOUNT, versions, expected_sha256=BINARY_SHA256)
            os.link(staged, CLI)  # Publish atomically without replacing an existing CLI.
    check_cli(CLI, ACCOUNT, versions, expected_sha256=BINARY_SHA256)


def login_command():
    return shlex.join([
        "sudo", "-n", "--", "/usr/sbin/runuser", "--pty", "-u", ACCOUNT, "--",
        "/usr/bin/env", "-i", "-C", HOME, f"HOME={HOME}", f"PATH={EXEC_PATH}", "TERM=xterm-256color",
        "/usr/bin/script", "--quiet", "--return", "--command", f"exec {CLI} login --device-auth", "/dev/null",
    ])
